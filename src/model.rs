//! The trained scorer: a linear model over hashed features, with int8
//! weights, one head for "scam" and one per category.
//!
//! Everything up to the head scores is integer arithmetic, so a port that
//! follows `data/MODEL.md` gets the same scores bit for bit:
//!
//! 1. Words. Each text is unmasked and cut into words as for the rules
//!    (lower case, accents and disguises undone, traditional Chinese folded
//!    to simplified, one Chinese character per word). ASCII digits become
//!    `0`. At most [`MAX_WORDS`] words are read, over all fields in order.
//! 2. Features, each hashed with FNV-1a 32 (offset basis `0x811C9DC5`,
//!    prime `0x01000193`) over a tag byte and then UTF-8 bytes:
//!    - tag 1: every run of 1 to 4 characters of `" " + words joined by " " + " "`;
//!    - tag 2: every word;
//!    - tag 3: every two neighbouring words, joined by one space;
//!    - tag 4: the name of every rule family found outside quotation marks;
//!    - tag 5: the name of every rule family found inside them.
//! 3. Bucket: `((h >> bits) ^ h) & (2^bits - 1)`. The distinct buckets are
//!    the active features; each counts once.
//! 4. Head score: `bias + sum of the int8 weights of the active buckets`, as
//!    a 32-bit integer. Decisions compare it with integer thresholds stored
//!    in the model. The probability shown in the `model_score` reason is
//!    `1 / (1 + exp(-score * scale))`, rounded to two decimals.

use std::sync::OnceLock;

/// FNV-1a offset basis: the documented seed of every hash.
pub(crate) const FNV_OFFSET: u32 = 0x811C_9DC5;
const FNV_PRIME: u32 = 0x0100_0193;

/// Words read per input, over all fields.
pub(crate) const MAX_WORDS: usize = 1024;

/// Longest character n-gram.
const MAX_GRAM: usize = 4;

const MAGIC: &[u8; 4] = b"TWM1";

/// The bundled model file.
static BUNDLED: &[u8] = include_bytes!("../data/model-v1.bin");

fn fnv(tag: u8, parts: &[&[u8]]) -> u32 {
    let mut h = FNV_OFFSET;
    let mut feed = |b: u8| {
        h ^= u32::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    };
    feed(tag);
    for part in parts {
        for &b in *part {
            feed(b);
        }
    }
    h
}

/// FNV-1a 32 of a whole byte string, with no tag: the model checksum.
pub(crate) fn checksum(bytes: &[u8]) -> u32 {
    let mut h = FNV_OFFSET;
    for &b in bytes {
        h ^= u32::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

/// A word as the model reads it: ASCII digits become `0`.
pub(crate) fn model_word(word: &str) -> String {
    word.chars().map(|c| if c.is_ascii_digit() { '0' } else { c }).collect()
}

/// The active buckets of an input: its words (already in model form) and
/// the rule families found, each with whether it was quoted. Sorted, each
/// once.
pub(crate) fn features<'a>(words: &[&str], families: impl Iterator<Item = (&'a str, bool)>, bits: u8) -> Vec<u32> {
    let mask = (1u32 << bits) - 1;
    let bucket = |h: u32| ((h >> bits) ^ h) & mask;
    let mut out: Vec<u32> = Vec::new();
    // Character n-grams over " w1 w2 ... ".
    let mut chars: Vec<char> = Vec::new();
    chars.push(' ');
    for word in words {
        chars.extend(word.chars());
        chars.push(' ');
    }
    let mut buf = [0u8; 4 * MAX_GRAM];
    for start in 0..chars.len() {
        let mut len = 0;
        for n in 1..=MAX_GRAM {
            let Some(&c) = chars.get(start + n - 1) else {
                break;
            };
            len += c.encode_utf8(&mut buf[len..]).len();
            out.push(bucket(fnv(1, &[&buf[..len]])));
        }
    }
    for (i, word) in words.iter().enumerate() {
        out.push(bucket(fnv(2, &[word.as_bytes()])));
        if let Some(next) = words.get(i + 1) {
            out.push(bucket(fnv(3, &[word.as_bytes(), b" ", next.as_bytes()])));
        }
    }
    for (family, quoted) in families {
        out.push(bucket(fnv(if quoted { 5 } else { 4 }, &[family.as_bytes()])));
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// One head of the model.
#[derive(Debug, Clone)]
pub(crate) struct Head {
    pub(crate) name: String,
    /// Multiplies an integer score into a logit.
    pub(crate) scale: f32,
    pub(crate) bias: i32,
    /// At or above: the head is confident enough to raise `Low` to `Medium`.
    pub(crate) raise: i32,
    /// At or above: confident enough to raise `Medium` to `High`.
    pub(crate) high: i32,
    /// Below: confident the text is honest (scam head only; lowers `Medium`
    /// to `Low`). `i32::MIN` turns it off.
    pub(crate) demote: i32,
}

/// A parsed model.
#[derive(Debug)]
pub(crate) struct Model<'a> {
    pub(crate) bits: u8,
    pub(crate) heads: Vec<Head>,
    weights: &'a [u8],
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .at
            .checked_add(n)
            .filter(|&e| e <= self.bytes.len())
            .ok_or("model file too short")?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn four(&mut self) -> Result<[u8; 4], String> {
        let b = self.take(4)?;
        Ok([b[0], b[1], b[2], b[3]])
    }
    fn i32(&mut self) -> Result<i32, String> {
        Ok(i32::from_le_bytes(self.four()?))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.four()?))
    }
    fn f32(&mut self) -> Result<f32, String> {
        Ok(f32::from_le_bytes(self.four()?))
    }
}

impl<'a> Model<'a> {
    /// Reads a model file (layout in `data/MODEL.md`), checking its magic,
    /// version, sizes and checksum.
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Model<'a>, String> {
        if bytes.len() < 8 {
            return Err("model file too short".into());
        }
        let (body, sum) = bytes.split_at(bytes.len() - 4);
        let expected = u32::from_le_bytes([sum[0], sum[1], sum[2], sum[3]]);
        if checksum(body) != expected {
            return Err("model checksum does not match".into());
        }
        let mut r = Reader { bytes: body, at: 0 };
        if r.take(4)? != MAGIC {
            return Err("not a model file".into());
        }
        let version = r.u8()?;
        if version != 1 {
            return Err(format!("model version {version} not supported"));
        }
        let bits = r.u8()?;
        if !(8..=20).contains(&bits) {
            return Err(format!("hash bits {bits} out of range"));
        }
        let n_heads = usize::from(r.u8()?);
        if r.u32()? != FNV_OFFSET {
            return Err("model hashed with another seed".into());
        }
        let mut heads = Vec::with_capacity(n_heads);
        for _ in 0..n_heads {
            let len = usize::from(r.u8()?);
            let name = std::str::from_utf8(r.take(len)?)
                .map_err(|_| "head name is not UTF-8")?
                .to_owned();
            let scale = r.f32()?;
            if !scale.is_finite() || scale <= 0.0 {
                return Err(format!("head {name}: bad scale"));
            }
            heads.push(Head {
                name,
                scale,
                bias: r.i32()?,
                raise: r.i32()?,
                high: r.i32()?,
                demote: r.i32()?,
            });
        }
        let size = 1usize << bits;
        let weights = r.take(n_heads * size)?;
        if r.at != body.len() {
            return Err("trailing bytes in model file".into());
        }
        Ok(Model { bits, heads, weights })
    }

    /// The bundled model, read once; `None` only if the file is broken
    /// (a test makes sure it is not).
    pub(crate) fn bundled() -> Option<&'static Model<'static>> {
        static MODEL: OnceLock<Option<Model<'static>>> = OnceLock::new();
        MODEL.get_or_init(|| Model::parse(BUNDLED).ok()).as_ref()
    }

    /// The score of every head, in order.
    pub(crate) fn scores(&self, features: &[u32]) -> Vec<i32> {
        let size = 1usize << self.bits;
        self.heads
            .iter()
            .enumerate()
            .map(|(k, head)| {
                let row = &self.weights[k * size..(k + 1) * size];
                features
                    .iter()
                    .filter_map(|&b| row.get(b as usize))
                    .fold(head.bias, |acc, &w| acc.saturating_add(i32::from(w as i8)))
            })
            .collect()
    }

    pub(crate) fn head(&self, name: &str) -> Option<usize> {
        self.heads.iter().position(|h| h.name == name)
    }
}

/// The probability a head gives, rounded to two decimals.
pub(crate) fn probability(head: &Head, score: i32) -> f64 {
    let logit = f64::from(score) * f64::from(head.scale);
    let p = 1.0 / (1.0 + (-logit).exp());
    (p * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_model_is_valid() {
        let model = Model::parse(BUNDLED).unwrap();
        assert!(BUNDLED.len() <= 2 * 1024 * 1024);
        assert_eq!(model.heads[0].name, "scam");
        for category in crate::CATEGORIES {
            assert!(model.head(category).is_some(), "{category}");
        }
    }

    #[test]
    fn hash_is_fnv1a() {
        // FNV-1a 32 of "a" is 0xE40C292C; with tag byte 2 first it differs.
        assert_eq!(checksum(b"a"), 0xE40C_292C);
        assert_eq!(fnv(2, &[b"a"]), checksum(b"\x02a"));
    }

    #[test]
    fn features_are_sorted_and_bounded() {
        let f = features(&["send", "0", "btc"], [("crypto", false)].into_iter(), 16);
        assert!(f.windows(2).all(|w| w[0] < w[1]));
        assert!(f.iter().all(|&b| b < 1 << 16));
    }

    #[test]
    fn broken_files_are_refused() {
        assert!(Model::parse(b"").is_err());
        let mut bytes = BUNDLED.to_vec();
        bytes[10] ^= 1;
        assert!(Model::parse(&bytes).is_err());
    }
}
