//! Finds the terms of the lexicon in unmasked text.
//!
//! Terms are indexed by the first three letters of their first word (or by
//! the kind of number, or the family, they start with), so each word of the
//! text is compared with the few terms that can start there, and each
//! comparison reads a bounded number of words: a gap skips at most
//! [`GAP`](crate::rules::GAP) words and a `<family>` reads one term of a
//! family whose terms hold no `<...>`. Matching takes two passes (plain
//! terms, then terms that refer to families) and the time grows in step with
//! the length of the text. Nothing backtracks beyond a gap.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use targa_unmask::{unmask, Options};

use crate::rules::{Piece, Role, Rules, Term, GAP};
use crate::token::{is_han, Token};

/// The rule files under `data/`, listed by the build script.
static FILES: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/data_files.rs"));

/// How many words before a term are searched for a negation (three for
/// Chinese too: 不需要转账 puts two characters between the negation and the
/// term).
const NEGATION_REACH: usize = 3;

/// How far back, in words, a word like "never" is looked for.
const SENTENCE_REACH: usize = 24;

/// Words that deny the rest of their sentence.
const NEVER: [&str; 12] = [
    "never",
    "nunca",
    "jamás",
    "jamas",
    "jamais",
    "никогда",
    "nem",
    "ni",
    "ни",
    "nor",
    "neither",
    "nada",
];

/// Is the word at `i` a negation of the whole sentence: one of [`NEVER`],
/// or 从不, 绝不, 决不, 不会, 不要 in Chinese?
fn strong_negation(tokens: &[Token], i: usize) -> bool {
    let text = tokens[i].text.as_str();
    if NEVER.contains(&text) {
        return true;
    }
    let next = tokens.get(i + 1).map(|t| t.text.as_str());
    matches!(
        (text, next),
        ("从" | "绝" | "决", Some("不")) | ("不", Some("会" | "要" | "收"))
    )
}

/// The form rule words and text are compared in.
pub(crate) fn unmask_options() -> Options {
    Options::thorough()
}

/// The rules, indexed.
pub(crate) struct Matcher {
    pub(crate) rules: Rules,
    /// Plain terms by key.
    plain: HashMap<String, Vec<usize>>,
    /// Terms that refer to families, by key.
    composite: HashMap<String, Vec<usize>>,
    negations: HashSet<String>,
    pub(crate) link: Option<usize>,
    currency: Option<usize>,
    /// The family a denied warning becomes ("this is not a scam").
    reassurance: Option<usize>,
}

/// One term found, as a byte range of the unmasked text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hit {
    pub(crate) family: usize,
    pub(crate) start: usize,
    pub(crate) end: usize,
    /// One common word (or one or two Chinese characters) of a loose
    /// family: weaker evidence than a phrase.
    pub(crate) weak: bool,
}

fn key_of(piece: &Piece) -> String {
    match piece {
        Piece::Word(w) | Piece::Prefix(w) => w.chars().take(3).collect(),
        Piece::Number => "#n".into(),
        Piece::Money => "#$".into(),
        Piece::Percent => "#%".into(),
        Piece::Mult => "#x".into(),
        Piece::Gap => "#~".into(),
        Piece::Ref(f) => format!("@{f}"),
    }
}

fn keys_of_token(token: &Token) -> Vec<String> {
    if token.number {
        let mut keys = vec!["#n".to_owned()];
        if token.money {
            keys.push("#$".into());
        }
        if token.percent {
            keys.push("#%".into());
        }
        if token.mult {
            keys.push("#x".into());
        }
        keys
    } else {
        vec![token.text.chars().take(3).collect()]
    }
}

fn fits(piece: &Piece, token: &Token) -> bool {
    match piece {
        Piece::Word(w) => !token.number && token.text == *w,
        Piece::Prefix(stem) => !token.number && token.text.starts_with(stem.as_str()),
        Piece::Number => token.number,
        Piece::Money => token.number && token.money,
        Piece::Percent => token.number && token.percent,
        Piece::Mult => token.number && token.mult,
        Piece::Gap | Piece::Ref(_) => false,
    }
}

/// The plain hits of the first pass, by first token: family and one past
/// the last token.
type Table = Vec<Vec<(usize, usize)>>;

struct Context<'a> {
    tokens: &'a [Token],
    negations: &'a HashSet<String>,
    table: &'a Table,
}

/// Where the term ends if it matches at `at`: the shortest match. A term
/// stays inside one sentence, and a gap never skips a negation.
fn match_at(pieces: &[Piece], cx: &Context<'_>, at: usize, start: usize) -> Option<usize> {
    let Some((piece, rest)) = pieces.split_first() else {
        return Some(at);
    };
    let tokens = cx.tokens;
    match piece {
        Piece::Gap => (0..=GAP)
            .take_while(|&skip| {
                at + skip <= tokens.len()
                    && tokens[at..at + skip]
                        .iter()
                        .all(|t| !t.after_break && !cx.negations.contains(&t.text))
            })
            .find_map(|skip| match_at(rest, cx, at + skip, start)),
        Piece::Ref(family) => {
            let token = tokens.get(at)?;
            if at > start && token.after_break {
                return None;
            }
            let mut ends: Vec<usize> = cx.table[at]
                .iter()
                .filter(|(f, _)| f == family)
                .map(|&(_, end)| end)
                .collect();
            ends.sort_unstable();
            ends.dedup();
            ends.into_iter().find_map(|end| match_at(rest, cx, end, start))
        }
        _ => {
            let token = tokens.get(at)?;
            if (at > start && token.after_break) || !fits(piece, token) {
                return None;
            }
            match_at(rest, cx, at + 1, start)
        }
    }
}

impl Matcher {
    /// The bundled rules, read once.
    pub(crate) fn get() -> &'static Matcher {
        static MATCHER: OnceLock<Matcher> = OnceLock::new();
        MATCHER.get_or_init(|| {
            let options = unmask_options();
            // The build script loads the same files with the same code and
            // fails the build on any error; unmasking a rule word only
            // lower-cases and folds it, so this does not fail either.
            let rules = Rules::load(FILES, &|word: &str| unmask(word, &options)).unwrap_or_default();
            Matcher::new(rules)
        })
    }

    pub(crate) fn new(rules: Rules) -> Matcher {
        let mut plain: HashMap<String, Vec<usize>> = HashMap::new();
        let mut composite: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, term) in rules.terms.iter().enumerate() {
            if let Some(first) = term.pieces.first() {
                let index = if term.composite { &mut composite } else { &mut plain };
                index.entry(key_of(first)).or_default().push(i);
            }
        }
        let negations = rules.negations.iter().cloned().collect();
        let link = rules.family("link");
        let reassurance = rules.family("reassurance");
        let currency = rules.family("currency");
        Matcher {
            rules,
            plain,
            composite,
            negations,
            link,
            currency,
            reassurance,
        }
    }

    /// Is the word at `at` denied by a negation just before it, in the same
    /// clause? A plain negation reaches three words back. A word like
    /// "never" denies the rest of its sentence, so a list of what someone
    /// never does ("I never ask for your password or a code") reads as one
    /// denial.
    fn negated(&self, tokens: &[Token], at: usize) -> bool {
        let mut i = at;
        let mut steps = 0;
        let mut in_clause = true;
        while i > 0 && !tokens[i].after_break {
            if tokens[i].after_pause {
                in_clause = false;
            }
            i -= 1;
            steps += 1;
            if in_clause && steps <= NEGATION_REACH && self.negations.contains(&tokens[i].text) {
                return true;
            }
            if strong_negation(tokens, i) {
                return true;
            }
            if steps > SENTENCE_REACH {
                break;
            }
        }
        false
    }

    /// Is the warning word at `at` denied right before it: "not a scam",
    /// "no es estafa", "不是骗局"? Only the two words before count.
    fn denied_warning(&self, tokens: &[Token], at: usize) -> bool {
        (1..=2).any(|back| {
            at >= back && !tokens[at + 1 - back].after_pause && self.negations.contains(&tokens[at - back].text)
        })
    }

    fn term(&self, index: usize) -> &Term {
        &self.rules.terms[index]
    }

    /// The plain terms that start at each token.
    fn first_pass(&self, tokens: &[Token], only: Option<usize>) -> Table {
        let empty = Table::new();
        let cx = Context {
            tokens,
            negations: &self.negations,
            table: &empty,
        };
        let mut table: Table = vec![Vec::new(); tokens.len()];
        for (at, token) in tokens.iter().enumerate() {
            for key in keys_of_token(token) {
                let Some(candidates) = self.plain.get(&key) else {
                    continue;
                };
                for &i in candidates {
                    let term = self.term(i);
                    if only.is_some_and(|f| f != term.family) {
                        continue;
                    }
                    if let Some(end) = match_at(&term.pieces, &cx, at, at) {
                        if !table[at].contains(&(term.family, end)) {
                            table[at].push((term.family, end));
                        }
                    }
                }
            }
        }
        table
    }

    /// Every term in `tokens` that counts, as byte ranges of the text the
    /// tokens come from. Marks numbers next to a currency word as money
    /// first.
    pub(crate) fn hits(&self, tokens: &mut [Token]) -> Vec<Hit> {
        if let Some(currency) = self.currency {
            let table = self.first_pass(tokens, Some(currency));
            for (at, found) in table.iter().enumerate() {
                for &(_, end) in found {
                    if at > 0 && tokens[at - 1].number && !tokens[at].after_pause {
                        tokens[at - 1].money = true;
                    }
                    if end < tokens.len() && tokens[end].number && !tokens[end].after_pause {
                        tokens[end].money = true;
                    }
                }
            }
        }
        let tokens: &[Token] = tokens;
        let table = self.first_pass(tokens, None);
        let mut found: Vec<(usize, usize, usize)> = Vec::new(); // family, first, end
        for (at, list) in table.iter().enumerate() {
            for &(family, end) in list {
                found.push((family, at, end));
            }
        }
        let cx = Context {
            tokens,
            negations: &self.negations,
            table: &table,
        };
        for (at, token) in tokens.iter().enumerate() {
            let mut keys = keys_of_token(token);
            keys.extend(table[at].iter().map(|(f, _)| format!("@{f}")));
            keys.sort();
            keys.dedup();
            for key in keys {
                let Some(candidates) = self.composite.get(&key) else {
                    continue;
                };
                for &i in candidates {
                    let term = self.term(i);
                    if let Some(end) = match_at(&term.pieces, &cx, at, at) {
                        found.push((term.family, at, end));
                    }
                }
            }
        }
        let mut negated: HashMap<usize, bool> = HashMap::new();
        let mut hits: Vec<Hit> = Vec::new();
        for (family, first, end) in found {
            let role = self.rules.families[family].role;
            if role == Role::Helper {
                continue;
            }
            let denied = match role {
                Role::Signal => *negated.entry(first).or_insert_with(|| self.negated(tokens, first)),
                Role::Warning => self.denied_warning(tokens, first),
                _ => false,
            };
            // "Not a scam, I promise" is not a warning but a reassurance,
            // which scams use.
            let family = match (role, denied) {
                (Role::Signal, true) => continue,
                (Role::Warning, true) => match self.reassurance {
                    Some(reassurance) => reassurance,
                    None => continue,
                },
                _ => family,
            };
            let han = |t: &Token| t.text.chars().count() == 1 && t.text.chars().all(is_han);
            let single = end - first == 1 || (end - first <= 2 && tokens[first..end].iter().all(han));
            let weak = single && self.rules.families[family].loose;
            let hit = Hit {
                family,
                start: tokens[first].start,
                end: tokens[end - 1].end,
                weak,
            };
            if !hits.contains(&hit) {
                hits.push(hit);
            }
        }
        hits
    }
}

/// Domain endings that make "word.ending" a web address.
const TLDS: &[&str] = &[
    "com", "net", "org", "io", "co", "me", "ly", "cc", "xyz", "top", "info", "biz", "site", "online", "app", "link",
    "click", "live", "shop", "store", "vip", "club", "pro", "cn", "ru", "su", "uk", "us", "br", "es", "pt", "de", "fr",
    "tk", "ml", "ga", "cf", "gq", "icu", "buzz", "cyou", "rest", "work", "win", "bid", "loan", "page", "dev", "gl",
    "gd", "to", "ws", "in", "id", "ph", "vn", "mx", "ar", "cl", "pe", "ua", "kz", "by", "eu", "tv", "fm", "ai", "gg",
    "sh", "so", "network", "finance", "exchange", "money", "cash", "support", "help", "services", "example", "test",
    "invalid", "tech", "space", "website", "world", "today", "news", "best", "life", "fun", "plus",
];

/// The web addresses in unmasked text: "http://", "https://", "www." and
/// "name.ending" with a known ending, as byte ranges. Linear.
/// True when the word that starts at `i` follows an `@` in the same run of
/// characters (the domain part of an email address).
fn at_sign_before(bytes: &[u8], i: usize) -> bool {
    bytes[..i]
        .iter()
        .rev()
        .take_while(|b| !b.is_ascii_whitespace())
        .any(|&b| b == b'@')
}

pub(crate) fn links(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let host = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let rest = |b: u8| !(b.is_ascii_whitespace() || b >= 0x80 || b == b'"' || b == b'\'' || b == b'<' || b == b'>');
    let mut out: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let starts_word = i == 0 || !host(bytes[i - 1]) && bytes[i - 1] != b'.';
        if starts_word && host(bytes[i]) {
            // A run of labels separated by dots.
            let mut end = i;
            let mut last_dot = None;
            while end < bytes.len()
                && (host(bytes[end]) || (bytes[end] == b'.' && end + 1 < bytes.len() && host(bytes[end + 1])))
            {
                if bytes[end] == b'.' {
                    last_dot = Some(end);
                }
                end += 1;
            }
            let word = &text[i..end];
            let scheme = text[i..].starts_with("http://") || text[i..].starts_with("https://");
            let dotted = last_dot.is_some_and(|dot| {
                let ending = &text[dot + 1..end];
                dot > i + 1 && TLDS.contains(&ending)
            }) || word.starts_with("www.");
            // An email address or a member access in code is not a link.
            let email = i > 0 && bytes[i - 1] == b'@' || bytes.get(end) == Some(&b'@');
            let call = bytes.get(end) == Some(&b'(');
            if (scheme || dotted) && !(email || call) && !(dotted && !scheme && at_sign_before(bytes, i)) {
                let mut stop = end;
                while stop < bytes.len() && rest(bytes[stop]) {
                    stop += 1;
                }
                // Leave trailing punctuation out.
                while stop > end && matches!(bytes[stop - 1], b'.' | b',' | b')' | b'!' | b'?' | b':' | b';') {
                    stop -= 1;
                }
                out.push((i, stop));
                i = stop.max(i + 1);
                continue;
            }
            i = end.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

/// The byte ranges of `text` that stand between quotation marks: “…”, «…»,
/// „…“, 「…」, 『…』, ‘…’, and "…" or '…' when the mark opens and closes a
/// stretch of words (not an apostrophe inside a word). At most 300 bytes
/// each; an unclosed quote quotes nothing.
pub(crate) fn quoted(text: &str) -> Vec<(usize, usize)> {
    const MAX: usize = 300;
    let mut out = Vec::new();
    let mut open: Option<(usize, char)> = None;
    let mut prev: Option<char> = None;
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let next = chars.peek().map(|&(_, n)| n);
        if let Some((from, close)) = open {
            let symmetric_close = matches!(c, '"' | '\'' | '\u{2019}')
                && !prev.is_some_and(char::is_whitespace)
                && !next.is_some_and(char::is_alphanumeric);
            if c == close && (!matches!(c, '"' | '\'' | '\u{2019}') || symmetric_close) {
                out.push((from, at));
                open = None;
            } else if at - from > MAX {
                open = None;
            }
        }
        if open.is_none() {
            let close = match c {
                '\u{201C}' => Some('\u{201D}'),
                '\u{201E}' => Some('\u{201C}'),
                '\u{AB}' => Some('\u{BB}'),
                '\u{300C}' => Some('\u{300D}'),
                '\u{300E}' => Some('\u{300F}'),
                '\u{2018}' => Some('\u{2019}'),
                '"' | '\'' if !prev.is_some_and(char::is_alphanumeric) && next.is_some_and(|n| !n.is_whitespace()) => {
                    Some(c)
                }
                _ => None,
            };
            if let Some(close) = close {
                open = Some((at + c.len_utf8(), close));
            }
        }
        prev = Some(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_links() {
        let text = "go to secure-login.example/x?y=1, or www.example.org. not e.g. or v1.2 or node.js";
        let found: Vec<&str> = links(text).into_iter().map(|(a, b)| &text[a..b]).collect();
        assert_eq!(found, ["secure-login.example/x?y=1", "www.example.org"]);
        assert!(links("").is_empty());
    }

    #[test]
    fn quotes() {
        let text = "red flags: 'guaranteed returns', «доход», “free usdt” and don't say it's fine; \"open";
        let found: Vec<&str> = quoted(text).into_iter().map(|(a, b)| &text[a..b]).collect();
        assert_eq!(found, ["guaranteed returns", "доход", "free usdt"]);
    }
}
