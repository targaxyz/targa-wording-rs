//! Find the wording of scams and abuse in messages and profile texts, in
//! English, Spanish, Portuguese, Russian and Chinese.
//!
//! The crate does not look for whole scam sentences. It looks for short
//! terms that belong to signal families (a promised return, a sum per day,
//! a request for a code, a claim to be the bank, a move to a messenger,
//! haste, secrecy...), and a category fires when enough of its families
//! fire together. So a scam written in words never seen before is still
//! caught when it does what scams do.
//!
//! ```
//! use targa_wording::{find, Confidence};
//!
//! let text = "My mentor turned $500 into $9,400 in three weeks. Guaranteed 4% daily, DM me on telegram";
//! let found = find(text);
//! assert_eq!(found[0].label, "investment");
//! assert_eq!(found[0].confidence, Confidence::High);
//! assert!(found[0].has_reason("wording_investment"));
//! assert!(found[0].has_reason("signal_guarantee"));
//!
//! // Honest text is left alone.
//! assert!(find("Our fixed deposit pays 4.1% a year, no guarantees on the fund.").is_empty());
//! ```
//!
//! Text is read once disguises are undone
//! ([targa-unmask](https://docs.rs/targa-unmask)), so "ｇｕａｒａｎｔｅｅｄ" and
//! "g.u.a.r.a.n.t.e.e.d" read as "guaranteed"; spans point into the text as
//! written. The README lists the categories, the families, the scores and
//! the thresholds.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod json;
mod matcher;
mod model;
mod rules;
mod token;

use std::collections::BTreeSet;

pub use targa_finding::{self, Confidence, Finding, Kind, Reason, Span};

use matcher::{links, quoted, unmask_options, Hit, Matcher};
use rules::Role;
use targa_unmask::{unmask_mapped, Unmasked};

/// The examples in the README, run as tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;

/// The categories, as they appear in a finding's `label` and in its reason
/// code `wording_<category>`.
///
/// ```
/// assert_eq!(targa_wording::CATEGORIES.len(), 10);
/// assert!(targa_wording::CATEGORIES.contains(&"impersonation"));
/// ```
pub const CATEGORIES: [&str; 10] = [
    "investment",
    "job",
    "romance",
    "giveaway",
    "marketplace",
    "impersonation",
    "phishing",
    "adult",
    "account_sale",
    "extortion",
];

/// An input of at most this many words (a display name, a headline) is
/// made of little but its wording: an anchor found in it adds a point. With
/// several fields, every field must be this short and only one may hold
/// terms.
const SHORT: usize = 8;

/// The longest text read, in bytes; the rest is not checked. Each part
/// given to [`find_fields`] has this limit.
pub const MAX_TEXT: usize = 32 * 1024;

/// What to report.
///
/// ```
/// use targa_wording::{find_with, Confidence, Options};
///
/// let options = Options::new().min_confidence(Confidence::Medium).categories(["job"]);
/// let text = "Easy part-time job: like videos from your phone, $150 a day paid daily, text our HR on WhatsApp";
/// let found = find_with(text, &options);
/// assert_eq!(found.len(), 1);
/// assert_eq!(found[0].label, "job");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    /// Leave out findings below this confidence. `Low` by default.
    pub min_confidence: Confidence,
    /// Report only these categories; empty (the default) reports all.
    pub categories: Vec<String>,
    /// Combine the rules with the trained model (on by default). Off, the
    /// findings are those of the rules alone.
    pub model: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options::new()
    }
}

impl Options {
    /// Every category, every confidence.
    ///
    /// ```
    /// assert!(targa_wording::Options::new().categories.is_empty());
    /// ```
    pub fn new() -> Self {
        Options {
            min_confidence: Confidence::Low,
            categories: Vec::new(),
            model: true,
        }
    }

    /// Turns the trained model on or off.
    ///
    /// ```
    /// assert!(!targa_wording::Options::new().model(false).model);
    /// ```
    #[must_use]
    pub fn model(mut self, on: bool) -> Self {
        self.model = on;
        self
    }

    /// Sets the lowest confidence reported.
    ///
    /// ```
    /// use targa_wording::{Confidence, Options};
    /// assert_eq!(Options::new().min_confidence(Confidence::High).min_confidence, Confidence::High);
    /// ```
    #[must_use]
    pub fn min_confidence(mut self, lowest: Confidence) -> Self {
        self.min_confidence = lowest;
        self
    }

    /// Reports only these categories.
    ///
    /// ```
    /// let options = targa_wording::Options::new().categories(["adult", "extortion"]);
    /// assert_eq!(options.categories, ["adult", "extortion"]);
    /// ```
    #[must_use]
    pub fn categories<I, S>(mut self, categories: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.categories = categories.into_iter().map(Into::into).collect();
        self
    }
}

/// The longest prefix of `text` of at most `max` bytes that ends on a
/// character boundary.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// One text, read.
struct Part<'a> {
    field: Option<&'a str>,
    /// True for a text of at most [`SHORT`] words: a name, a title.
    short: bool,
    unmasked: Unmasked,
    /// The words as the model reads them.
    words: Vec<String>,
    /// Hits, and whether each stands in quotation marks.
    hits: Vec<(Hit, bool)>,
}

fn read<'a>(field: Option<&'a str>, text: &str) -> Part<'a> {
    let matcher = Matcher::get();
    let unmasked = unmask_mapped(cut(text, MAX_TEXT), &unmask_options());
    let mut words = token::tokens(&unmasked.text);
    let mut hits = matcher.hits(&mut words);
    if let Some(link) = matcher.link {
        hits.extend(links(&unmasked.text).into_iter().map(|(start, end)| Hit {
            family: link,
            start,
            end,
            weak: false,
        }));
    }
    let short = words.len() <= SHORT; // narrowed in `outcomes` to short inputs
    let model_words = words
        .iter()
        .take(model::MAX_WORDS)
        .map(|t| model::model_word(&t.text))
        .collect();
    let quotes = quoted(&unmasked.text);
    let hits = hits
        .into_iter()
        .map(|h| {
            let inside = quotes.iter().any(|&(a, b)| a <= h.start && h.end <= b);
            (h, inside)
        })
        .collect();
    Part {
        field,
        short,
        unmasked,
        words: model_words,
        hits,
    }
}

/// The model's head scores for some parts.
struct Scored<'m> {
    model: &'m model::Model<'m>,
    scores: Vec<i32>,
    /// At most [`SHORT`] words in all: too short for the model to lower a
    /// finding.
    few_words: bool,
}

fn model_features(parts: &[Part<'_>], bits: u8) -> Vec<u32> {
    let rules = &Matcher::get().rules;
    let words: Vec<&str> = parts
        .iter()
        .flat_map(|p| p.words.iter().map(String::as_str))
        .take(model::MAX_WORDS)
        .collect();
    let families = parts.iter().flat_map(|p| {
        p.hits
            .iter()
            .map(|(h, inside)| (rules.families[h.family].name.as_str(), *inside))
    });
    model::features(&words, families, bits)
}

fn score_parts<'m>(parts: &[Part<'_>], model: &'m model::Model<'m>) -> Scored<'m> {
    let features = model_features(parts, model.bits);
    Scored {
        model,
        scores: model.scores(&features),
        few_words: parts.iter().map(|p| p.words.len()).sum::<usize>() <= SHORT,
    }
}

/// The score of a category for a set of families that fired, or `None`
/// when none of its anchors fired.
fn category_score(category: &rules::Category, fired: &Fired) -> Option<i32> {
    let (strong, repeated, fired_short) = (&fired.strong, &fired.twice, &fired.short);
    let fired = &fired.once;
    if !category.anchors.iter().any(|a| fired.contains(a)) {
        return None;
    }
    // A family found only as single common words weighs a point less.
    let mut score: i32 = fired
        .iter()
        .map(|&f| {
            let w = category.weight(f);
            if w >= 2 && !strong.contains(&f) {
                w - 1
            } else {
                w
            }
        })
        .sum();
    // An anchor seen twice, in different words, adds a point.
    score += category.anchors.iter().filter(|a| repeated.contains(a)).count() as i32;
    // So does an anchor that makes up most of a short text.
    if category.anchors.iter().any(|a| fired_short.contains(a)) {
        score += 1;
    }
    for (all, points) in &category.bonuses {
        if all.iter().all(|f| fired.contains(f)) {
            score += points;
        }
    }
    Some(score)
}

/// The families that fired, and those that fired at least twice in
/// places that do not overlap.
#[derive(Default)]
struct Fired {
    once: BTreeSet<usize>,
    twice: BTreeSet<usize>,
    /// Families found in a short text.
    short: BTreeSet<usize>,
    /// Families found as a phrase at least once, not only as single words.
    strong: BTreeSet<usize>,
}

impl Fired {
    fn of<'a>(hits: impl Iterator<Item = &'a (Hit, bool)>) -> Fired {
        let mut fired = Fired::default();
        let mut ranges: Vec<(usize, usize, usize)> = Vec::new();
        for (h, short) in hits {
            ranges.push((h.family, h.start, h.end));
            if *short {
                fired.short.insert(h.family);
            }
            if !h.weak {
                fired.strong.insert(h.family);
            }
        }
        ranges.sort_unstable();
        let mut last: Option<(usize, usize)> = None; // family, end
        for (family, start, end) in ranges {
            match last {
                Some((f, previous_end)) if f == family => {
                    if start >= previous_end {
                        fired.twice.insert(family);
                        last = Some((family, end));
                    }
                }
                _ => {
                    fired.once.insert(family);
                    last = Some((family, end));
                }
            }
        }
        fired
    }
}

/// What one category came to over all parts.
struct Outcome {
    category: usize,
    score: i32,
    confidence: Confidence,
    /// `quoted` or `warning_context` when the finding is held at `Low`.
    held: Option<&'static str>,
    /// The families that count for this category.
    families: BTreeSet<usize>,
    /// Hits that are not in quotation marks only (or all, when quoted).
    quoted_hits: bool,
    /// The model's probability for this category, when the model ran.
    model_p: Option<f64>,
}

fn level(category: &rules::Category, score: i32) -> Option<Confidence> {
    let [low, medium, high] = category.thresholds;
    if score >= high {
        Some(Confidence::High)
    } else if score >= medium {
        Some(Confidence::Medium)
    } else if score >= low {
        Some(Confidence::Low)
    } else {
        None
    }
}

fn outcomes(parts: &[Part<'_>], scored: Option<&Scored<'_>>) -> (Vec<Outcome>, Vec<(usize, i32)>) {
    let matcher = Matcher::get();
    let rules = &matcher.rules;
    // Positions in different parts never overlap: shift them apart.
    // The short-text point goes only to an input that is short as a whole.
    let whole_short = parts.iter().all(|p| p.short) && parts.iter().filter(|p| !p.hits.is_empty()).count() <= 1;
    let mut shifted: Vec<(Hit, bool, bool)> = Vec::new(); // hit, quoted, short
    let mut offset = 0;
    for part in parts {
        for &(hit, inside) in &part.hits {
            let hit = Hit {
                family: hit.family,
                start: hit.start + offset,
                end: hit.end + offset,
                weak: hit.weak,
            };
            shifted.push((hit, inside, whole_short));
        }
        offset += part.unmasked.text.len() + 1;
    }
    let warned = shifted
        .iter()
        .any(|(h, _, _)| rules.families[h.family].role == Role::Warning);
    let all: Vec<(Hit, bool)> = shifted.iter().map(|&(h, _, short)| (h, short)).collect();
    let open: Vec<(Hit, bool)> = shifted
        .iter()
        .filter(|(_, inside, _)| !inside)
        .map(|&(h, _, short)| (h, short))
        .collect();
    let all = Fired::of(all.iter());
    let open = Fired::of(open.iter());
    let mut out = Vec::new();
    let mut scores = Vec::new();
    for (index, category) in rules.categories.iter().enumerate() {
        let open_score = category_score(category, &open);
        if let Some(score) = open_score {
            scores.push((index, score));
        }
        let positive = |fired: &BTreeSet<usize>| -> BTreeSet<usize> {
            fired.iter().copied().filter(|&f| category.weight(f) > 0).collect()
        };
        let needed = |fired: &Fired| category.needs.is_empty() || category.needs.iter().any(|f| fired.once.contains(f));
        if let Some(confidence) = open_score.and_then(|s| level(category, s)) {
            let confidence = if needed(&open) { confidence } else { Confidence::Low };
            let (confidence, held) = if warned {
                (Confidence::Low, Some("warning_context"))
            } else {
                (confidence, None)
            };
            out.push(Outcome {
                category: index,
                score: open_score.unwrap_or(0),
                confidence,
                held,
                families: positive(&open.once),
                quoted_hits: false,
                model_p: None,
            });
        } else if let Some(score) = category_score(category, &all).filter(|&s| level(category, s).is_some()) {
            out.push(Outcome {
                category: index,
                score,
                confidence: Confidence::Low,
                held: Some("quoted"),
                families: positive(&all.once),
                quoted_hits: true,
                model_p: None,
            });
        }
        if let Some(scored) = scored {
            combine(
                &mut out,
                scored,
                index,
                &category.name,
                open_score,
                positive(&open.once),
                warned,
            );
        }
    }
    (out, scores)
}

/// Combines the rules' outcome for one category with the model, by the
/// rule in the README:
///
/// - the model raises `Low` (or nothing) to `Medium` when both the scam
///   head and the category head reach their `raise` thresholds and at
///   least one signal family of the category fired outside quotation
///   marks;
/// - it raises `Medium` to `High` when both reach their `high` thresholds;
/// - it lowers `Medium` to `Low` when the scam head is below its `demote`
///   threshold, except on an input of at most eight words, too short for
///   the model to judge;
/// - a quoted finding or a text that warns is left as the rules made it.
fn combine(
    out: &mut Vec<Outcome>,
    scored: &Scored<'_>,
    index: usize,
    name: &str,
    open_score: Option<i32>,
    signals: BTreeSet<usize>,
    warned: bool,
) {
    let model = scored.model;
    let (Some(scam), Some(head)) = (model.head("scam"), model.head(name)) else {
        return;
    };
    let (s, c) = (scored.scores[scam], scored.scores[head]);
    let (scam_head, cat_head) = (&model.heads[scam], &model.heads[head]);
    let p = model::probability(cat_head, c).min(model::probability(scam_head, s));
    let existing = out.iter_mut().find(|o| o.category == index);
    if warned {
        if let Some(o) = existing {
            o.model_p = Some(p);
        }
        return;
    }
    let raise = s >= scam_head.raise && c >= cat_head.raise;
    let high = s >= scam_head.high && c >= cat_head.high;
    let demote = s < scam_head.demote && !scored.few_words;
    match existing {
        Some(o) if o.held.is_some() => o.model_p = Some(p),
        Some(o) => {
            o.model_p = Some(p);
            o.confidence = match o.confidence {
                Confidence::Low if raise => Confidence::Medium,
                Confidence::Medium if high => Confidence::High,
                Confidence::Medium if demote && !raise => Confidence::Low,
                other => other,
            };
        }
        None if raise && !signals.is_empty() => out.push(Outcome {
            category: index,
            score: open_score.unwrap_or(0),
            confidence: Confidence::Medium,
            held: None,
            families: signals,
            quoted_hits: false,
            model_p: Some(p),
        }),
        None => {}
    }
}

fn finding(parts: &[Part<'_>], outcome: &Outcome) -> Finding {
    let rules = &Matcher::get().rules;
    let category = &rules.categories[outcome.category];
    // The part where this category's terms weigh most holds the span.
    let counted = |part: &Part<'_>| -> Vec<Hit> {
        let mut hits: Vec<Hit> = part
            .hits
            .iter()
            .filter(|(h, inside)| outcome.families.contains(&h.family) && (outcome.quoted_hits || !inside))
            .map(|(h, _)| *h)
            .collect();
        hits.sort_by_key(|h| (h.start, h.end));
        hits
    };
    let weight = |hits: &[Hit]| -> i32 {
        hits.iter()
            .map(|h| h.family)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|f| category.weight(f))
            .sum()
    };
    let best = parts
        .iter()
        .enumerate()
        .max_by_key(|(i, part)| (weight(&counted(part)), std::cmp::Reverse(*i)))
        .map(|(_, part)| part);
    let mut value: Vec<String> = Vec::new();
    for part in parts {
        for hit in counted(part) {
            let text = part.unmasked.text[hit.start..hit.end].to_owned();
            if value.len() < 8 && !value.contains(&text) {
                value.push(text);
            }
        }
    }
    let mut found = Finding::new(Kind::Wording, category.name.as_str(), value.join(", "))
        .confidence(outcome.confidence)
        .because(format!("wording_{}", category.name), category.detail.as_str());
    if let Some(part) = best {
        let hits = counted(part);
        if let (Some(first), Some(last)) = (hits.iter().map(|h| h.start).min(), hits.iter().map(|h| h.end).max()) {
            found = found.at(part.unmasked.original_span(first..last));
        }
        if let Some(field) = part.field {
            found = found.in_field(field);
        }
    }
    let mut families: Vec<usize> = outcome.families.iter().copied().collect();
    families.sort_by_key(|&f| (std::cmp::Reverse(category.weight(f)), rules.families[f].name.clone()));
    for f in families {
        let family = &rules.families[f];
        found = found.because(format!("signal_{}", family.name), family.detail.as_str());
    }
    match outcome.held {
        Some("quoted") => {
            found = found.because(
                "quoted",
                "The wording stands in quotation marks: it is quoted, not used.",
            );
        }
        Some(_) => {
            found = found.because(
                "warning_context",
                "The text warns against scams, so the wording is likely quoted, not used.",
            );
        }
        None => {}
    }
    if let Some(p) = outcome.model_p {
        found = found.because(
            "model_score",
            format!("The trained model gives this text a {p:.2} probability of being this kind of scam."),
        );
    }
    found
}

fn run(parts: &[(Option<&str>, &str)], options: &Options) -> Vec<Finding> {
    let model = if options.model { model::Model::bundled() } else { None };
    run_with(parts, options, model)
}

fn run_with(parts: &[(Option<&str>, &str)], options: &Options, model: Option<&model::Model<'_>>) -> Vec<Finding> {
    let read: Vec<Part<'_>> = parts.iter().map(|&(field, text)| read(field, text)).collect();
    let scored = model.map(|m| score_parts(&read, m));
    let (mut outcomes, _) = outcomes(&read, scored.as_ref());
    let rules = &Matcher::get().rules;
    outcomes.retain(|o| {
        o.confidence >= options.min_confidence
            && (options.categories.is_empty()
                || options
                    .categories
                    .iter()
                    .any(|c| *c == rules.categories[o.category].name))
    });
    outcomes.sort_by_key(|o| (std::cmp::Reverse(o.confidence), std::cmp::Reverse(o.score), o.category));
    outcomes.iter().map(|o| finding(&read, o)).collect()
}

/// The scam and abuse wording in `text`, with the default [`Options`]: one
/// finding per category that fires, strongest first.
///
/// Each [`Finding`] has `kind: Kind::Wording`, `label` set to the category,
/// `value` set to the terms that counted (in plain, unmasked form, at most
/// eight, joined by ", "), a span from the first to the last of those terms
/// in `text`, and reasons: `wording_<category>`, then `signal_<family>` for
/// each family that counted, strongest first, then `quoted` or
/// `warning_context` when the finding is held at `Low`.
///
/// ```
/// use targa_wording::find;
///
/// let text = "This is the security team of your bank. Tell me the code we just sent you to cancel the transfer.";
/// let found = find(text);
/// assert_eq!(found[0].label, "impersonation");
/// assert!(found[0].has_reason("signal_credential_request"));
/// ```
///
/// Reads at most [`MAX_TEXT`] bytes. Linear in the length of the text;
/// never panics.
pub fn find(text: &str) -> Vec<Finding> {
    find_with(text, &Options::default())
}

/// [`find`], with options.
///
/// ```
/// use targa_wording::{find_with, Confidence, Options};
///
/// let options = Options::new().min_confidence(Confidence::High);
/// assert!(find_with("we have a giveaway on Friday", &options).is_empty());
/// ```
pub fn find_with(text: &str, options: &Options) -> Vec<Finding> {
    run(&[(None, text)], options)
}

/// The wording of several texts that belong together, such as the fields
/// of a profile: `(field name, text)` pairs. Families that fire in
/// different fields count together, so a persona in the headline and a
/// request in the bio make one romance finding. Each finding has `field`
/// set to the part where its terms weigh most, and its span counts bytes in
/// that part.
///
/// ```
/// use targa_wording::{find_fields, Options};
///
/// let fields = [("headline", "Widower, engineer on an offshore oil rig"), ("bio", "Rarely here, text me on WhatsApp")];
/// let found = find_fields(&fields, &Options::default());
/// assert_eq!(found[0].label, "romance");
/// assert_eq!(found[0].field.as_deref(), Some("headline"));
/// ```
pub fn find_fields(fields: &[(&str, &str)], options: &Options) -> Vec<Finding> {
    let parts: Vec<(Option<&str>, &str)> = fields.iter().map(|&(f, t)| (Some(f), t)).collect();
    run(&parts, options)
}

/// The score of every category whose anchors fire in `text`, highest
/// first: the sum of the weights of the families that fire, outside
/// quotation marks, plus bonuses. Compare it with the thresholds in the
/// README: 4 for `Low`, 6 for `Medium`, 8 for `High`. A warning against
/// scams does not change the score (it holds the finding at `Low`).
///
/// ```
/// let scores = targa_wording::score("Send 0.1 BTC and receive 0.2 BTC back, giveaway ends in 1 hour");
/// assert_eq!(scores[0].0, "giveaway");
/// assert!(scores[0].1 >= 6);
/// ```
pub fn score(text: &str) -> Vec<(&'static str, i32)> {
    let rules: &'static rules::Rules = &Matcher::get().rules;
    let part = read(None, text);
    let (_, mut scores) = outcomes(std::slice::from_ref(&part), None);
    scores.sort_by_key(|&(c, s)| (std::cmp::Reverse(s), c));
    scores
        .into_iter()
        .map(|(c, s)| (rules.categories[c].name.as_str(), s))
        .collect()
}

/// The signal families, as they appear in reason codes `signal_<family>`,
/// with the sentence each reason carries. Helper, warning and guard
/// families are left out: they never appear as a signal.
///
/// ```
/// let families = targa_wording::signals();
/// assert!(families.iter().any(|(name, _)| *name == "credential_request"));
/// ```
pub fn signals() -> Vec<(&'static str, &'static str)> {
    let rules: &'static rules::Rules = &Matcher::get().rules;
    rules
        .families
        .iter()
        .filter(|f| f.role == Role::Signal)
        .map(|f| (f.name.as_str(), f.detail.as_str()))
        .collect()
}

/// The terms of the bundled lexicon for each language file (`common` holds
/// those shared by every language).
///
/// ```
/// let sizes = targa_wording::lexicon_sizes();
/// assert!(sizes.iter().any(|(language, n)| *language == "en" && *n > 1000));
/// ```
pub fn lexicon_sizes() -> Vec<(&'static str, usize)> {
    let rules: &'static rules::Rules = &Matcher::get().rules;
    rules.counts.iter().map(|(l, n)| (l.as_str(), *n)).collect()
}

/// The families found in `text` and the words behind each: for debugging
/// rules. Not part of the stable API.
#[doc(hidden)]
pub fn explain(text: &str) -> Vec<(String, String)> {
    let rules = &Matcher::get().rules;
    let part = read(None, text);
    part.hits
        .iter()
        .map(|(h, inside)| {
            let mark = if *inside { " (quoted)" } else { "" };
            (
                rules.families[h.family].name.clone(),
                format!("{}{mark}", &part.unmasked.text[h.start..h.end]),
            )
        })
        .collect()
}

/// Tools for training and checking the model (`tools/train.py` and the
/// ports). Not part of the stable API.
#[doc(hidden)]
pub mod training {
    use super::{model, read, run_with, score_parts, Finding, Options, Part};

    /// The hash bits of the bundled model.
    pub fn bundled_bits() -> Option<u8> {
        model::Model::bundled().map(|m| m.bits)
    }

    /// The active feature buckets of some parts, for `bits` hash bits.
    pub fn features(parts: &[(Option<&str>, &str)], bits: u8) -> Vec<u32> {
        let read: Vec<Part<'_>> = parts.iter().map(|&(f, t)| read(f, t)).collect();
        super::model_features(&read, bits)
    }

    /// The head names and integer scores a model file gives some parts.
    pub fn scores(bytes: &[u8], parts: &[(Option<&str>, &str)]) -> Result<Vec<(String, i32)>, String> {
        let model = model::Model::parse(bytes)?;
        let read: Vec<Part<'_>> = parts.iter().map(|&(f, t)| read(f, t)).collect();
        let scored = score_parts(&read, &model);
        Ok(model.heads.iter().map(|h| h.name.clone()).zip(scored.scores).collect())
    }

    /// The findings with a model file other than the bundled one.
    pub fn find_with_model(
        bytes: &[u8],
        parts: &[(Option<&str>, &str)],
        options: &Options,
    ) -> Result<Vec<Finding>, String> {
        let model = model::Model::parse(bytes)?;
        Ok(run_with(parts, options, Some(&model)))
    }
}
