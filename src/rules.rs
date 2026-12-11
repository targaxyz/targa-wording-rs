//! Reads and checks the rule files under `data/`: the signal families, the
//! categories that weigh them, and one lexicon per language.
//!
//! The build script runs this same code on the same files, so a mistake in a
//! rule file fails the build with the file and the term.

use crate::json::{self, Json};
use crate::token::{is_han, tokens};

/// What a family does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// Counts toward the categories that weigh it.
    Signal,
    /// Used only inside other terms as `<family>`.
    Helper,
    /// The text warns against scams: findings are held at `Low`.
    Warning,
    /// Honest context: lowers the categories that give it a negative weight.
    Guard,
}

/// One signal family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Family {
    pub(crate) name: String,
    pub(crate) role: Role,
    pub(crate) detail: String,
    /// Its single words are common in honest text ("address", "fee",
    /// "support"): one alone weighs a point less than a phrase.
    pub(crate) loose: bool,
}

/// One piece of a term.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Piece {
    /// This exact word.
    Word(String),
    /// A word that starts with this stem (written `stem*`).
    Prefix(String),
    /// Any number (`{n}`).
    Number,
    /// A number marked as money (`{$}`).
    Money,
    /// A percentage (`{%}`).
    Percent,
    /// A multiplier such as "x10" (`{x}`).
    Mult,
    /// Up to [`GAP`] words of any kind (`~`).
    Gap,
    /// Any term of this family (`<family>`).
    Ref(usize),
}

/// The most words a `~` skips.
pub(crate) const GAP: usize = 3;

/// A term of a family, ready to match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Term {
    pub(crate) pieces: Vec<Piece>,
    pub(crate) family: usize,
    /// True when the term refers to other families.
    pub(crate) composite: bool,
}

/// One category and how it weighs the families.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Category {
    pub(crate) name: String,
    pub(crate) detail: String,
    /// At least one of these families must fire.
    pub(crate) anchors: Vec<usize>,
    /// Points per family that fires (negative for guards).
    pub(crate) weights: Vec<(usize, i32)>,
    /// Extra points when every family of a set fires.
    pub(crate) bonuses: Vec<(Vec<usize>, i32)>,
    /// `Medium` and `High` need one of these families; without, `Low`.
    pub(crate) needs: Vec<usize>,
    /// The lowest scores for `Low`, `Medium` and `High`.
    pub(crate) thresholds: [i32; 3],
}

impl Category {
    pub(crate) fn weight(&self, family: usize) -> i32 {
        self.weights.iter().find(|(f, _)| *f == family).map_or(0, |(_, w)| *w)
    }
}

/// Every rule file, read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Rules {
    pub(crate) families: Vec<Family>,
    pub(crate) categories: Vec<Category>,
    pub(crate) terms: Vec<Term>,
    pub(crate) negations: Vec<String>,
    pub(crate) languages: Vec<String>,
    /// Terms per language file, for the README.
    pub(crate) counts: Vec<(String, usize)>,
}

/// The shortest stem a `stem*` word may have, in characters.
const MIN_STEM: usize = 4;

fn check_version(doc: &Json) -> Result<(), String> {
    match doc.get("version") {
        Some(Json::Num(n)) if *n == 1.0 => Ok(()),
        _ => Err("\"version\" must be 1".into()),
    }
}

fn find_file<'a>(files: &[(&str, &'a str)], name: &str) -> Result<&'a str, String> {
    files
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| *text)
        .ok_or_else(|| format!("{name} is missing"))
}

impl Rules {
    /// Reads `files` (name relative to `data/`, and contents). `normalize`
    /// turns a word of a rule into the form the text is matched in: the
    /// run-time code unmasks it exactly as the text is unmasked; the build
    /// script lower-cases it.
    pub(crate) fn load(files: &[(&str, &str)], normalize: &dyn Fn(&str) -> String) -> Result<Rules, String> {
        let mut rules = Rules::default();
        rules
            .read_families(find_file(files, "families.json")?)
            .map_err(|e| format!("families.json: {e}"))?;
        rules
            .read_categories(find_file(files, "categories.json")?)
            .map_err(|e| format!("categories.json: {e}"))?;
        let mut lexicons: Vec<&(&str, &str)> = files.iter().filter(|(n, _)| n.starts_with("lexicon/")).collect();
        lexicons.sort_by_key(|(n, _)| *n);
        for (file, text) in lexicons {
            rules
                .language(file, text, normalize)
                .map_err(|e| format!("{file}: {e}"))?;
        }
        if rules.languages.is_empty() {
            return Err("no lexicon files".into());
        }
        // A family that `<...>` refers to must hold only plain terms, so that
        // matching takes two passes and never recurses.
        for term in &rules.terms {
            for piece in &term.pieces {
                if let Piece::Ref(f) = piece {
                    if rules.terms.iter().any(|t| t.family == *f && t.composite) {
                        return Err(format!(
                            "a term of \"{}\" refers to <{}>, which itself has terms with <...>",
                            rules.families[term.family].name, rules.families[*f].name
                        ));
                    }
                }
            }
        }
        // The same term twice in a family (accented and plain spellings
        // fold together) is kept once.
        let mut seen = std::collections::HashSet::new();
        rules
            .terms
            .retain(|t| seen.insert((t.family, format!("{:?}", t.pieces))));
        rules.negations.sort();
        rules.negations.dedup();
        Ok(rules)
    }

    pub(crate) fn family(&self, name: &str) -> Option<usize> {
        self.families.iter().position(|f| f.name == name)
    }

    fn read_families(&mut self, text: &str) -> Result<(), String> {
        let doc = json::parse(text)?;
        check_version(&doc)?;
        for (name, value) in doc.get("families").map(Json::members).unwrap_or(&[]) {
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                return Err(format!("\"{name}\" must be lower case with underscores"));
            }
            let role = match value.get("role").and_then(Json::as_str) {
                Some("signal") => Role::Signal,
                Some("helper") => Role::Helper,
                Some("warning") => Role::Warning,
                Some("guard") => Role::Guard,
                _ => return Err(format!("\"{name}\" needs a role: signal, helper, warning or guard")),
            };
            let detail = value
                .get("detail")
                .and_then(Json::as_str)
                .ok_or_else(|| format!("\"{name}\" needs a \"detail\" sentence"))?;
            self.families.push(Family {
                name: name.clone(),
                role,
                detail: detail.to_owned(),
                loose: matches!(value.get("loose"), Some(Json::Bool(true))),
            });
        }
        if self.families.is_empty() {
            return Err("no families".into());
        }
        Ok(())
    }

    fn family_list(&self, value: Option<&Json>, what: &str) -> Result<Vec<usize>, String> {
        let Some(value) = value else {
            return Ok(Vec::new());
        };
        let Json::Arr(items) = value else {
            return Err(format!("{what} must be a list of family names"));
        };
        items
            .iter()
            .map(|item| {
                let name = item.as_str().ok_or_else(|| format!("{what} must hold only strings"))?;
                self.family(name).ok_or_else(|| format!("{what}: no family \"{name}\""))
            })
            .collect()
    }

    fn read_categories(&mut self, text: &str) -> Result<(), String> {
        let doc = json::parse(text)?;
        check_version(&doc)?;
        for (name, value) in doc.get("categories").map(Json::members).unwrap_or(&[]) {
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                return Err(format!("\"{name}\" must be lower case with underscores"));
            }
            let detail = value
                .get("detail")
                .and_then(Json::as_str)
                .ok_or_else(|| format!("\"{name}\" needs a \"detail\" sentence"))?;
            let anchors = self.family_list(value.get("anchors"), &format!("\"{name}\".\"anchors\""))?;
            if anchors.is_empty() {
                return Err(format!("\"{name}\" needs at least one anchor"));
            }
            let mut weights = Vec::new();
            for (family, weight) in value.get("weights").map(Json::members).unwrap_or(&[]) {
                let f = self
                    .family(family)
                    .ok_or_else(|| format!("\"{name}\".\"weights\": no family \"{family}\""))?;
                let w = number(weight)
                    .ok_or_else(|| format!("\"{name}\".\"weights\".\"{family}\" must be a whole number"))?;
                if self.families[f].role == Role::Helper || self.families[f].role == Role::Warning {
                    return Err(format!(
                        "\"{name}\": \"{family}\" is a {:?} and has no weight",
                        self.families[f].role
                    ));
                }
                if (self.families[f].role == Role::Guard) != (w < 0) {
                    return Err(format!(
                        "\"{name}\".\"weights\".\"{family}\": guards weigh below zero, signals above"
                    ));
                }
                weights.push((f, w));
            }
            for a in &anchors {
                if !weights.iter().any(|(f, w)| f == a && *w > 0) {
                    return Err(format!(
                        "\"{name}\": the anchor \"{}\" needs a weight",
                        self.families[*a].name
                    ));
                }
            }
            let needs = self.family_list(value.get("needs"), &format!("\"{name}\".\"needs\""))?;
            let mut bonuses = Vec::new();
            if let Some(Json::Arr(items)) = value.get("bonuses") {
                for item in items {
                    let all = self.family_list(item.get("all"), &format!("\"{name}\".\"bonuses\""))?;
                    let points = item
                        .get("points")
                        .and_then(number)
                        .ok_or_else(|| format!("\"{name}\".\"bonuses\" needs \"points\""))?;
                    if all.len() < 2 {
                        return Err(format!("\"{name}\".\"bonuses\": a bonus needs two families or more"));
                    }
                    bonuses.push((all, points));
                }
            }
            let mut thresholds = [0; 3];
            for (i, level) in ["low", "medium", "high"].into_iter().enumerate() {
                thresholds[i] = value
                    .get("thresholds")
                    .and_then(|t| t.get(level))
                    .and_then(number)
                    .ok_or_else(|| format!("\"{name}\".\"thresholds\".\"{level}\" is missing"))?;
            }
            if !(0 < thresholds[0] && thresholds[0] <= thresholds[1] && thresholds[1] <= thresholds[2]) {
                return Err(format!("\"{name}\": thresholds must rise: 0 < low <= medium <= high"));
            }
            self.categories.push(Category {
                name: name.clone(),
                detail: detail.to_owned(),
                anchors,
                weights,
                needs,
                bonuses,
                thresholds,
            });
        }
        if self.categories.is_empty() {
            return Err("no categories".into());
        }
        Ok(())
    }

    fn language(&mut self, file: &str, text: &str, normalize: &dyn Fn(&str) -> String) -> Result<(), String> {
        let doc = json::parse(text)?;
        check_version(&doc)?;
        let language = doc
            .get("language")
            .and_then(Json::as_str)
            .ok_or("\"language\" is missing")?;
        if format!("lexicon/{language}.json") != file {
            return Err(format!("\"language\" is \"{language}\" but the file is {file}"));
        }
        self.languages.push(language.to_owned());
        for word in doc.strings("negations")? {
            let found = tokens(&normalize(word));
            if found.len() != 1 || found[0].number {
                return Err(format!("negation \"{word}\" must be one word"));
            }
            self.negations.push(found[0].text.clone());
        }
        let mut count = 0;
        for (name, list) in doc.get("terms").map(Json::members).unwrap_or(&[]) {
            let family = self
                .family(name)
                .ok_or_else(|| format!("\"terms\".\"{name}\" is not in families.json"))?;
            let Json::Arr(items) = list else {
                return Err(format!("\"terms\".\"{name}\" must be a list of terms"));
            };
            for item in items {
                let term = item
                    .as_str()
                    .ok_or_else(|| format!("\"terms\".\"{name}\" must hold only strings"))?;
                let pieces = self
                    .pattern(term, normalize)
                    .map_err(|e| format!("\"{name}\" term \"{term}\": {e}"))?;
                let composite = pieces.iter().any(|p| matches!(p, Piece::Ref(_)));
                self.terms.push(Term {
                    pieces,
                    family,
                    composite,
                });
                count += 1;
            }
        }
        self.counts.push((language.to_owned(), count));
        Ok(())
    }

    /// Reads one term: words separated by spaces, `stem*`, `{n}`, `{$}`,
    /// `{%}`, `{x}`, `~` and `<family>`.
    pub(crate) fn pattern(&self, term: &str, normalize: &dyn Fn(&str) -> String) -> Result<Vec<Piece>, String> {
        let mut pieces = Vec::new();
        for word in term.split_whitespace() {
            if word == "~" {
                pieces.push(Piece::Gap);
                continue;
            }
            if let Some(name) = word.strip_prefix('<').and_then(|w| w.strip_suffix('>')) {
                let f = self.family(name).ok_or_else(|| format!("no family <{name}>"))?;
                pieces.push(Piece::Ref(f));
                continue;
            }
            let (word, prefix) = match word.strip_suffix('*') {
                Some(stem) => (stem, true),
                None => (word, false),
            };
            let mut rest = word;
            let mut parts: Vec<(&str, Option<Piece>)> = Vec::new();
            while let Some(open) = rest.find('{') {
                let slot = match rest.get(open..open + 3) {
                    Some("{n}") => Piece::Number,
                    Some("{$}") => Piece::Money,
                    Some("{%}") => Piece::Percent,
                    Some("{x}") => Piece::Mult,
                    _ => return Err(format!("\"{rest}\" holds an unknown {{...}}")),
                };
                parts.push((&rest[..open], Some(slot)));
                rest = &rest[open + 3..];
            }
            parts.push((rest, None));
            let last_part = parts.len() - 1;
            for (i, (text, slot)) in parts.into_iter().enumerate() {
                if text.contains(['{', '}', '*', '~', '<', '>']) {
                    return Err(format!("\"{text}\" holds a stray mark"));
                }
                let found = tokens(&normalize(text));
                for (j, token) in found.iter().enumerate() {
                    if token.number {
                        return Err("write numbers as {n}".into());
                    }
                    if prefix && i == last_part && j + 1 == found.len() {
                        if token.text.chars().count() < MIN_STEM || token.text.chars().any(is_han) {
                            return Err(format!(
                                "the stem \"{}\" is shorter than {MIN_STEM} letters",
                                token.text
                            ));
                        }
                        pieces.push(Piece::Prefix(token.text.clone()));
                    } else {
                        pieces.push(Piece::Word(token.text.clone()));
                    }
                }
                if prefix && i == last_part && found.is_empty() {
                    return Err("a * must follow a word".into());
                }
                if let Some(slot) = slot {
                    pieces.push(slot);
                }
            }
        }
        match (pieces.first(), pieces.last()) {
            (Some(Piece::Gap), _) | (_, Some(Piece::Gap)) => return Err("a term cannot start or end with ~".into()),
            (None, _) => return Err("the term is empty".into()),
            _ => {}
        }
        if pieces.windows(2).any(|w| w[0] == Piece::Gap && w[1] == Piece::Gap) {
            return Err("two ~ in a row".into());
        }
        if let [Piece::Word(w)] = pieces.as_slice() {
            if w.chars().any(is_han) {
                return Err("a Chinese term needs two characters or more".into());
            }
        }
        Ok(pieces)
    }
}

fn number(value: &Json) -> Option<i32> {
    match value {
        Json::Num(n) if n.fract() == 0.0 && n.abs() < 1000.0 => Some(*n as i32),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lower(s: &str) -> String {
        s.to_lowercase()
    }

    fn rules() -> Rules {
        let files: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/data_files.rs"));
        Rules::load(files, &lower).unwrap()
    }

    #[test]
    fn patterns() {
        let rules = rules();
        let per_time = rules.family("per_time").unwrap();
        assert_eq!(
            rules.pattern("Earn {$} ~ <per_time>", &lower).unwrap(),
            [
                Piece::Word("earn".into()),
                Piece::Money,
                Piece::Gap,
                Piece::Ref(per_time)
            ]
        );
        assert_eq!(
            rules.pattern("日赚{n}", &lower).unwrap(),
            [Piece::Word("日".into()), Piece::Word("赚".into()), Piece::Number]
        );
        assert!(rules.pattern("ab* cd", &lower).is_err());
        assert!(rules.pattern("~ free", &lower).is_err());
        assert!(rules.pattern("free ~ ~ money", &lower).is_err());
        assert!(rules.pattern("free 100", &lower).is_err());
        assert!(rules.pattern("<nothing>", &lower).is_err());
        assert!(rules.pattern("{y}", &lower).is_err());
        assert!(rules.pattern("赚", &lower).is_err());
        assert!(rules.pattern("free", &lower).is_ok());
    }

    #[test]
    fn bundled_files_load() {
        let rules = rules();
        assert_eq!(rules.categories.len(), crate::CATEGORIES.len());
        for (category, name) in rules.categories.iter().zip(crate::CATEGORIES) {
            assert_eq!(category.name, name);
        }
        assert_eq!(rules.languages, ["common", "en", "es", "pt", "ru", "zh"]);
    }
}
