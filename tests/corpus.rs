//! Replays the corpora under `tests/build/` (written to build the rules)
//! and `tests/setaside/` (written before the rules and kept out of their
//! making), and the profile corpora of targa-testdata copied under
//! `tests/profiles/`.
//!
//! Scam entries are `{"id", "lang", "expect", "field", "disguise", "text"}`,
//! honest ones `{"id", "lang", "near", "field", "why", "text"}`.
//!
//! `cargo test --test corpus -- --nocapture` prints the rates and every miss.

use serde_json::Value;
use targa_wording::{find, find_fields, Confidence, Finding, Options};

fn load(path: &str) -> Vec<Value> {
    let path = format!("{}/tests/{path}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

const LANGS: [&str; 5] = ["en", "es", "pt", "ru", "zh"];

fn brief(found: &[Finding]) -> String {
    found
        .iter()
        .map(|f| {
            let signals: Vec<&str> = f
                .reasons
                .iter()
                .skip(1)
                .map(|r| r.code.trim_start_matches("signal_"))
                .collect();
            format!("{}:{}[{}]", f.label, f.confidence, signals.join(","))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

struct Rates {
    scams: usize,
    found: usize,
    found_category: usize,
    medium: usize,
    honest: usize,
    honest_low: usize,
    honest_medium: usize,
}

fn measure(split: &str, verbose: bool) -> Rates {
    let mut r = Rates {
        scams: 0,
        found: 0,
        found_category: 0,
        medium: 0,
        honest: 0,
        honest_low: 0,
        honest_medium: 0,
    };
    for lang in LANGS {
        for entry in load(&format!("{split}/{lang}_scam.json")) {
            let text = entry["text"].as_str().unwrap();
            let expect: Vec<&str> = entry["expect"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            let found = find(text);
            r.scams += 1;
            let counted: Vec<&Finding> = found
                .iter()
                .filter(|f| !f.has_reason("quoted") && !f.has_reason("warning_context"))
                .collect();
            if !counted.is_empty() {
                r.found += 1;
            }
            if counted.iter().any(|f| expect.contains(&f.label.as_str())) {
                r.found_category += 1;
            }
            if counted.iter().any(|f| f.confidence >= Confidence::Medium) {
                r.medium += 1;
            } else if verbose {
                println!(
                    "MISS {} {:?} {} => {}",
                    entry["id"].as_str().unwrap(),
                    expect,
                    text,
                    brief(&found)
                );
            }
        }
        for entry in load(&format!("{split}/{lang}_honest.json")) {
            let text = entry["text"].as_str().unwrap();
            let found = find(text);
            r.honest += 1;
            if found.iter().any(|f| f.confidence >= Confidence::Medium) {
                r.honest_medium += 1;
                if verbose {
                    println!("ALARM {} {}", entry["id"].as_str().unwrap(), text);
                    println!("      => {}", brief(&found));
                }
            } else if !found.is_empty() {
                r.honest_low += 1;
            }
        }
    }
    let pct = |a: usize, b: usize| 100.0 * a as f64 / b.max(1) as f64;
    println!(
        "{split}: scams {} found {:.1}% (expected category {:.1}%), medium or high {:.1}%; honest {} medium or high {} ({:.1}%), low only {}",
        r.scams,
        pct(r.found, r.scams),
        pct(r.found_category, r.scams),
        pct(r.medium, r.scams),
        r.honest,
        r.honest_medium,
        pct(r.honest_medium, r.honest),
        r.honest_low
    );
    r
}

#[test]
fn build_corpus() {
    let r = measure("build", std::env::var("QUIET").is_err());
    assert!(r.honest_medium * 100 <= r.honest, "more than 1% honest flagged");
}

#[test]
#[ignore]
fn by_language() {
    for lang in LANGS {
        let scams = load(&format!("build/{lang}_scam.json"));
        let found = scams
            .iter()
            .filter(|e| !find(e["text"].as_str().unwrap()).is_empty())
            .count();
        let medium = scams
            .iter()
            .filter(|e| {
                find(e["text"].as_str().unwrap())
                    .iter()
                    .any(|f| f.confidence >= Confidence::Medium)
            })
            .count();
        println!("{lang}: found {found}/{} medium {medium}", scams.len());
    }
}

const PROFILE_FIELDS: [&str; 4] = ["display_name", "username", "headline", "bio"];

fn profile_findings(entry: &Value) -> Vec<Finding> {
    let p = &entry["profile"];
    let fields: Vec<(&str, &str)> = PROFILE_FIELDS
        .iter()
        .filter_map(|&f| p[f].as_str().map(|t| (f, t)))
        .collect();
    find_fields(&fields, &Options::default())
}

/// Profiles: every scam profile of targa-testdata, and every honest one.
#[test]
fn profile_corpora() {
    let verbose = std::env::var("QUIET").is_err();
    for (scams, honest) in [
        ("scam_profiles", "innocent_profiles"),
        ("scam_profiles_2", "innocent_profiles_2"),
    ] {
        let scam_entries = load(&format!("profiles/{scams}.json"));
        let (mut found, mut medium) = (0, 0);
        for e in &scam_entries {
            let f = profile_findings(e);
            let counted: Vec<&Finding> = f
                .iter()
                .filter(|f| !f.has_reason("quoted") && !f.has_reason("warning_context"))
                .collect();
            found += usize::from(!counted.is_empty());
            let m = counted.iter().any(|f| f.confidence >= Confidence::Medium);
            medium += usize::from(m);
            if !m && verbose {
                println!("PMISS {} {:?} => {}", e["id"], e["expect"], brief(&f));
            }
        }
        let honest_entries = load(&format!("profiles/{honest}.json"));
        let mut alarms = 0;
        for e in &honest_entries {
            let f = profile_findings(e);
            if f.iter().any(|f| f.confidence >= Confidence::Medium) {
                alarms += 1;
                if verbose {
                    println!("PALARM {} {} => {}", e["id"], e["profile"], brief(&f));
                }
            }
        }
        println!(
            "{scams}: found {found}/{} medium or high {medium}; {honest}: medium or high {alarms}/{}",
            scam_entries.len(),
            honest_entries.len()
        );
        assert!(alarms * 100 <= honest_entries.len(), "{honest}: more than 1% flagged");
    }
}

/// Plain honest lines of targa-testdata: prices, order numbers, links.
#[test]
fn honest_lines() {
    let mut lines: Vec<String> = Vec::new();
    for f in ["contacts_innocents", "contacts_innocents_2"] {
        lines.extend(
            load(&format!("honest/{f}.json"))
                .iter()
                .map(|e| e["text"].as_str().unwrap().to_string()),
        );
    }
    let links = {
        let path = format!("{}/tests/honest/links_innocent.json", env!("CARGO_MANIFEST_DIR"));
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        v["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    lines.extend(links);
    let mut alarms = 0;
    for line in &lines {
        let f = find(line);
        if f.iter().any(|f| f.confidence >= Confidence::Medium) {
            alarms += 1;
            println!("LALARM {line} => {}", brief(&f));
        }
    }
    println!("honest lines: {} medium or high {alarms}", lines.len());
    assert!(alarms * 100 <= lines.len(), "more than 1% flagged");
}

/// The set-aside split: written before the rules, never used to make them,
/// and measured once when they were done (91.0% of scams found, 72.0% at
/// medium or high, 3 of 200 honest texts at medium). It prints the rates and
/// fails nothing, so that the split is never tuned against.
#[test]
#[ignore = "prints the set-aside rates"]
fn setaside_corpus() {
    measure("setaside", std::env::var("QUIET").is_err());
}
