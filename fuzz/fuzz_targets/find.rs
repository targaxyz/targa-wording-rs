//! Any text, any fields, any options: nothing may panic, and the findings
//! must keep their shape.
//!
//!     cargo +nightly fuzz run find

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use targa_wording::{find, find_fields, find_with, score, Confidence, Kind, Options, CATEGORIES};

#[derive(Arbitrary, Debug)]
struct Input {
    /// Pieces joined into the text: free text mixed with words the rule
    /// files know, so the fuzzer reaches deep paths quickly.
    pieces: Vec<Piece>,
    /// Where to cut the text into fields for `find_fields`.
    cuts: Vec<u16>,
    floor: u8,
    categories: Vec<u8>,
}

#[derive(Arbitrary, Debug)]
enum Piece {
    Text(String),
    Known(u8),
    Number(u32),
}

const KNOWN: &[&str] = &[
    " ", "\n", ".", ",", "!", "?", ":", "\"", "“", "”", "«", "»", "'", "$", "€", "₽", "¥", "%", "x", "х", "×", "k",
    "send ", "get ", "double ", "guaranteed ", "profit ", "daily ", "per day ", "not ", "never ", "don't ", "no ",
    "scam ", "warning ", "is this legit ", "verify ", "your account ", "suspended ", "code ", "password ", "dm me ",
    "whatsapp ", "telegram ", "https://", "www.", "a.com", "bit.ly/x ", "@user ", "gana ", "inversión ", "nunca ",
    "pix ", "ganhe ", "não ", "заработок ", "не ", "никогда ", "код ", "收益", "转账", "加微信", "不", "从不",
    "稳赚", "日赚", "😀", "❤️", "💰", "\u{200b}", "１", "Ｓ", "𝐌", "1\u{fe0f}\u{20e3}",
];

fuzz_target!(|input: Input| {
    let mut text = String::new();
    for piece in &input.pieces {
        match piece {
            Piece::Text(free) => text.push_str(free),
            Piece::Known(index) => text.push_str(KNOWN[*index as usize % KNOWN.len()]),
            Piece::Number(number) => text.push_str(&number.to_string()),
        }
    }
    let floor = [Confidence::Low, Confidence::Medium, Confidence::High][input.floor as usize % 3];
    let only: Vec<&str> = input.categories.iter().map(|c| CATEGORIES[*c as usize % CATEGORIES.len()]).collect();
    let options = Options::new().min_confidence(floor).categories(only.iter().copied());

    let check = |found: &[targa_wording::Finding], whole: Option<&str>| {
        let mut labels = Vec::new();
        for finding in found {
            assert_eq!(finding.kind, Kind::Wording);
            assert!(CATEGORIES.contains(&finding.label.as_str()));
            assert!(!labels.contains(&finding.label), "one finding per category");
            labels.push(finding.label.clone());
            assert_eq!(finding.reasons[0].code, format!("wording_{}", finding.label));
            assert!(finding.reasons.iter().all(|r| !r.code.is_empty() && !r.detail.is_empty()));
            let span = finding.span.expect("every finding has a span");
            assert!(span.start < span.end);
            if let Some(whole) = whole {
                assert!(span.slice(whole).is_some(), "{finding:?} in {whole:?}");
            }
        }
        // Strongest first.
        assert!(found.windows(2).all(|w| w[0].confidence >= w[1].confidence));
    };

    check(&find(&text), Some(&text));
    // The rules alone, and the model file reader on any bytes.
    check(&find_with(&text, &Options::new().model(false)), Some(&text));
    let _ = targa_wording::training::scores(text.as_bytes(), &[(None, "x")]);
    let chosen = find_with(&text, &options);
    check(&chosen, Some(&text));
    for finding in &chosen {
        assert!(finding.confidence >= floor);
        assert!(only.is_empty() || only.contains(&finding.label.as_str()));
    }
    let scores = score(&text);
    assert!(scores.windows(2).all(|w| w[0].1 >= w[1].1));

    // Fields: cut the text at char boundaries.
    let mut fields: Vec<(String, &str)> = Vec::new();
    let mut at = 0;
    for (n, cut) in input.cuts.iter().take(6).enumerate() {
        let mut end = (at + *cut as usize).min(text.len());
        while !text.is_char_boundary(end) {
            end += 1;
        }
        fields.push((format!("f{n}"), &text[at..end]));
        at = end;
    }
    fields.push(("rest".to_string(), &text[at..]));
    let pairs: Vec<(&str, &str)> = fields.iter().map(|(f, t)| (f.as_str(), *t)).collect();
    let found = find_fields(&pairs, &options);
    check(&found, None);
    for finding in &found {
        let field = finding.field.as_deref().expect("a field finding names its field");
        let text = pairs.iter().find(|(f, _)| *f == field).expect("a known field").1;
        assert!(finding.span.unwrap().slice(text).is_some(), "{finding:?}");
    }
});
