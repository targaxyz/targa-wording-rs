//! Inputs built to make a careless matcher slow. A text is read up to
//! `MAX_TEXT` bytes, every word is tried against the terms that share its
//! first letters, and a gap spans at most three words, so 100 kB of any of
//! these takes milliseconds. The limits leave room for a slow machine.

use std::time::{Duration, Instant};

use targa_wording::{find, find_fields, score, Confidence, Options, MAX_TEXT};

const SIZE: usize = 100_000;
const LIMIT: Duration = Duration::from_secs(2);

fn fill(piece: &str, size: usize) -> String {
    piece.repeat(size / piece.len() + 1)
}

const PIECES: &[&str] = &[
    // Runs of one thing.
    "a",
    "a ",
    "1",
    "1 ",
    "1x ",
    "x1 ",
    "$1 ",
    "1% ",
    "1,000 ",
    "1 000 ",
    ".",
    ". ",
    ",",
    "\n",
    "\"",
    "« ",
    "“",
    "a.com ",
    "www.",
    "https://",
    "一",
    "不",
    "😀",
    "❤️ ",
    "\u{200b}",
    "１",
    // Words the rule files know, so every term with that start is tried.
    "send ",
    "send me ",
    "guaranteed ",
    "profit ",
    "not ",
    "never ",
    "scam ",
    "investment ",
    "double your ",
    "code ",
    "verify your account ",
    "gana ",
    "inversión ",
    "pix ",
    "ganhe ",
    "заработок ",
    "не ",
    "код ",
    "收益",
    "转账",
    "加微信",
    "稳赚",
    "send 1 get 2 ",
    "earn $100 daily ",
];

#[test]
fn long_inputs_finish_fast() {
    for piece in PIECES {
        let input = fill(piece, SIZE);
        let start = Instant::now();
        let found = find(&input);
        score(&input);
        let took = start.elapsed();
        assert!(took < LIMIT, "{piece:?} repeated took {took:?}");
        assert!(found.len() <= targa_wording::CATEGORIES.len());
        for f in &found {
            let span = f.span.expect("every finding has a span");
            assert!(span.end <= MAX_TEXT + 4, "{piece:?}: a span past the bound");
            assert!(span.slice(&input).is_some());
        }
    }
}

#[test]
fn many_fields_finish_fast() {
    let text = fill("guaranteed profit, send me $100 ", 4_000);
    let fields: Vec<(&str, &str)> = (0..40).map(|_| ("bio", text.as_str())).collect();
    let start = Instant::now();
    let found = find_fields(&fields, &Options::new().min_confidence(Confidence::Low));
    assert!(start.elapsed() < LIMIT * 4);
    assert!(found.len() <= targa_wording::CATEGORIES.len());
}

#[test]
fn one_long_token_of_each_kind() {
    for c in ['a', '1', '一', '.', '@', 'я', '１', '٣', 'é', '$', '%', 'x'] {
        let input: String = std::iter::repeat(c).take(SIZE).collect();
        let start = Instant::now();
        find(&input);
        assert!(start.elapsed() < LIMIT, "{c:?}");
    }
}
