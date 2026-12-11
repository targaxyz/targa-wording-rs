//! Prints what `find` finds in a text, the score of each category and the
//! families behind them.
//!
//!     cargo run --example show -- "Guaranteed 4% daily, DM me on telegram"

fn main() {
    let text = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    for (category, score) in targa_wording::score(&text) {
        println!("score {category:<14} {score}");
    }
    for (family, words) in targa_wording::explain(&text) {
        println!("  {family:<20} {words:?}");
    }
    for f in targa_wording::find(&text) {
        let written = f.span.and_then(|s| s.slice(&text)).unwrap_or("");
        let reasons: Vec<&str> = f.reasons.iter().map(|r| r.code.as_str()).collect();
        println!(
            "{:<14} {:<7} {:?} [{}] {:?}",
            f.label,
            f.confidence,
            f.value,
            reasons.join(", "),
            written
        );
    }
}
