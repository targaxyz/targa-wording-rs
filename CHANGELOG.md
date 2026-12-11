# Changelog

All notable changes to this crate are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- A trained model (`data/model-v1.bin`, 1.4 MB, embedded and checked by
  checksum; trained on 19,819 synthetic texts). It is a linear model over hashed character n-grams, words,
  word pairs and rule families, with int8 weights and 11 heads (scam and
  the ten categories). It raises `Low` to `Medium` when it is confident and
  a signal of the category fired, raises `Medium` to `High` when it is very
  confident, and lowers `Medium` to `Low` on long texts it finds honest.
  Findings carry a `model_score` reason. `Options::model(false)` gives the
  rules alone.
- `data/MODEL.md` (model card and exact scoring for ports),
  `tests/model_vectors.json` (200 inputs with expected integer scores),
  `tools/dataset.py`, `tools/train.py`, `tools/vectors.py` and
  `examples/model_tool.rs`.

### Changed

- Single words of `loose` families (words common in honest text such as
  "address", "fee", "support") weigh a point less than phrases when their
  family weighs 2 or more.
- A denied warning ("not a scam", "no es pirámide", 不是骗局) is no longer
  a warning; it counts as the new `reassurance` family.
- Traditional Chinese is folded to simplified before matching.
- Warnings cover more of how people warn: "is lying", "it's phishing",
  "if someone DMs you", "we never ask", "only announced in", in all five
  languages.
- Extortion needs a lever (a request to pay, a deadline, a threat, a
  messenger) before `Medium`; impersonation also accepts an account threat,
  secrecy or a messenger.
- Ambiguous single words removed or turned into phrases ("full",
  "address", "loan", "limited", "mercado", "per month" and others).

### Added

- Guard families `honest_debt` (money between friends: "my share", "te
  debo", "房租"), `honest_disclaimer` ("no promises", "refund in 14 days",
  "not financial advice") and `honest_joke` ("lol", "jaja", "哈哈").
- Signal families `claimed_identity` ("this is the bank", "soy del SAT")
  and `reassurance`; helper families that build threats, claims and asks
  from parts (`<have_verb> ~ <you_poss> <private_thing>`,
  `<condition> ~ <expose_verb>`, `<trade_verb> ~ <account_noun>`,
  `<pay_verb> ~ <fee_noun>`).
- About 3,600 terms by concept: extortion, account sales, impersonated
  authorities, romance personas and asks, off-app marketplace deals, job
  fees and parcel mules, adult offers, parcel-fee and wallet-sync phishing.

## [0.1.0] - 2026-12-11

### Added

- `find`, `find_with`, `find_fields` and `score`: the wording of scams and
  abuse in ten categories (investment, job, romance, giveaway, marketplace,
  impersonation, phishing, adult, account_sale, extortion), as
  `Kind::Wording` findings with `wording_<category>` and `signal_<family>`
  reasons.
- 44 signal families and about 23,000 terms in English, Spanish,
  Portuguese, Russian and Chinese, with stems, numbers, sums, percentages,
  multipliers, gaps and family references, embedded at build time and
  checked by the build script.
- Honest-text rules: negation (and sentence-wide "never"), quotes, warnings,
  and guard families for job posts, development talk, service notices,
  shops and questions about scams.
- Disguised text is read through targa-unmask; spans point into the text as
  written.
- Corpora: a building split and a set-aside split in five languages, the
  profile corpora and honest lines of targa-testdata; pathological-input
  tests and a fuzz target.
