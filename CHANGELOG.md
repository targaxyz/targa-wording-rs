# Changelog

All notable changes to this crate are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
