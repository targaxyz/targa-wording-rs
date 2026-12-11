# targa-wording

[![CI](https://github.com/targaxyz/targa-wording-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/targaxyz/targa-wording-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/targa-wording.svg)](https://crates.io/crates/targa-wording)
[![docs.rs](https://docs.rs/targa-wording/badge.svg)](https://docs.rs/targa-wording)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Find the wording of scams and abuse in messages and profile texts, in English, Spanish, Portuguese, Russian and Chinese, in Rust.

Scam texts change their words all the time, but not what they do. An
investment scam promises a sure return per day and moves you to a messenger.
A job scam pays per task and asks for a deposit. A romance scam has a
soldier abroad, quick love and a sudden need for money. This crate does not
keep a list of scam sentences. It knows about 26,600 short terms in five
languages, sorted into 46 signal families ("a sum per day", "asks for a
code", "claims to be the bank", "moves to a messenger"...). A category fires
when enough of its families fire together, so a scam written in words never
seen before is still caught when it does what scams do.

It reads text as people write it to get past a filter: "ｇｕａｒａｎｔｅｅｄ",
"g.u.a.r.a.n.t.e.e.d", "Б.е.з р.и.с.к.а" and "𝐌𝐢 𝐫𝐞𝐢𝐧𝐚" are undone first
([targa-unmask](https://github.com/targaxyz/targa-unmask-rs)). It stays
quiet on honest text that uses the same words: a warning against scams, a
question about one, a quoted message, a real job post, a bank notice that
says "we will never ask for your code", a shop's raffle.

## Install

```sh
cargo add targa-wording
```

Rust 1.71 or later. No `unsafe`. To serialize findings, turn on the `serde`
feature.

## Example

```rust
use targa_wording::{find, Confidence};

let text = "My mentor turned $500 into $9,400 in three weeks. Guaranteed 4% daily, DM me on telegram";
let found = find(text);
assert_eq!(found[0].label, "investment");
assert_eq!(found[0].confidence, Confidence::High);
assert!(found[0].has_reason("signal_guarantee"));
assert!(found[0].has_reason("signal_offplatform"));

// The same request in other words, and in other languages.
assert_eq!(find("Скинь пожалуйста код из смс, он пришел тебе по ошибке")[0].label, "impersonation");
assert_eq!(find("Ganhe R$ 300 por dia curtindo vídeos pelo celular, chama no zap")[0].label, "job");
assert_eq!(find("转1个eth立返2个，限前100名")[0].label, "giveaway");

// A warning that quotes the scam is held at Low and says why.
let found = find("PSA: nobody will \"double your crypto\", it's a scam. Never send to a giveaway address.");
assert!(found.iter().all(|f| f.confidence == Confidence::Low));

// Honest text is left alone.
assert!(find("Our fixed deposit pays 4.1% a year, no guarantees on the fund.").is_empty());
```

`cargo run --example show -- "text"` prints the families, scores and
findings for a text.

## API

| Function | Returns |
|---|---|
| `find(text)` | One `Finding` per category that fires, strongest first. |
| `find_with(text, &Options)` | The same, with a confidence floor or a list of categories. |
| `find_fields(&[(field, text)], &Options)` | For texts that belong together, such as a profile's name, headline and bio: families found in different fields count together, and each finding names the field where its terms weigh most. |
| `score(text)` | `(category, score)` for every category whose anchors fire, highest first. |
| `signals()` | The signal families and the sentence each reason carries. |
| `lexicon_sizes()` | The number of terms per language file. |

`Finding` is the result type shared by the Targa tools
([targa-finding](https://github.com/targaxyz/targa-rs)), re-exported here
with `Kind`, `Confidence`, `Span` and `Reason`. Every finding has
`kind: Kind::Wording` and:

| Field | Meaning |
|---|---|
| `label` | The category: one of the ten below. |
| `value` | The terms that counted, in unmasked form, at most eight, joined by ", ". |
| `span` | Byte range from the first to the last of those terms, in the text you passed (in the field named by `field`, for `find_fields`). |
| `field` | For `find_fields`: the field that holds the span. |
| `confidence` | `Low`, `Medium` or `High`: see [Scores](#scores). |
| `reasons` | `wording_<category>` first, then `signal_<family>` for every family that counted, strongest first, then `quoted` or `warning_context` when the finding is held at `Low`, then `model_score` with the trained model's probability (two decimals) when the model ran. |

```rust
use targa_wording::{find_with, Confidence, Options};

let options = Options::new().min_confidence(Confidence::Medium).categories(["job"]);
let text = "Easy part-time job: like videos from your phone, $150 a day paid daily, text our HR on WhatsApp";
assert_eq!(find_with(text, &options)[0].label, "job");
```

| Option | Default | Meaning |
|---|---|---|
| `min_confidence` | `Low` | Leave out findings below this. |
| `categories` | empty (all) | Report only these categories. |
| `model` | `true` | Combine the rules with the trained model; `false` gives the rules alone. |

Codes do not change between releases; the sentences may.

## Categories

| `label` | What it covers | Anchors (one must fire) |
|---|---|---|
| `investment` | Sure returns, trading signals, account managers, fund recovery. | returns, rate, multiplier, trading, mentor, testimonial, guarantee |
| `job` | Task jobs, paid likes and reviews, reshipping, jobs that ask for a deposit. | job_offer, easy_work, task_pay |
| `romance` | Stock personas, quick love, a hardship that needs money, a move to a messenger. | persona, affection, hardship |
| `giveaway` | Fake giveaways and prizes, "send 1 get 2", fees to claim a prize. | giveaway, winner, send_get, claim |
| `marketplace` | Overpayment, a courier who collects, links to "receive" money, deposits for a viewing. | market_trick |
| `impersonation` | A bank, support team, admin, police or relative who asks for a code, a payment or a transfer. | credential_request, authority, pretext |
| `phishing` | An account threat or a request to verify, with a link. | account_threat, verify_action |
| `adult` | Escort and explicit-content offers, paid private channels. | adult, adult_offer |
| `account_sale` | Accounts, followers, likes and reviews for sale. | account_sale |
| `extortion` | Claims to hold recordings or data, and threats to send them. | extortion_evidence, extortion_threat |

## Signal families

Every term belongs to one family. Signal families carry a weight in each
category (in `data/categories.json`); the others shape the matching.

| Role | Families |
|---|---|
| Signal | `earn` `returns` `amount` `rate` `multiplier` `guarantee` `urgency` `secrecy` `offplatform` `crypto` `trading` `mentor` `testimonial` `pay_ask` `payment_means` `authority` `brand` `credential` `credential_request` `account_threat` `verify_action` `link_word` `link` `delivery` `job_offer` `easy_work` `task_pay` `persona` `affection` `hardship` `giveaway` `winner` `claim` `send_get` `marketplace` `market_trick` `adult` `adult_offer` `account_sale` `bulk` `extortion_evidence` `extortion_threat` `claimed_identity` `pretext` `deadline` `reassurance` |
| Helper | `give_verb` `per_time` `currency` `money_word` `receive_verb` `contact_verb` `messenger` `you_poss` `private_thing` `have_verb` `expose_verb` `condition` `audience` `self_intro` `trade_verb` `account_noun` `fee_noun` `pay_verb`: building blocks for other terms ("`<give_verb> ~ <credential>`", "`<have_verb> ~ <you_poss> <private_thing>`", "`<condition> ~ <expose_verb>`"), never counted alone. |
| Warning | `warning`: "scam", "beware", "is this legit", "if someone DMs you", "is lying", "it's phishing", "we never ask": the text warns, so findings are held at `Low` with `warning_context`. A warning word denied right before it ("not a scam", "no es estafa", 不是骗局) is not a warning but counts as `reassurance`, which scams use. |
| Guard | `honest_job` `honest_dev` `honest_service` `honest_local` `honest_debt` `honest_disclaimer` `honest_joke` `honest_question`: marks of honest text (interviews and a careers page, code talk, "we will never ask", a shop or an office, money between friends such as "my share" or "te debo", a seller's disclaimers such as "no promises" or "refund in 14 days", "lol" or "jaja", a question about a scam). They weigh below zero. |

`link` is not a term: it fires on a web address in the text (a scheme, a
`www.`, or a known ending such as `.com` or `.xyz`; emails and code such as
`el.click()` are left out).

Terms per language file (`common` holds what every language shares: brand
names, wallets, payment apps):

| File | Terms |
|---|---|
| `en.json` | 8,120 |
| `es.json` | 5,158 |
| `pt.json` | 4,644 |
| `ru.json` | 4,386 |
| `zh.json` | 4,009 |
| `common.json` | 305 |

## Scores

A category's score is the sum of the weights of the families that fire,
each family once, plus:

- one point for each anchor that fires twice, on different words;
- one point when the whole input is short (at most eight words, such as a
  display name) and an anchor fires in it;
- the bonuses listed in `categories.json` ("guarantee and returns
  together", "account threat with a link", "persona with a messenger").

Guards subtract. A category needs one of its anchors to fire at all.

**Single words weigh less.** Some families are marked `loose` in
`families.json`: their single words are common in honest text ("address",
"fee", "support", "limited"). A loose family found only through single
words (or one or two Chinese characters) weighs a point less when its weight
is 2 or more; a phrase of two words or more weighs in full.

| Score | Confidence |
|---|---|
| 8 or more | `High` |
| 6 or 7 | `Medium` |
| 4 or 5 | `Low` |

Each category also lists **needs**: families of which one must fire for
`Medium` or `High` (an investment text needs a rate, a multiplier, a
guarantee, a testimonial, a request to pay, a messenger, a link, haste or
secrecy; a phishing text needs a link). Without one the finding stays at
`Low`, however many topic words it holds. Talk about trading is not a scam;
trading plus "4% daily" plus "DM me" is.

Two more rules hold a finding at `Low`:

- **Warnings.** A text that warns against scams (`warning` family) gives
  only `Low` findings, with `warning_context`.
- **Quotes.** Terms inside quotation marks ("…", “…”, «…», 「…」) do not
  count; if the category fires only with them, the finding is `Low`, with
  `quoted`.

**Chinese** in traditional characters is folded to simplified before
matching, so one list covers both.

**Negation.** A signal term right after a negation ("not", "no", "без",
"不", within three words, inside the clause) does not count. Words such as
"never", "nunca", "никогда", 从不, 不会 deny the rest of their sentence, so
"I never ask for your password or a code" counts neither the password nor
the code.

### The trained model

A small linear model (`data/model-v1.bin`, 1.4 MB, embedded) scores the
same words and the rule families found, with a `scam` head and one head per
category. It moves findings by one level:

- **Low to Medium.** It raises `Low`, or nothing, to `Medium`. This needs
  three things together: both the scam head and the category head are
  confident, and at least one signal family of the category fired outside
  quotation marks.
- **Medium to High.** It raises `Medium` to `High` when both heads are very
  confident.
- **Medium to Low.** It lowers `Medium` to `Low` when the scam head is
  confident the text is honest, except on inputs of eight words or fewer.
- **Left alone.** It never touches text that warns, or quoted wording.

The rules alone still reach every level, and `Options::model(false)` turns
the model off. `data/MODEL.md` is the model card. It covers the exact
features and hash (so ports match bit for bit, with the vectors in
`tests/model_vectors.json`), the training data, the training script
`tools/train.py` and the measured rates.

### Use

| Level | What to do with it |
|---|---|
| `High` | Several independent marks of the category, with a request or a lever. Safe to hold or hide a message automatically, or to warn the reader. |
| `Medium` | The category's marks with one lever (a payment, a messenger, a link...). Send to review, or count with other signals such as a contact or a payment address. |
| `Low` | Topic words only, a quote or a warning. Use only with other signals. |

## Measured

Corpora in `tests/` (JSON, so the Python and JavaScript ports can replay
them), all written by hand. `cargo test --test corpus -- --nocapture`
prints the rates and every miss.

All of these corpora are also training data for the bundled model, so with
the model on their rates show fit, not accuracy. Two checks give the
estimate. The first is five folds grouped by source file. The second trains
on everything but a set from a writer who saw neither the rules nor the
other sets, then checks on that set (`data/MODEL.md` has the details).
Figures are wording at `Medium` or more, rules alone → rules with the
model:

| Check | Scam messages | Honest messages | Scam profiles | Honest profiles |
|---|---|---|---|---|
| Five folds, grouped by source, without v3 (18,019 texts) | 41.7% → 64.5% | 3.0% → 2.8% | 44.8% → 70.4% | 3.0% → 1.8% |
| Unseen writer, v3 (600 + 600 messages, 300 + 300 profiles) | 59.2% → 82.5% | 2.5% → 2.8% | 63.7% → 81.0% | 2.3% → 0.3% |

The folds are harder than the other checks because most of their texts
come from a training corpus written to be difficult. Expect about the
unseen-writer figures on text of your own. Put `Medium`
findings in front of a person rather than acting on them alone. `cargo
test` fails if more than 1% of the honest entries of a corpus gives a
finding at medium or high.

## Limits

- **Wording only.** A scam that says nothing scammy ("hi, are you there?"),
  or that is all in a picture or a link, is not found. Run the other Targa
  tools for contacts, links, payment addresses, look-alike names and QR
  codes.
- **Five languages.** Brand names, emoji and crypto words work in any
  language; the rest needs the language's file. Mixed-language text works.
- **Topic words are not scams.** Honest posts about trading, dating,
  giveaways or jobs give `Low` findings; that is by design. Treat `Low` as a
  hint.
- **Short texts.** A display name such as "Crypto Mentor 💰" or "Admin
  Support ✅" gives `Low` at most: too few words to say more.
- **Negation is a heuristic.** "It's not a scam, guaranteed 30% daily" does
  not count "scam" as a warning (the warning word is negated too, which is
  right), but a negation three words before an unrelated term can hide it.
- **Slang moves.** New slang for "my wallet" or "a job" will be missed until
  it is added to a file. Variants made with symbols, spacing and other
  alphabets are undone; new words are not.
- **Spans point at terms**, not at whole sentences.

No function panics and there is no `unsafe` code. Matching is done with a
hand-written index of terms (no regular expressions, no backtracking): each
word is tried against the terms that share its first letters, and a gap
spans at most three words, so the time taken grows in step with the length
of the text. Each text is read up to `MAX_TEXT` (32 KiB).
`tests/pathological.rs` runs 100 kB inputs chosen to break that, and
`fuzz/` holds a fuzz target.

## How it compares

- Keyword lists and regular expressions (and spam filters such as
  [`rspamd`](https://rspamd.com) rules) match fixed phrases. They are easy to
  write and easy to dodge with a new word. This crate scores combinations of
  kinds of words, so a new sentence with the same moves still scores, and
  unmasks disguised letters first.
- Trained classifiers learn from labelled data and can catch what no list
  names, but need data, a model file and care about what they learned. This
  crate is small, explains every finding with stable reason codes, and its
  rules are data anyone can read and change. The two fit together. No
  comparison of rates was made.

## Dependencies

- [`targa-finding`](https://github.com/targaxyz/targa-rs): the result type,
  shared with the other Targa tools. No dependencies of its own.
- [`targa-unmask`](https://github.com/targaxyz/targa-unmask-rs): undoes
  disguised text before matching, and maps spans back.
- [`serde`](https://crates.io/crates/serde), optional, through the `serde`
  feature.

No regular expression engine and no JSON crate: the matcher and the reader
for the rule files (`src/json.rs`) are part of the crate. `serde_json` is
used by the tests only.

## Data files

The rules are data. They live under `data/`, are embedded when the crate is
built, and are checked by the build script: a mistake fails the build with
the file and the term. **Adding a language, a term or a family needs no
Rust**: edit a file, add an entry to a corpus under `tests/`, run `cargo
test`.

**`data/model-v1.bin`**: the trained model, with its card in
`data/MODEL.md`. `tools/dataset.py`, `tools/train.py` and `tools/vectors.py`
rebuild it and its reference vectors.

**`data/families.json`**: each family's `role` (`signal`, `helper`,
`warning`, `guard`) and the sentence its reason carries.

**`data/categories.json`**: per category, its `detail` sentence, `anchors`,
`weights` (family to points; guards below zero), `needs`, optional
`bonuses` (`{"all": [...], "points": n}`) and `thresholds` (`low`,
`medium`, `high`).

**`data/lexicon/<language>.json`**: `negations` (one word each) and `terms`,
family to a list of terms. Terms are matched word by word, without regard to
case or accents, on the unmasked text; Chinese is matched character by
character (a term needs two characters or more).

| Syntax | Matches | Example |
|---|---|---|
| `word` | The whole word. | `guaranteed` |
| `stem*` | Words that start with the stem (four letters or more). | `заработ*` |
| `{n}` | A number ("50", "1,000", "50 000", "0.5"). | `{n} tasks a day` |
| `{$}` | A number with a currency sign next to it. | `earn {$} daily` |
| `{%}` | A number with a percent sign. | `{%} daily` |
| `{x}` | A multiplier ("x10", "10x", "×2"). | `{x} profit*` |
| `~` | A gap of up to three words, never across a sentence end or a negation. | `send ~ <receive_verb> ~ back` |
| `<family>` | Any term of that family (no nesting). | `<give_verb> ~ <credential>` |

Write numbers as `{n}`, not digits. Words that are ordinary in honest text
("free", "official", "love") belong in phrases, not alone.

The corpora are JSON arrays. A scam entry is
`{"id", "lang", "expect", "field", "disguise", "text"}`; an honest one
`{"id", "lang", "near", "field", "why", "text"}`, where `near` names the
category it resembles. The profile corpora and honest lines are a copy of
[targa-testdata](https://github.com/targaxyz/targa-testdata).

## Development

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo +1.71 test --locked --all-features             # the oldest supported Rust
cargo +nightly fuzz run find -- -max_total_time=60   # needs cargo-fuzz
cargo test --test corpus -- --nocapture              # the rates and every miss
cargo test --test corpus -- --ignored --nocapture    # the set-aside split, by language
```

## Licence

MIT, see [LICENSE](LICENSE).

Built and used by [Targa](https://targa.dev)
