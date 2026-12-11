//! Helper for `tools/train.py`: reads JSON lines `{"fields": [[name or null, text], ...]}`
//! on stdin and writes one line per input.
//!
//! - `model_tool features BITS`: the active feature buckets, space separated.
//! - `model_tool scores MODEL`: the integer head scores, as a JSON array.
//! - `model_tool findings MODEL`: `{"model": [...], "rules": [...]}`, each a list of
//!   `[category, confidence]` (MODEL `-` uses the bundled model).
use std::io::{BufRead, BufWriter, Write};

use serde_json::Value;
use targa_wording::{training, Finding, Options};

fn parts(line: &str) -> Vec<(Option<String>, String)> {
    let v: Value = serde_json::from_str(line).expect("a JSON line");
    v["fields"]
        .as_array()
        .expect("fields")
        .iter()
        .map(|f| (f[0].as_str().map(str::to_owned), f[1].as_str().unwrap_or("").to_owned()))
        .collect()
}

fn brief(found: &[Finding]) -> Value {
    Value::Array(
        found
            .iter()
            .map(|f| serde_json::json!([f.label, f.confidence.to_string()]))
            .collect(),
    )
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    let arg = args.get(1).cloned().unwrap_or_default();
    let bytes = if mode == "features" || arg == "-" {
        Vec::new()
    } else {
        std::fs::read(&arg).expect("a model file")
    };
    let stdout = std::io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin");
        let owned = parts(&line);
        let parts: Vec<(Option<&str>, &str)> = owned.iter().map(|(f, t)| (f.as_deref(), t.as_str())).collect();
        match mode {
            "features" => {
                let bits: u8 = arg.parse().expect("hash bits");
                let f = training::features(&parts, bits);
                let s: Vec<String> = f.iter().map(u32::to_string).collect();
                writeln!(out, "{}", s.join(" ")).unwrap();
            }
            "scores" => {
                let s = training::scores(&bytes, &parts).expect("model");
                let v: Vec<i32> = s.into_iter().map(|(_, x)| x).collect();
                writeln!(out, "{}", serde_json::to_string(&v).unwrap()).unwrap();
            }
            "findings" => {
                let with = if arg == "-" {
                    run_bundled(&parts)
                } else {
                    training::find_with_model(&bytes, &parts, &Options::default()).expect("model")
                };
                let rules = run_rules(&parts);
                writeln!(
                    out,
                    "{}",
                    serde_json::json!({"model": brief(&with), "rules": brief(&rules)})
                )
                .unwrap();
            }
            _ => panic!("modes: features BITS | scores MODEL | findings MODEL"),
        }
    }
}

fn run_bundled(parts: &[(Option<&str>, &str)]) -> Vec<Finding> {
    let fields: Vec<(&str, &str)> = parts.iter().map(|(f, t)| (f.unwrap_or("text"), *t)).collect();
    if parts.len() == 1 && parts[0].0.is_none() {
        targa_wording::find(parts[0].1)
    } else {
        targa_wording::find_fields(&fields, &Options::default())
    }
}

fn run_rules(parts: &[(Option<&str>, &str)]) -> Vec<Finding> {
    let fields: Vec<(&str, &str)> = parts.iter().map(|(f, t)| (f.unwrap_or("text"), *t)).collect();
    let options = Options::default().model(false);
    if parts.len() == 1 && parts[0].0.is_none() {
        targa_wording::find_with(parts[0].1, &options)
    } else {
        targa_wording::find_fields(&fields, &options)
    }
}
