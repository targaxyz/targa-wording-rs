//! The bundled model reproduces the reference vectors that the ports check
//! against, and the model can be turned off.
use serde_json::Value;
use targa_wording::{find_with, training, Options};

#[test]
fn reference_vectors() {
    let path = format!("{}/tests/model_vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let model = std::fs::read(format!("{}/data/model-v1.bin", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let bits = training::bundled_bits().unwrap();
    let vectors = v["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 200);
    for vector in vectors {
        let owned: Vec<(Option<String>, String)> = vector["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (f[0].as_str().map(str::to_owned), f[1].as_str().unwrap().to_owned()))
            .collect();
        let parts: Vec<(Option<&str>, &str)> = owned.iter().map(|(f, t)| (f.as_deref(), t.as_str())).collect();
        let scores: Vec<i64> = training::scores(&model, &parts)
            .unwrap()
            .into_iter()
            .map(|(_, s)| i64::from(s))
            .collect();
        let expected: Vec<i64> = vector["scores"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_i64().unwrap())
            .collect();
        assert_eq!(scores, expected, "{:?}", vector["fields"]);
        if let Some(features) = vector.get("features") {
            let expected: Vec<u64> = features
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_u64().unwrap())
                .collect();
            let got: Vec<u64> = training::features(&parts, bits).into_iter().map(u64::from).collect();
            assert_eq!(got, expected);
        }
    }
}

#[test]
fn model_reason_and_switch() {
    let text = "I'm a widowed engineer on an offshore rig, I feel we are meant to be. Rarely here, text me on WhatsApp";
    let with = find_with(text, &Options::default());
    assert!(with.iter().all(|f| f.has_reason("model_score")));
    let without = find_with(text, &Options::default().model(false));
    assert!(without.iter().all(|f| !f.has_reason("model_score")));
}
