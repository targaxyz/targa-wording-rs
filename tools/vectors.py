"""Writes tests/model_vectors.json: 200 inputs from the corpora under tests/
with the integer head scores the bundled model gives them, so the ports
can check they reproduce the model bit for bit (the first 20 also carry
their feature buckets). Run after training: python3 tools/vectors.py"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import modelfile  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    inputs = []
    for split in ("build", "setaside"):
        for lang in ("en", "es", "pt", "ru", "zh"):
            for kind in ("scam", "honest"):
                data = json.load(open(os.path.join(ROOT, "tests", split, f"{lang}_{kind}.json"), encoding="utf-8"))
                step = 10 if split == "build" else 8
                for e in data[::step][:5 if split == "setaside" else 10]:
                    inputs.append([[None, e["text"]]])
    profiles = json.load(open(os.path.join(ROOT, "tests", "profiles", "scam_profiles_2.json"), encoding="utf-8"))
    for e in profiles[:: max(1, len(profiles) // 50)]:
        if len(inputs) >= 200:
            break
        p = e["profile"]
        inputs.append([[f, p[f]] for f in ("display_name", "headline", "bio") if p.get(f)])
    inputs = inputs[:200]
    subprocess.run(["cargo", "build", "-q", "--release", "--example", "model_tool"], cwd=ROOT, check=True)
    tool = os.path.join(ROOT, "target", "release", "examples", "model_tool")
    payload = "".join(json.dumps({"fields": f}, ensure_ascii=False) + "\n" for f in inputs).encode()
    model = os.path.join(ROOT, "data", "model-v1.bin")
    scores = subprocess.run([tool, "scores", model], input=payload, capture_output=True, check=True).stdout.decode().splitlines()
    bits = open(model, "rb").read()[5]
    feats = subprocess.run([tool, "features", str(bits)], input=payload, capture_output=True, check=True).stdout.decode().splitlines()
    data = open(model, "rb").read()
    out = {
        "model": "data/model-v1.bin",
        "checksum": f"{modelfile.checksum(data[:-4]):08x}",
        "heads": ["scam", "investment", "job", "romance", "giveaway", "marketplace",
                  "impersonation", "phishing", "adult", "account_sale", "extortion"],
        "vectors": [],
    }
    for i, (fields, s, f) in enumerate(zip(inputs, scores, feats)):
        v = {"fields": fields, "scores": json.loads(s)}
        if i < 20:
            v["features"] = [int(x) for x in f.split()]
        out["vectors"].append(v)
    with open(os.path.join(ROOT, "tests", "model_vectors.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    print(len(out["vectors"]), "vectors")


if __name__ == "__main__":
    main()
