"""Trains the wording model and checks it.

Needs Python 3.12 with the versions in tools/requirements.txt, and cargo
(features and checks run through examples/model_tool.rs, so Python never
re-implements the tokenizer).

  python3 tools/dataset.py data.jsonl [EXTRA_DIR ...]     # gather examples
  python3 tools/train.py train data.jsonl data/model-v1.bin
  python3 tools/train.py cv data.jsonl                     # 5 folds, grouped by source file
  python3 tools/train.py holdout data.jsonl PREFIX         # train without sources starting
                                                           # with PREFIX, check on them

Same data and versions give the same model bytes: the solver is
deterministic (L-BFGS, fixed start at zero, fixed iteration cap), examples
are sorted by (source, id), and nothing is random.
"""
import json
import math
import os
import subprocess
import sys
import tempfile
import zlib
from collections import Counter, defaultdict

import numpy as np
import scipy.optimize
import scipy.sparse as sp

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import modelfile  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATEGORIES = ["investment", "job", "romance", "giveaway", "marketplace",
              "impersonation", "phishing", "adult", "account_sale", "extortion"]
HEADS = ["scam"] + CATEGORIES

# Settings, chosen with `cv` (see data/MODEL.md).
BITS = 17
L2 = 3.0            # penalty on the squared weights, per head
MAX_ITER = 300
# Probabilities turned into integer thresholds in the model file.
SCAM_RAISE, CAT_RAISE = 0.85, 0.50
SCAM_HIGH, CAT_HIGH = 0.95, 0.80
SCAM_DEMOTE = 0.50
FOLDS = 5
# Overrides for experiments (TWM_L2=0.5 ...); the defaults above are the model's.
for _name in ("BITS", "L2", "SCAM_RAISE", "CAT_RAISE", "SCAM_HIGH", "CAT_HIGH", "SCAM_DEMOTE"):
    if os.environ.get("TWM_" + _name):
        globals()[_name] = type(globals()[_name])(os.environ["TWM_" + _name])


def tool():
    subprocess.run(["cargo", "build", "-q", "--release", "--example", "model_tool"], cwd=ROOT, check=True)
    return os.path.join(ROOT, "target", "release", "examples", "model_tool")


def load(path):
    rows = [json.loads(line) for line in open(path, encoding="utf-8")]
    rows.sort(key=lambda r: (r["source"], r["id"]))
    return rows


def run_tool(binary, args, rows):
    payload = "".join(json.dumps({"fields": r["fields"]}, ensure_ascii=False) + "\n" for r in rows)
    out = subprocess.run([binary] + args, input=payload.encode(), capture_output=True, check=True)
    return out.stdout.decode().splitlines()


def matrix(binary, rows, bits):
    lines = run_tool(binary, ["features", str(bits)], rows)
    indptr, indices = [0], []
    for line in lines:
        cols = [int(x) for x in line.split()] if line else []
        indices.extend(cols)
        indptr.append(len(indices))
    data = np.ones(len(indices), dtype=np.float64)
    return sp.csr_matrix((data, np.array(indices, dtype=np.int64), np.array(indptr)), shape=(len(rows), 1 << bits))


def labels(rows):
    y = np.zeros((len(rows), len(HEADS)))
    for i, r in enumerate(rows):
        y[i, 0] = r["scam"]
        if r["scam"] and r["category"] in CATEGORIES:
            y[i, 1 + CATEGORIES.index(r["category"])] = 1
    return y


def fit_head(X, y):
    """L2 logistic regression with balanced class weights, by L-BFGS from zero."""
    n, d = X.shape
    pos = max(y.sum(), 1.0)
    neg = max(n - y.sum(), 1.0)
    sw = np.where(y > 0, n / (2 * pos), n / (2 * neg))
    Xt = X.T.tocsr()

    def f(theta):
        w, b = theta[:d], theta[d]
        z = np.clip(X @ w + b, -50, 50)
        # log(1 + exp(-s z)) with s in {-1, +1}, stable.
        s = 2 * y - 1
        m = -s * z
        loss = np.where(m > 0, m + np.log1p(np.exp(-m)), np.log1p(np.exp(m)))
        p = 1 / (1 + np.exp(-z))
        g = sw * (p - y)
        value = (sw * loss).sum() + 0.5 * L2 * (w @ w)
        grad = np.empty(d + 1)
        grad[:d] = Xt @ g + L2 * w
        grad[d] = g.sum()
        return value, grad

    res = scipy.optimize.minimize(f, np.zeros(d + 1), jac=True, method="L-BFGS-B",
                                  options={"maxiter": MAX_ITER, "maxcor": 10})
    return res.x[:d], res.x[d]


def logit(p):
    return math.log(p / (1 - p))


def build(X, Y, path):
    heads, rows = [], []
    for k, name in enumerate(HEADS):
        w, b = fit_head(X, Y[:, k])
        scale = float(np.float32(max(np.abs(w).max(), 1e-6) / 127.0))
        q = np.clip(np.rint(w / scale), -127, 127).astype(np.int8)
        bias = int(round(b / scale))
        raise_p, high_p = (SCAM_RAISE, SCAM_HIGH) if k == 0 else (CAT_RAISE, CAT_HIGH)
        heads.append(dict(
            name=name, scale=scale, bias=bias,
            **{"raise": int(math.ceil(logit(raise_p) / scale)),
               "high": int(math.ceil(logit(high_p) / scale)),
               "demote": int(math.ceil(logit(SCAM_DEMOTE) / scale)) if k == 0 else -2**31}))
        rows.append(q.tobytes())
    return modelfile.write(path, BITS, heads, rows)


def train(data, out):
    binary = tool()
    rows = load(data)
    X = matrix(binary, rows, BITS)
    size = build(X, labels(rows), out)
    print(f"{len(rows)} examples, {X.nnz} active features, model {size} bytes -> {out}")


# Checking -----------------------------------------------------------------

LEVEL = {"low": 1, "medium": 2, "high": 3}


def at_least(found, level=2):
    return any(LEVEL[c] >= level for _, c in found)


def right(found, category, level=2):
    return any(lab == category and LEVEL[c] >= level for lab, c in found)


def check(binary, model, rows):
    out = run_tool(binary, ["findings", model], rows)
    return [json.loads(line) for line in out]


def report(rows, results, title):
    print(f"== {title} ({len(rows)} examples)")
    for kind in ("message", "profile"):
        for mode in ("rules", "model"):
            sc = [(r, x[mode]) for r, x in zip(rows, results) if r["kind"] == kind and r["scam"]]
            ho = [(r, x[mode]) for r, x in zip(rows, results) if r["kind"] == kind and not r["scam"]]
            if not sc and not ho:
                continue
            caught = sum(at_least(f) for _, f in sc)
            cat = sum(right(f, r["category"]) for r, f in sc)
            anyl = sum(at_least(f, 1) for _, f in sc)
            alarms = sum(at_least(f) for _, f in ho)
            print(f"  {kind:8} {mode:6} scam medium+ {pct(caught, len(sc))} (right category {pct(cat, len(sc))}, any level {pct(anyl, len(sc))}) | honest medium+ {pct(alarms, len(ho))} ({alarms}/{len(ho)})")
        by = defaultdict(lambda: [0, 0, 0, 0])
        for r, x in zip(rows, results):
            if r["kind"] != kind:
                continue
            key = r["lang"]
            if r["scam"]:
                by[key][0] += 1
                by[key][1] += at_least(x["model"])
            else:
                by[key][2] += 1
                by[key][3] += at_least(x["model"])
        if by:
            print("    by language (model): " + ", ".join(
                f"{k} {pct(v[1], v[0])} / honest {pct(v[3], v[2])}" for k, v in sorted(by.items())))
        cats = defaultdict(lambda: [0, 0])
        for r, x in zip(rows, results):
            if r["kind"] == kind and r["scam"]:
                cats[r["category"]][0] += 1
                cats[r["category"]][1] += at_least(x["model"])
        if cats:
            print("    by category (model): " + ", ".join(f"{k} {v[1]}/{v[0]}" for k, v in sorted(cats.items(), key=lambda kv: str(kv[0]))))


def pct(a, n):
    return f"{100 * a / n:.1f}%" if n else "-"


def group(row, sizes):
    """The CV group of an example: its source file. A file of more than
    1,000 examples (the training corpus) is cut into FOLDS groups by a
    CRC-32 of the id, so that no fold holds all of one kind of example."""
    if sizes[row["source"]] > 1000:
        return f"{row['source']}#{zlib.crc32(row['id'].encode()) % FOLDS}"
    return row["source"]


def folds(rows):
    """Groups to folds: largest first, each to the smallest fold."""
    sizes = Counter(r["source"] for r in rows)
    groups = [group(r, sizes) for r in rows]
    gsizes = Counter(groups)
    load_ = [0] * FOLDS
    fold_of = {}
    for g, n in sorted(gsizes.items(), key=lambda kv: (-kv[1], kv[0])):
        k = min(range(FOLDS), key=lambda i: (load_[i], i))
        fold_of[g] = k
        load_[k] += n
    return [fold_of[g] for g in groups]


def cv(data):
    binary = tool()
    rows = load(data)
    X = matrix(binary, rows, BITS)
    Y = labels(rows)
    assign = np.array(folds(rows))
    results = [None] * len(rows)
    with tempfile.TemporaryDirectory() as tmp:
        for k in range(FOLDS):
            train_idx = np.where(assign != k)[0]
            test_idx = np.where(assign == k)[0]
            path = os.path.join(tmp, f"fold{k}.bin")
            build(X[train_idx], Y[train_idx], path)
            out = check(binary, path, [rows[i] for i in test_idx])
            for i, x in zip(test_idx, out):
                results[i] = x
            print(f"fold {k}: {sorted({rows[i]['source'] for i in test_idx})}")
    report(rows, results, f"{FOLDS}-fold, grouped by source file")
    for source in sorted({r["source"] for r in rows}):
        idx = [i for i, r in enumerate(rows) if r["source"] == source]
        sub = [rows[i] for i in idx]
        m = sum(at_least(results[i]["model"]) for i in idx)
        ru = sum(at_least(results[i]["rules"]) for i in idx)
        print(f"  {source:45} medium+ rules {pct(ru, len(idx))} model {pct(m, len(idx))} (n={len(sub)})")


def holdout(data, prefix, keep=None):
    binary = tool()
    rows = load(data)
    X = matrix(binary, rows, BITS)
    Y = labels(rows)
    test = np.array([r["source"].startswith(prefix) for r in rows])
    path = keep or os.path.join(tempfile.mkdtemp(), "holdout.bin")
    build(X[~test], Y[~test], path)
    sub = [r for r, t in zip(rows, test) if t]
    report(sub, check(binary, path, sub), f"trained without {prefix}*, checked on it")


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "train":
        train(sys.argv[2], sys.argv[3])
    elif cmd == "cv":
        cv(sys.argv[2])
    elif cmd == "holdout":
        holdout(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None)
    else:
        sys.exit(__doc__)
