"""Gathers the labelled examples the model is trained and checked on, as
JSON lines: {id, source, lang, kind, scam, category, fields}.

  python3 tools/dataset.py OUT.jsonl [EXTRA_DIR ...]

Always reads the corpora under tests/ (build, set-aside, profiles, honest
lines). Each EXTRA_DIR holds files in the released-set layout:
messages_scam.json, messages_honest.json, profiles_scam.json,
profiles_honest.json (any of them), or more files of the same shapes whose
names start with messages_ or profiles_ and end in _scam.json or
_honest.json. Standard library only.
"""
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROFILE_FIELDS = ("display_name", "headline", "bio")


def profile_fields(p):
    return [[f, p.get(f) or ""] for f in PROFILE_FIELDS if p.get(f)]


def first(expect):
    if isinstance(expect, list):
        return expect[0] if expect else None
    return expect


def internal():
    tests = os.path.join(ROOT, "tests")
    for split in ("build", "setaside"):
        for path in sorted(glob.glob(os.path.join(tests, split, "*.json"))):
            name = os.path.basename(path)[:-5]
            scam = name.endswith("_scam")
            for e in json.load(open(path, encoding="utf-8")):
                field = e.get("field", "message")
                fields = [[None if field == "message" else field, e["text"]]]
                yield dict(id=e["id"], source=f"{split}/{name}", lang=e["lang"], kind="message" if field == "message" else "profile",
                           scam=int(scam), category=first(e.get("expect")) if scam else None, fields=fields)
    for path in sorted(glob.glob(os.path.join(tests, "profiles", "*.json"))):
        name = os.path.basename(path)[:-5]
        scam = name.startswith("scam")
        for e in json.load(open(path, encoding="utf-8")):
            yield dict(id=e["id"], source=f"profiles/{name}", lang=e["lang"], kind="profile", scam=int(scam),
                       category=first(e.get("expect")) if scam else None, fields=profile_fields(e["profile"]))
    for name in ("contacts_innocents", "contacts_innocents_2"):
        for i, e in enumerate(json.load(open(os.path.join(tests, "honest", name + ".json"), encoding="utf-8"))):
            yield dict(id=f"{name}-{i}", source=f"honest/{name}", lang=e.get("lang", "en"), kind="message", scam=0,
                       category=None, fields=[[None, e["text"]]])
    lines = json.load(open(os.path.join(tests, "honest", "links_innocent.json"), encoding="utf-8"))["lines"]
    for i, t in enumerate(lines):
        yield dict(id=f"links-{i}", source="honest/links_innocent", lang="en", kind="message", scam=0, category=None,
                   fields=[[None, t]])


def external(directory):
    tag = os.path.basename(os.path.normpath(directory))
    for path in sorted(glob.glob(os.path.join(directory, "*.json"))):
        name = os.path.basename(path)[:-5]
        if not (name.startswith(("messages", "profiles")) and name.endswith(("_scam", "_honest"))):
            continue
        scam = name.endswith("_scam")
        kind = "message" if name.startswith("messages") else "profile"
        data = json.load(open(path, encoding="utf-8"))
        if isinstance(data, dict):
            data = data.get("items", [])
        for e in data:
            fields = [[None, e["text"]]] if kind == "message" else profile_fields(e.get("profile", e))
            yield dict(id=e["id"], source=f"{tag}/{name}", lang=e.get("lang", "en"), kind=kind, scam=int(scam),
                       category=e.get("category") if scam else None, fields=fields)


def main():
    out, extra = sys.argv[1], sys.argv[2:]
    seen = set()
    n = 0
    with open(out, "w", encoding="utf-8") as f:
        for gen in [internal()] + [external(d) for d in extra]:
            for e in gen:
                key = (e["source"], e["id"])
                if key in seen or not any(t for _, t in e["fields"]):
                    continue
                seen.add(key)
                f.write(json.dumps(e, ensure_ascii=False) + "\n")
                n += 1
    print(n, "examples")


if __name__ == "__main__":
    main()
