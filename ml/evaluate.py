#!/usr/bin/env python3
"""Scores scanner output against CredData's labels, row by row, on the held-out repositories.

    hushhound scan --no-git --exit-zero --format json --output hh.json CredData/data
    gitleaks dir CredData/data -f json -r gl.json --exit-code 0
    noseyparker scan -d np.ds --git-history none CredData/data && noseyparker report -d np.ds -f json -o np.json
    kingfisher scan CredData/data --no-validate --git-history none -f jsonl -o kf.jsonl
    trufflehog filesystem CredData/data --no-verification --json > th.jsonl
    python3 ml/evaluate.py --meta CredData/meta --data CredData/data --hushhound hh.json \
        [--gitleaks gl.json] [--trufflehog th.jsonl] [--noseyparker np.json] [--kingfisher kf.jsonl]
        [--split test|validation|all]

A labeled row counts as found when any reported line falls inside it. A reported line counts
as a false positive when it is labeled false or not labeled at all; lines labeled X (unclear)
are ignored. "Without UUID" leaves out CredData's UUID category, which is mostly plain record
IDs that no scanner should report. The split is the one ml/train.py uses: sha256 of the
repository ID mod 10, 0-5 training, 6 validation, 7-9 test.
"""
import argparse, collections, csv, glob, hashlib, json, os

ap = argparse.ArgumentParser()
ap.add_argument("--meta", required=True); ap.add_argument("--data", required=True)
ap.add_argument("--hushhound", action="append", default=[], help="NAME=FILE or FILE; repeatable")
ap.add_argument("--gitleaks"); ap.add_argument("--trufflehog")
ap.add_argument("--noseyparker", help="noseyparker report -f json output")
ap.add_argument("--kingfisher", help="kingfisher scan -f jsonl output")
ap.add_argument("--split", default="test", choices=["test", "validation", "development", "all"])
a = ap.parse_args()

def bucket(p): return int(hashlib.sha256(p.split("/")[0].encode()).hexdigest(), 16) % 10
parts = {"test": {7, 8, 9}, "validation": {6}, "development": set(range(7)), "all": set(range(10))}[a.split]
data = os.path.abspath(a.data) + "/"

rows, by_file = [], collections.defaultdict(list)
for f in glob.glob(os.path.join(a.meta, "*.csv")):
    for r in csv.DictReader(open(f)):
        p = r["FilePath"][len("data/"):]
        if bucket(p) in parts and os.path.exists(data + p):
            row = (p, int(r["LineStart"]), int(r["LineEnd"]), r["GroundTruth"], r["Category"])
            rows.append(row); by_file[p].append(row)

def rel(p):
    p = os.path.abspath(p) if os.path.isabs(p) else p
    return p[len(data):] if p.startswith(data) else p

def hh(fn):
    out = set()
    for f in json.load(open(fn)):
        for ln in f.get("lines") or ([f["line"]] if f.get("line") else []):
            out.add((f["file"], ln))
    return out

def score(found, no_uuid):
    tp, fp = set(), 0
    for p, ln in found:
        if bucket(p) not in parts: continue
        hit = [r for r in by_file.get(p, []) if r[1] <= ln <= r[2]]
        if any(r[3] == "T" for r in hit): tp.update(r for r in hit if r[3] == "T")
        elif not any(r[3] == "X" for r in hit): fp += 1
    pos = [r for r in rows if r[3] == "T" and not (no_uuid and r[4] == "UUID")]
    t = len([r for r in tp if not (no_uuid and r[4] == "UUID")])
    P = t / (t + fp) if t + fp else 0; R = t / len(pos) if pos else 0
    return P, R, 2 * P * R / (P + R) if P + R else 0, t, fp

tools = []
for spec in a.hushhound:
    name, _, fn = spec.rpartition("=")
    tools.append((name or "hushhound", hh(fn)))
if a.gitleaks:
    tools.append(("gitleaks", {(rel(f["File"]), f["StartLine"]) for f in json.load(open(a.gitleaks))}))
if a.trufflehog:
    th = set()
    for l in open(a.trufflehog):
        if l.startswith('{"SourceMetadata"'):
            x = json.loads(l)["SourceMetadata"]["Data"]["Filesystem"]; th.add((rel(x["file"]), x.get("line", 0)))
    tools.append(("trufflehog", th))
if a.noseyparker:
    np_ = set()
    for f in json.load(open(a.noseyparker)):
        for m in f["matches"]:
            ln = m["location"]["source_span"]["start"]["line"]
            for pr in m["provenance"]:
                if pr.get("path"): np_.add((rel(pr["path"]), ln))
    tools.append(("noseyparker", np_))
if a.kingfisher:
    kf = set()
    for l in open(a.kingfisher):
        try: d = json.loads(l)
        except ValueError: continue
        if "finding" in d: kf.add((rel(d["finding"]["path"]), d["finding"]["line"]))
    tools.append(("kingfisher", kf))

print(f"split: {a.split}, {len({r[0].split('/')[0] for r in rows})} repositories, {sum(r[3] == 'T' for r in rows)} labeled secrets")
print(f"{'tool':30} {'precision':>9} {'recall':>7} {'F1':>6} {'recall w/o UUID':>16} {'false pos':>10}")
for name, found in tools:
    P, R, F, t, fp = score(found, False); _, R2, _, _, _ = score(found, True)
    print(f"{name:30} {P:9.3f} {R:7.3f} {F:6.3f} {R2:16.3f} {fp:10d}")
