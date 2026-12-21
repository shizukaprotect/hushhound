#!/usr/bin/env python3
"""Trains hushhound's candidate classifier on Samsung's CredData benchmark.

    hushhound ml-features /path/to/CredData/data > features.jsonl
    python3 ml/train.py --meta /path/to/CredData/meta --features features.jsonl \
        --out internal/ml/model.json

Repositories are split 70/30 by a hash of their ID, so no repository contributes to both
training and testing. The decision threshold is chosen on a validation slice of the training
repositories, never on the test repositories. The script prints test-set metrics; the README
reports the end-to-end numbers measured with the hushhound binary.

Requires numpy and scikit-learn. Only feature vectors are read: no secret values.
"""
import argparse, csv, glob, hashlib, json, os, sys
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier

ap = argparse.ArgumentParser()
ap.add_argument("--meta", required=True)
ap.add_argument("--features", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--negatives", action="append", default=[],
                help="ml-features output of code with no real secrets (ml/negatives.txt); every candidate is a negative, used for training only")
ap.add_argument("--negative-weight", type=float, default=1.0, help="sample weight of each extra negative")
ap.add_argument("--trees", type=int, default=300)
ap.add_argument("--depth", type=int, default=4)
ap.add_argument("--threshold", type=float, help="lowest probability reported (default: best F1 on the validation repositories)")
ap.add_argument("--medium", type=float, default=0.6, help="probability from which a machine-generated-looking value is medium severity")
ap.add_argument("--predictions", help="write file,line,probability,split for every candidate")
ap.add_argument("--names", default=os.path.join(os.path.dirname(__file__), "..", "internal", "ml", "features.go"))
a = ap.parse_args()

def split(path):  # 0-6 train, 7-9 test; within train, 6 is the validation slice
    return int(hashlib.sha256(path.split("/")[0].encode()).hexdigest(), 16) % 10

labels = {}  # file -> list of (start, end, gt)
for f in glob.glob(os.path.join(a.meta, "*.csv")):
    for r in csv.DictReader(open(f)):
        labels.setdefault(r["FilePath"][len("data/"):], []).append((int(r["LineStart"]), int(r["LineEnd"]), r["GroundTruth"]))

X, y, part, where, wts = [], [], [], [], []
for l in open(a.features):
    d = json.loads(l)
    gts = {g for s, e, g in labels.get(d["file"], []) if s <= d["line"] <= e}
    if "T" in gts: lab = 1
    elif "X" in gts: continue
    else: lab = 0
    X.append(d["f"]); y.append(lab); part.append(split(d["file"])); where.append((d["file"], d["line"])); wts.append(1.0)
n_neg = 0
for fn in a.negatives:
    for l in open(fn):
        d = json.loads(l)
        X.append(d["f"]); y.append(0); part.append(0); where.append((d["file"], d["line"])); wts.append(a.negative_weight); n_neg += 1
if n_neg:
    print(f"extra negatives: {n_neg} from {', '.join(a.negatives)}")
X = np.array(X, dtype=np.float64); y = np.array(y); part = np.array(part); wts = np.array(wts)
tr, va, te = part < 6, part == 6, part >= 7
print(f"candidates: {len(y)} ({y.sum()} positive); train {tr.sum()}, validation {va.sum()}, test {te.sum()}")

clf = GradientBoostingClassifier(n_estimators=a.trees, max_depth=a.depth, learning_rate=0.1, subsample=0.8, random_state=1)
clf.fit(X[tr], y[tr], sample_weight=wts[tr])

def prf(pred, truth):
    tp = int((pred & truth).sum()); fp = int((pred & ~truth).sum()); fn = int((~pred & truth).sum())
    p = tp / (tp + fp) if tp + fp else 0; r = tp / (tp + fn) if tp + fn else 0
    return p, r, (2 * p * r / (p + r) if p + r else 0)

pv = clf.predict_proba(X[va])[:, 1]
best = max((prf(pv >= t, y[va].astype(bool))[2], t) for t in np.arange(0.04, 0.9, 0.02))
threshold = a.threshold if a.threshold is not None else float(round(best[1], 2))
pt = clf.predict_proba(X[te])[:, 1]
p, r, f1 = prf(pt >= threshold, y[te].astype(bool))
print(f"threshold {threshold} (best validation F1 {best[0]:.3f}); candidate-level test: P={p:.3f} R={r:.3f} F1={f1:.3f}")

if a.predictions:
    allp = clf.predict_proba(X)[:, 1]
    with open(a.predictions, "w") as fo:
        for (f, ln), pr, sp in zip(where, allp, part):
            fo.write(json.dumps([f, ln, round(float(pr), 4), int(sp)]) + "\n")

import re
names = re.findall(r'"(\w+)"', re.search(r"FeatureNames = \[\]string\{(.*?)\n\}", open(a.names).read(), re.S).group(1))
assert len(names) == X.shape[1], (len(names), X.shape[1])
init = float(clf._raw_predict_init(X[:1])[0, 0])
trees = []
for est in clf.estimators_[:, 0]:
    t = est.tree_
    trees.append({"f": [int(v) if v >= 0 else -1 for v in t.feature], "t": [round(float(v), 6) for v in t.threshold],
                  "l": [int(v) for v in t.children_left], "r": [int(v) for v in t.children_right],
                  "v": [round(float(v), 6) for v in t.value[:, 0, 0]]})
model = {"features": names, "init": init, "learning_rate": clf.learning_rate, "threshold": threshold, "medium": a.medium, "trees": trees,
         "trained": f"Samsung CredData, {int(tr.sum())} candidates from 60% of repositories; {a.trees} trees of depth {a.depth}"}
json.dump(model, open(a.out, "w"), separators=(",", ":"))
imp = sorted(zip(clf.feature_importances_, names), reverse=True)[:12]
print("top features:", ", ".join(f"{n} {v:.3f}" for v, n in imp))
