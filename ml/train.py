#!/usr/bin/env python3
"""Trains hushhound's candidate classifier.

    hushhound ml-features /path/to/CredData/data > features.jsonl
    sh ml/fetch-negatives.sh /tmp/negatives > negatives.jsonl
    python3 ml/train.py --meta /path/to/CredData/meta --features features.jsonl \
        --negatives negatives.jsonl --out internal/ml/model.json

Data: Samsung CredData's labeled lines, plus every candidate in MIT-licensed code with no
real secrets (ml/negatives.txt) as a negative. Only feature vectors are read: no values.

Split: CredData repositories are assigned by SHA-256 of their ID mod 10; 0-6 are for
development and 7-9 are the test set, which this script reports on but never selects with.

Selection: the negatives' weight and the decision threshold are chosen by K-fold
cross-validation over the development repositories and the negative projects, grouped by
repository, so no repository is in a training fold and its own held-out fold. The score is F1
over the candidates the classifier is actually asked about (a candidate a rule already reports
is skipped by the scanner), with each repository's weight capped so that one repository with
hundreds of identical lines cannot decide the result. Negative projects count in the score:
everything reported there is a false alarm.

Requires numpy and scikit-learn.
"""
import argparse, csv, glob, hashlib, json, os, re
from collections import Counter
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import GroupKFold

ap = argparse.ArgumentParser()
ap.add_argument("--meta", required=True)
ap.add_argument("--features", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--negatives", action="append", default=[],
                help="ml-features output of code with no real secrets; every candidate is a negative")
ap.add_argument("--weights", default="0,1,2,4,8", help="negative weights to try")
ap.add_argument("--negative-weight", type=float, help="skip the search and use this weight")
ap.add_argument("--threshold", type=float, help="skip the search and use this threshold")
ap.add_argument("--folds", type=int, default=3)
ap.add_argument("--cap", type=float, default=100, help="most total score weight one repository can carry")
ap.add_argument("--trees", type=int, default=300)
ap.add_argument("--depth", type=int, default=4)
ap.add_argument("--medium", type=float, default=0.6, help="probability from which a machine-generated-looking value is medium severity")
ap.add_argument("--names", default=os.path.join(os.path.dirname(__file__), "..", "internal", "ml", "features.go"))
a = ap.parse_args()


def bucket(repo):
    return int(hashlib.sha256(repo.encode()).hexdigest(), 16) % 10


labels = {}
for f in glob.glob(os.path.join(a.meta, "*.csv")):
    for r in csv.DictReader(open(f)):
        labels.setdefault(r["FilePath"][len("data/"):], []).append((int(r["LineStart"]), int(r["LineEnd"]), r["GroundTruth"]))

X, y, repo, neg, covered = [], [], [], [], []
for l in open(a.features):
    d = json.loads(l)
    gts = {g for s, e, g in labels.get(d["file"], []) if s <= d["line"] <= e}
    if "X" in gts and "T" not in gts:
        continue
    X.append(d["f"]); y.append(1 if "T" in gts else 0); repo.append(d["file"].split("/")[0])
    neg.append(False); covered.append(bool(d.get("covered")))
for fn in a.negatives:
    for l in open(fn):
        d = json.loads(l)
        X.append(d["f"]); y.append(0); repo.append("neg:" + d["file"].split("/")[0])
        neg.append(True); covered.append(bool(d.get("covered")))
X = np.array(X, dtype=np.float64); y = np.array(y); repo = np.array(repo)
neg = np.array(neg); covered = np.array(covered)
test = np.array([not n and bucket(r) >= 7 for r, n in zip(repo, neg)])
dev = ~test
counts = Counter(repo[dev & ~covered])
score_w = np.array([min(1.0, a.cap / counts[r]) if counts[r] else 0 for r in repo])
print(f"candidates: {len(y)} ({y.sum()} positive); development {dev.sum()} in {len(set(repo[dev]))} repositories "
      f"({neg.sum()} from negative projects), test {test.sum()}")

thresholds = np.arange(0.1, 0.9, 0.02)


def model():
    return GradientBoostingClassifier(n_estimators=a.trees, max_depth=a.depth, learning_rate=0.1, subsample=0.8, random_state=1)


def f1_at(prob, truth, w):
    best = (0, 0.5)
    for t in thresholds:
        pred = prob >= t
        tp = (w * (pred & truth)).sum(); fp = (w * (pred & ~truth)).sum(); fn = (w * (~pred & truth)).sum()
        p = tp / (tp + fp) if tp + fp else 0; r = tp / (tp + fn) if tp + fn else 0
        f = 2 * p * r / (p + r) if p + r else 0
        best = max(best, (f, t))
    return best


def cross_validate(weight):
    idx = np.where(dev)[0]
    oof = np.zeros(len(y))
    for k, (tr, ho) in enumerate(GroupKFold(n_splits=a.folds).split(idx, groups=repo[idx])):
        tr, ho = idx[tr], idx[ho]
        sw = np.where(neg[tr], weight, 1.0)
        keep = sw > 0
        m = model().fit(X[tr][keep], y[tr][keep], sample_weight=sw[keep])
        oof[ho] = m.predict_proba(X[ho])[:, 1]
    ask = dev & ~covered
    return f1_at(oof[ask], y[ask].astype(bool), score_w[ask])


if a.negative_weight is not None and a.threshold is not None:
    weight, threshold = a.negative_weight, a.threshold
else:
    results = []
    for w in ([a.negative_weight] if a.negative_weight is not None else [float(v) for v in a.weights.split(",")]):
        if w > 0 and not a.negatives:
            continue
        f, t = cross_validate(w)
        print(f"negative weight {w:g}: cross-validated F1 {f:.3f} at threshold {t:.2f}")
        results.append((f, w, t))
    f, weight, threshold = max(results)
    if a.threshold is not None:
        threshold = a.threshold
    print(f"chosen: negative weight {weight:g}, threshold {threshold:.2f} (cross-validated F1 {f:.3f})")

sw = np.where(neg, weight, 1.0)
fit = dev & (sw > 0)
clf = model().fit(X[fit], y[fit], sample_weight=sw[fit])
ask = test & ~covered
pt = clf.predict_proba(X[ask])[:, 1] >= threshold
truth = y[ask].astype(bool)
tp = (pt & truth).sum(); fp = (pt & ~truth).sum(); fn = (~pt & truth).sum()
print(f"candidate-level test (not used for selection): precision {tp / max(tp + fp, 1):.3f}, recall {tp / max(tp + fn, 1):.3f}")

names = re.findall(r'"(\w+)"', re.search(r"FeatureNames = \[\]string\{(.*?)\n\}", open(a.names).read(), re.S).group(1))
assert len(names) == X.shape[1], (len(names), X.shape[1])
trees = []
for est in clf.estimators_[:, 0]:
    t = est.tree_
    trees.append({"f": [int(v) if v >= 0 else -1 for v in t.feature], "t": [round(float(v), 6) for v in t.threshold],
                  "l": [int(v) for v in t.children_left], "r": [int(v) for v in t.children_right],
                  "v": [round(float(v), 6) for v in t.value[:, 0, 0]]})
json.dump({"features": names, "init": float(clf._raw_predict_init(X[:1])[0, 0]), "learning_rate": clf.learning_rate,
           "threshold": round(float(threshold), 2), "medium": a.medium, "trees": trees,
           "trained": f"Samsung CredData (70% of repositories) and {len(set(repo[neg]))} MIT-licensed projects, "
                      f"negative weight {weight:g}; {a.trees} trees of depth {a.depth}"},
          open(a.out, "w"), separators=(",", ":"))
print(f"wrote {a.out}")
