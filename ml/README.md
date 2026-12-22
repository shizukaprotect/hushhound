# The classifier

`internal/ml/model.json` is a gradient-boosted tree ensemble that decides whether a value
next to a secret-looking name is a real credential. This folder rebuilds it.

## Data

[Samsung CredData](https://github.com/Samsung/CredData) (Apache-2.0): 11,030 files from 337
repositories with hand-labeled lines. Its download script fetches the repositories; follow
its README. Only the labels (`meta/*.csv`) and hushhound's feature vectors are used.

## Rebuild

```sh
go build -o hushhound .
./hushhound ml-features /path/to/CredData/data > features.jsonl     # ~10 s, no secret values
sh ml/fetch-negatives.sh /tmp/negatives > negatives.jsonl           # MIT-licensed code, see below
python3 ml/train.py --meta /path/to/CredData/meta --features features.jsonl \
    --negatives negatives.jsonl --out internal/ml/model.json         # ~40 min: 15 fits for the search
go test ./...                                                        # checks the model loads
```

To refit without the search, pass the chosen settings: `--negative-weight 0 --threshold 0.34`.
`ml-features` prints, for each candidate, the file, the line, whether a rule already reports
it, and the feature vector. Training is deterministic (`random_state=1`).

## Selection

CredData repositories are assigned by SHA-256 of their ID mod 10: 0–6 for development, 7–9
for the test, which `train.py` reports on but never selects with.

The negatives' weight (0, 1, 2, 4 or 8) and the decision threshold are chosen by 3-fold
cross-validation over the development repositories and the negative projects, grouped by
repository. The score is F1 over the candidates the classifier is actually asked about (the
scanner skips a candidate a rule already reports), with each repository's total weight capped
at 100 candidates, so one repository with hundreds of identical lines cannot decide it; in
0.10.0 a single repository with 54 identical lines did. The final model is fitted on all
development repositories.

`--medium 0.6` is a judgement call: only values that also look machine-generated reach
`medium` and fail a default CI run.

## Negatives

Every candidate in the MIT-licensed projects in [`negatives.txt`](negatives.txt) is a negative
example: code with no real secrets, fetched at pinned commits and never added to this
repository. In the search they count as false alarms wherever the model reports something.
In 0.11.0 weight 0 scored best (cross-validated F1 0.723, against 0.707 at weight 4), so the
shipped model does not use them. With weight 4 the classifier's `--ml all` findings on
fastapi and rails would drop by about a quarter; the search weighs that against the CredData
credentials it would miss, and the CredData side is larger.

## Evaluate

```sh
./hushhound scan --no-git --exit-zero --format json --output hh.json /path/to/CredData/data
./hushhound scan --no-git --exit-zero --ml all --format json --output hh-all.json /path/to/CredData/data
python3 ml/evaluate.py --meta /path/to/CredData/meta --data /path/to/CredData/data \
    --hushhound default=hh.json --hushhound "--ml all=hh-all.json" \
    --gitleaks gl.json --trufflehog th.jsonl
```

## Changing features

`FeatureNames` in `internal/ml/features.go` is stored in the model. A binary whose features
differ from the model's refuses to load it, so after any change to `features.go` or
`candidates.go`, rebuild the model.
