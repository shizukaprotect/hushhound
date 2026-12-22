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
./hushhound ml-features /path/to/CredData/data > features.jsonl     # ~15 s, no secret values
sh ml/fetch-negatives.sh /tmp/negatives > negatives.jsonl           # MIT-licensed code, see below
python3 ml/train.py --meta /path/to/CredData/meta --features features.jsonl \
    --negatives negatives.jsonl --negative-weight 4 \
    --out internal/ml/model.json --threshold 0.28 --medium 0.6      # ~3 min, numpy + scikit-learn
go test ./...                                                        # checks the model loads
```

`ml-features` prints, for each candidate, the file, the line and the feature vector. Training
is deterministic (`random_state=1`).

## Negatives

CredData teaches the model what its annotators called a secret. To keep that from turning
every tutorial password into a finding, the model also trains on code that holds no real
secrets: every candidate in the MIT-licensed projects in [`negatives.txt`](negatives.txt) is a
negative. Their code is fetched at pinned commits and never added to this repository.
With `--negative-weight 4` (1, 2, 4 and 12 were tried), they cut the classifier's
`--ml all` findings on fastapi and rails, which no training step saw, by 29%. They also cost
recall: F1 on the test repositories is 0.648 instead of 0.652, and on the validation
repositories 0.581 instead of 0.648, almost all of it one repository with 54 identical
signature lines. We keep them because false alarms on real code are what make people stop
running a scanner; leaving out `--negatives` reproduces the model without them.

## Split

Repositories are assigned by SHA-256 of their ID mod 10: 0–5 train, 6 validation, 7–9 test.
`--threshold 0.28` is the cut-off that gave the best F1 on the validation repositories,
measured end to end (rules plus classifier) with `ml/evaluate.py --split validation`.
`--medium 0.6` is a judgement call: only values that also look machine-generated reach
`medium` and fail a default CI run.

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
