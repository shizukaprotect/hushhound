#!/bin/sh
# Clones the commits in ml/negatives.txt into DIR and writes their classifier candidates
# (feature vectors only) to negatives.jsonl, for ml/train.py --negatives.
#
#   go build -o hushhound . && sh ml/fetch-negatives.sh /tmp/negatives > negatives.jsonl
set -eu
dir=${1:?usage: fetch-negatives.sh DIR}
here=$(cd "$(dirname "$0")" && pwd)
bin=${HUSHHOUND:-./hushhound}
mkdir -p "$dir"
grep -v '^#' "$here/negatives.txt" | while read -r url commit license; do
  [ -n "$url" ] || continue
  [ "$license" = MIT ] || { echo "skipping $url: license $license is not MIT" >&2; continue; }
  name=$(echo "$url" | sed 's#https://github.com/##; s#/#-#')
  if [ ! -d "$dir/$name" ]; then
    git init -q "$dir/$name"
    git -C "$dir/$name" fetch -q --depth 1 "$url" "$commit"
    git -C "$dir/$name" checkout -q FETCH_HEAD
  fi
  "$bin" ml-features "$dir/$name" | python3 -c '
import json, sys
name = sys.argv[1]
for line in sys.stdin:
    row = json.loads(line)
    row["file"] = name + "/" + row["file"]
    print(json.dumps(row))' "$name"
done
