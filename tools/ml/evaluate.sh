#!/usr/bin/env bash
# Measures Kira's message analysis on the held-out test data (needs the data from fetch_data.sh + prepare.py).
# Usage: bash tools/ml/evaluate.sh [source-prefix-to-list-errors]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; SRC="$ROOT/app/src/main/java/com/kira/mobile"
D="${KIRA_ML_DATA:-$HOME/kira-ml-data}"; OUT="$(mktemp -d)"; trap 'rm -rf "$OUT"' EXIT
python3 "$ROOT/tools/ml/export_test.py" test >/dev/null
javac -encoding UTF-8 -nowarn -d "$OUT" $(find "$ROOT/tools/tests/stubs" -name '*.java') "$SRC/LinkAnalyzer.java" "$SRC/MessageEngine.java" "$SRC/Verdict.java" \
  "$SRC/TextModel.java" "$SRC/TolerantInputStream.java" "$SRC/KnowledgePack.java" "$SRC/Hashing.java" "$SRC/YaraLite.java" "$SRC/ContentRules.java" "$SRC/ContentAnalyzer.java" "$SRC/StreamFeeder.java" "$ROOT/tools/ml/eval/EvalMessages.java" 2>&1 | grep -v '^Note' || true
java -Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8 -cp "$OUT" com.kira.mobile.EvalMessages "$ROOT/app/src/main/assets" "$D/test.tsv" "$@"
