"""Writes the held-out test messages as TSV (label, source, text) for the Java evaluation (tools/ml/evaluate.sh)."""
import json, os, sys
D = os.environ.get("KIRA_ML_DATA", os.path.expanduser("~/kira-ml-data"))
which = sys.argv[1] if len(sys.argv) > 1 else "test"
with open(os.path.join(D, which + ".tsv"), "w", encoding="utf-8") as f:
    for l in open(os.path.join(D, "all.jsonl"), encoding="utf-8"):
        r = json.loads(l)
        if r["split"] == which:
            t = r["text"].replace("\\", "\\\\").replace("\t", " ").replace("\r", "").replace("\n", "\\n")
            f.write("%d\t%s\t%s\n" % (r["label"], r["source"], t))
print(os.path.join(D, which + ".tsv"))
