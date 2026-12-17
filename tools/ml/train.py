"""Trains Kira's offline text model and writes app/src/main/assets/ml/kira_text.bin.

Model: hashed word / word-pair / letter-group features (2^20) -> one hidden layer (ReLU) -> fraud probability.
Pure arithmetic, so the app runs it in plain Java (TextModel.java), offline, in a few milliseconds.
Usage:  KIRA_ML_DATA=~/kira-ml-data python3 tools/ml/train.py [--hidden 32] [--linear]
"""
import argparse, json, os, struct, sys, time
import numpy as np
import scipy.sparse as sp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kiraml

ap = argparse.ArgumentParser()
ap.add_argument("--hidden", type=int, default=32)
ap.add_argument("--epochs", type=int, default=6)
ap.add_argument("--linear", action="store_true")
ap.add_argument("--lr", type=float, default=0)
ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "../../app/src/main/assets/ml/kira_text.bin"))
ap.add_argument("--no-write", action="store_true")
args = ap.parse_args()
D = os.environ.get("KIRA_ML_DATA", os.path.expanduser("~/kira-ml-data"))
rows = [json.loads(l) for l in open(os.path.join(D, "all.jsonl"), encoding="utf-8")]
DIM = 1 << kiraml.DIM_BITS


def matrix(rs):
    ind, ptr = [], [0]
    for r in rs:
        f = kiraml.features(kiraml.normalize(r["text"]))
        ind.extend(f); ptr.append(len(ind))
    data = np.ones(len(ind), dtype=np.float32)
    X = sp.csr_matrix((data, np.array(ind, dtype=np.int32), np.array(ptr)), shape=(len(rs), DIM))
    n = np.sqrt(np.asarray(X.sum(axis=1)).ravel()); n[n == 0] = 1
    return sp.diags(1 / n).dot(X).tocsr().astype(np.float32)


split = {s: [r for r in rows if r["split"] == s] for s in ("train", "val", "test")}
t0 = time.time()
X = {s: matrix(split[s]) for s in split}
y = {s: np.array([r["label"] for r in split[s]], dtype=np.float32) for s in split}
print("features %.0fs" % (time.time() - t0), {s: X[s].shape[0] for s in X})

# sample weights: every source counts about the same, normal messages a bit more (false alarms are costly)
from collections import Counter
cnt = Counter((r["source"].split("_")[0] + r["source"].split("_")[1], r["label"]) for r in split["train"])
w = np.array([min(3.0, 2500.0 / cnt[(r["source"].split("_")[0] + r["source"].split("_")[1], r["label"])]) * (1.5 if r["label"] == 0 else 1.0)
              for r in split["train"]], dtype=np.float32)
w *= len(w) / w.sum()

rng = np.random.default_rng(1)
H = 0 if args.linear else args.hidden
if H:
    W1 = (rng.standard_normal((DIM, H)) * 0.05).astype(np.float32); b1 = np.zeros(H, np.float32)
    W2 = (rng.standard_normal(H) * 0.3).astype(np.float32); b2 = np.float32(0)
else:
    W1 = np.zeros(DIM, np.float32); b1 = np.float32(0)


def forward(Xm):
    if H:
        Z = Xm.dot(W1) + b1; A = np.maximum(Z, 0)
        return 1 / (1 + np.exp(-(A.dot(W2) + b2))), Z, A
    return 1 / (1 + np.exp(-(Xm.dot(W1) + b1))), None, None


# Adam on mini-batches; the sparse first layer only updates the rows that appear in the batch (lazy Adam)
lr, l2, B = (args.lr or (0.002 if H else 0.02)), 1e-6, 64
mW1 = np.zeros_like(W1); vW1 = np.zeros_like(W1); st = {"t": 0}
other = {}
def adam_dense(name, p, g):
    m, v = other.setdefault(name, [np.zeros_like(p), np.zeros_like(p)])
    m[...] = 0.9 * m + 0.1 * g; v[...] = 0.999 * v + 0.001 * g * g
    t = st["t"]; return p - lr * (m / (1 - 0.9 ** t)) / (np.sqrt(v / (1 - 0.999 ** t)) + 1e-8)

Xt, yt = X["train"], y["train"]
unseen = np.ones(DIM, bool); unseen[np.unique(Xt.indices)] = False
W1[unseen] = 0
best = (1e9, None)
for ep in range(args.epochs):
    order = rng.permutation(Xt.shape[0]); t0 = time.time()
    for i in range(0, len(order), B):
        idx = order[i:i + B]; xb = Xt[idx]; yb = yt[idx]; wb = w[idx]
        p, Z, A = forward(xb)
        g = (p - yb) * wb / len(idx)
        st["t"] += 1
        cols = np.unique(xb.indices)
        xs = xb[:, cols]
        if H:
            gW2 = A.T.dot(g); gb2 = g.sum()
            gA = np.outer(g, W2) * (Z > 0)
            gW1 = xs.T.dot(gA) + l2 * W1[cols]
            gb1 = gA.sum(axis=0)
            W2[...] = adam_dense("W2", W2, gW2); b2 = np.float32(adam_dense("b2", np.array([b2]), np.array([gb2]))[0]); b1[...] = adam_dense("b1", b1, gb1)
        else:
            gW1 = xs.T.dot(g) + l2 * W1[cols]
            b1 = np.float32(adam_dense("b1", np.array([b1]), np.array([g.sum()]))[0])
        t = st["t"]
        mW1[cols] = 0.9 * mW1[cols] + 0.1 * gW1; vW1[cols] = 0.999 * vW1[cols] + 0.001 * gW1 * gW1
        W1[cols] -= lr * (mW1[cols] / (1 - 0.9 ** t)) / (np.sqrt(vW1[cols] / (1 - 0.999 ** t)) + 1e-8)
    pv, _, _ = forward(X["val"])
    ll = -np.mean(y["val"] * np.log(pv + 1e-7) + (1 - y["val"]) * np.log(1 - pv + 1e-7))
    acc = np.mean((pv > 0.5) == y["val"])
    print("epoch %d  %.0fs  val logloss %.4f  acc %.4f" % (ep + 1, time.time() - t0, ll, acc), flush=True)
    if ll < best[0]:
        best = (ll, (W1.copy(), np.copy(b1), (W2.copy() if H else None), b2 if H else None))
W1, b1, W2, b2 = best[1]


# ---------------------------------------------------------------- quantise first layer to int8 (per column scale)
if H:
    scale = np.abs(W1).max(axis=0) / 127.0; scale[scale == 0] = 1
    Q = np.clip(np.round(W1 / scale), -127, 127).astype(np.int8)
    W1q = Q.astype(np.float32) * scale
else:
    scale = np.float32(np.abs(W1).max() / 127.0)
    Q = np.clip(np.round(W1 / scale), -127, 127).astype(np.int8)
    W1q = Q.astype(np.float32) * scale


def predict(Xm):
    if H:
        A = np.maximum(Xm.dot(W1q) + b1, 0); return 1 / (1 + np.exp(-(A.dot(W2) + b2)))
    return 1 / (1 + np.exp(-(Xm.dot(W1q) + b1)))


# ---------------------------------------------------------------- thresholds from validation NORMAL messages
pv = predict(X["val"])
# each template family / source counts the same, so one family of look-alike messages cannot set the threshold alone
vn = [(p, r) for p, r in zip(pv, split["val"]) if r["label"] == 0]
gsize = Counter(r["group"] for _, r in vn); ssum = Counter()
for _, r in vn: ssum[r["source"]] += 1.0 / gsize[r["group"]]
wv = np.array([1.0 / gsize[r["group"]] / ssum[r["source"]] for _, r in vn]); sv = np.array([p for p, _ in vn])
o = np.argsort(sv); cw = np.cumsum(wv[o]) / wv.sum()
def wq(q): return float(sv[o][min(len(o) - 1, np.searchsorted(cw, q))])
t_suspect = max(0.5, wq(0.995))     # at most ~0.5% of normal messages (weighted) above it
t_attention = max(0.35, wq(0.98))   # at most ~2%
print("thresholds: attention %.3f  suspect %.3f" % (t_attention, t_suspect))

report = {"thresholds": {"attention": t_attention, "suspect": t_suspect}, "hidden": H, "sources": {}}
pt = predict(X["test"])
by = {}
for r, p in zip(split["test"], pt):
    by.setdefault(r["source"], []).append((r["label"], p))
print("\nTEST (never trained on)         n   detected(fraud≥suspect) fraud≥attention   false alarm(normal≥suspect) normal≥attention")
for s in sorted(by):
    a = np.array(by[s]); f = a[a[:, 0] == 1, 1]; n = a[a[:, 0] == 0, 1]
    line = {"n": len(a)}
    if len(f): line.update(fraud=len(f), det_suspect=float(np.mean(f >= t_suspect)), det_attention=float(np.mean(f >= t_attention)))
    if len(n): line.update(normal=len(n), fp_suspect=float(np.mean(n >= t_suspect)), fp_attention=float(np.mean(n >= t_attention)))
    report["sources"][s] = line
    print("%-30s %5d   %s   %s" % (s, len(a),
          ("%5.1f%% / %5.1f%% (of %d)" % (100 * line["det_suspect"], 100 * line["det_attention"], len(f))) if len(f) else " " * 22,
          ("%5.1f%% / %5.1f%% (of %d)" % (100 * line["fp_suspect"], 100 * line["fp_attention"], len(n))) if len(n) else ""))
miss = [(p, r["text"][:110]) for r, p in zip(split["test"], pt) if r["source"].startswith("kira_handwritten") and ((r["label"] == 1) != (p >= t_attention))]
print("\nhand-written errors:"); [print("  %.2f %s" % m) for m in miss]

if args.no_write:
    sys.exit(0)
# ---------------------------------------------------------------- write model: little-endian, see TextModel.java
os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
with open(args.out, "wb") as f:
    f.write(b"KIRAML1\0")
    f.write(struct.pack("<iiiff", kiraml.DIM_BITS, H, kiraml.MAX_CHARS, t_attention, t_suspect))
    if H:
        f.write(scale.astype("<f4").tobytes()); f.write(b1.astype("<f4").tobytes()); f.write(W2.astype("<f4").tobytes()); f.write(struct.pack("<f", float(b2)))
    else:
        f.write(struct.pack("<ff", float(scale), float(b1)))
    f.write(Q.tobytes(order="C"))
print("model ->", os.path.abspath(args.out), os.path.getsize(args.out) // 1024, "KB")
# test vectors for the Java parity test (tools/tests: same tokens, same features, same probability)
with open(os.path.join(os.path.dirname(__file__), "../tests/ml_vectors.tsv"), "w", encoding="utf-8") as f:
    f.write("# text\ttokens\tfeatures\tsum\tlanguage\tprobability (generated by tools/ml/train.py)\n")
    # only Kira's own messages (no text from the public data sets goes into the repository) + tricky characters
    own = [r for r in rows if r["source"].startswith("kira_")]
    own = own[:: max(1, len(own) // 380)][:380]
    edge = ["ȘTIAȚI CĂ AȚI CÂȘTIGAT 5.000 LEI?! Sunați la +40 722 123 456 ACUM!!!", "Привет, как дела? Это Ваня", "Bună 👋 ți-am trimis 😀 codul 123-456 🙏",
            "IBAN RO49 INGB 0000 9999 0000 1234, suma 1.250,50 RON", "Visit https://storage.googleapis.com/abc/x.html#/r?od=aGVsbG8 or www.example.top/path now",
            "ﬁnal notice: İstanbul café naïve résumé Ω ß ẞ", "mail me at john.doe+x@example.co.uk or call (555) 010-2000", "$4,750,500.00 USD / €3.2M / £850,000",
            "tab\there and\nnew line, non\u00a0breaking\u2009space", "x" * 3500 + " 3 dollars"]
    for r in own + [{"text": e} for e in edge]:
        toks = kiraml.normalize(r["text"]); fs = kiraml.features(toks)
        t = r["text"].replace("\\", "\\\\").replace("\t", " ").replace("\r", "").replace("\n", "\\n")
        f.write("%s\t%s\t%d\t%d\t%s\t%.6f\n" % (t, " ".join(toks), len(fs), sum(fs), kiraml.language(toks), float(predict(matrix([r]))[0])))
json.dump(report, open(os.path.join(os.path.dirname(__file__), "last_report.json"), "w"), indent=1)
