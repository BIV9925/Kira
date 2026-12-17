"""Trains Kira's offline permission model and writes app/src/main/assets/ml/kira_perm.txt.

Data: NATICUSdroid (Android Permissions) dataset, A. Mathur 2021, UCI Machine Learning Repository,
https://doi.org/10.24432/C5FS64 (CC BY 4.0): 29,332 apps (2010-2019), 86 permissions, benign (0) / malware (1).
The dataset is NOT stored in the repository: put data.csv in ~/kira-ml-data/naticusdroid/ (see README.md).

Model: logistic regression (one weight per permission), trained with Newton's method and L2 regularisation.
Pure arithmetic: PermissionModel.java computes the same sum on the phone, offline, in microseconds.
Usage: python3 tools/ml/perm/train_perm.py [--csv path] [--no-write]
"""
import argparse, csv, json, os, random
import numpy as np

ap = argparse.ArgumentParser()
ap.add_argument("--csv", default=os.path.expanduser("~/kira-ml-data/naticusdroid/data.csv"))
ap.add_argument("--l2", type=float, default=1.0)
ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../app/src/main/assets/ml/kira_perm.txt"))
ap.add_argument("--report", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "last_report.json"))
ap.add_argument("--no-write", action="store_true")
a = ap.parse_args()

r = csv.reader(open(a.csv, encoding="utf-8"))
head = next(r)
names = head[:-1]
rows = [x for x in r if len(x) == len(head)]
keep = [i for i, n in enumerate(names) if n.count("android.permission.") <= 1]   # drop a typo column of the dataset
names = [names[i] for i in keep]
X = np.array([[float(x[i]) for i in keep] for x in rows])
y = np.array([float(x[-1]) for x in rows])
print("apps:", len(y), "malware:", int(y.sum()), "benign:", int(len(y) - y.sum()), "features:", len(names))


def fit(X, y, l2):
    Xb = np.hstack([X, np.ones((len(X), 1))])
    w = np.zeros(Xb.shape[1])
    reg = np.full(Xb.shape[1], l2); reg[-1] = 0
    for _ in range(30):
        p = 1 / (1 + np.exp(-Xb @ w))
        g = Xb.T @ (p - y) + reg * w
        H = (Xb * (p * (1 - p))[:, None]).T @ Xb + np.diag(reg) + 1e-6 * np.eye(len(w))
        step = np.linalg.solve(H, g)
        w -= step
        if np.abs(step).max() < 1e-7: break
    return w


def prob(w, X):
    return 1 / (1 + np.exp(-(np.hstack([X, np.ones((len(X), 1))]) @ w)))


# 5-fold cross-validation (shuffled with a fixed seed): every app is scored by a model that never saw it
idx = list(range(len(y))); random.Random(7).shuffle(idx); idx = np.array(idx)
folds = np.array_split(idx, 5)
oof = np.zeros(len(y))
for k in range(5):
    test = folds[k]; train = np.concatenate([folds[j] for j in range(5) if j != k])
    oof[test] = prob(fit(X[train], y[train], a.l2), X[test])


def stats(th):
    pred = oof >= th
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    tn = int((~pred & (y == 0)).sum()); fn = int((~pred & (y == 1)).sum())
    return {"threshold": round(float(th), 4), "accuracy": round((tp + tn) / len(y), 4), "malware_found": round(tp / (tp + fn), 4),
            "benign_flagged": round(fp / (fp + tn), 4)}


def threshold_for_fpr(target):
    ben = np.sort(oof[y == 0])
    return float(ben[int(len(ben) * (1 - target))])


rep = {"data": "NATICUSdroid (UCI, CC BY 4.0), %d apps" % len(y), "cv": "5-fold",
       "at_0.5": stats(0.5)}
att = threshold_for_fpr(0.05); high = threshold_for_fpr(0.01)
rep["attention"] = stats(att); rep["high"] = stats(high)
print(json.dumps(rep, indent=1))

w = fit(X, y, a.l2)
order = np.argsort(-np.abs(w[:-1]))
print("strongest weights:")
for i in order[:20]: print("  %+.2f %s" % (w[i], names[i]))
if a.no_write: raise SystemExit
with open(a.out, "w", encoding="utf-8") as f:
    f.write("# Kira permission model (logistic regression). Trained by tools/ml/perm/train_perm.py\n")
    f.write("# Data: NATICUSdroid, A. Mathur 2021, UCI ML Repository, doi 10.24432/C5FS64, CC BY 4.0\n")
    f.write("# 5-fold CV: accuracy %.1f%% at 0.5; attention threshold = 5%% of benign apps, high = 1%%\n" % (100 * rep["at_0.5"]["accuracy"]))
    f.write("bias %.6f\n" % w[-1])
    f.write("attention %.4f\nhigh %.4f\n" % (att, high))
    f.write("accuracy %.4f\nfound_attention %.4f\nfound_high %.4f\n" % (rep["at_0.5"]["accuracy"], rep["attention"]["malware_found"], rep["high"]["malware_found"]))
    for i in range(len(names)):
        f.write("w %s %.6f\n" % (names[i], w[i]))
with open(a.report, "w") as f: json.dump(rep, f, indent=1)
print("written", a.out)
