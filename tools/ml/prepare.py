"""Builds one labelled data set (label 1 = fraud/spam, 0 = normal) from the public sources in $KIRA_ML_DATA.

Output: $KIRA_ML_DATA/all.jsonl with text, label, source, group, split (train / val / test).
Romanian synthetic threads (scam-detector-ro) are split by RECIPE, so the test part contains scam *types and wordings*
the model never saw: this measures generalisation instead of memorising templates.
"""
import csv, email, hashlib, json, os, random, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extra_data

D = os.environ.get("KIRA_ML_DATA", os.path.expanduser("~/kira-ml-data"))
rows, seen = [], set()
# KIRA_ML_STRICT=1: only data sets with an explicit open licence (leaves out Enron-Spam and the CLAIR 419 corpus)
STRICT = os.environ.get("KIRA_ML_STRICT") == "1"
rnd = random.Random(42)


def h(s):
    return int(hashlib.sha1(s.encode("utf-8")).hexdigest()[:8], 16)


def add(text, label, source, group=None, split=None):
    text = (text or "").strip()
    if len(text) < 8:
        return
    key = re.sub(r"[^a-z]+", "", text.lower())[:300]
    if key in seen:
        return
    seen.add(key)
    g = group or ("t%d" % h(key))
    if split is None:
        r = h("split" + g) % 100
        split = "test" if r < 12 else "val" if r < 22 else "train"
    rows.append({"text": text[:3000], "label": label, "source": source, "group": g, "split": split})


# ---- SMS Spam Collection (CC BY 4.0), English
for line in open(os.path.join(D, "sms/sms.tsv"), encoding="utf-8", errors="replace"):
    lab, _, txt = line.rstrip("\n").partition("\t")
    if lab in ("ham", "spam"):
        add(txt, 1 if lab == "spam" else 0, "sms_spam_collection")

# ---- Smishing IMC'25 (CC BY 4.0): real smishing reports; English text or English translation; originals for Romanian
BRANDS = ["USPS", "Amazon", "PayPal", "Netflix", "DHL", "Royal Mail", "HMRC", "Chase", "Wells Fargo", "Apple", "Microsoft",
          "FedEx", "UPS", "Bank of America", "Evri", "Revolut", "ING", "PostNL", "Coinbase", "Instagram", "WhatsApp"]
def fill(t):
    t = t.replace("<URL>", "https://track-" + rnd.choice(["parcel", "pay", "info", "secure"]) + ".com/" + "".join(rnd.choice("abcdefgh123") for _ in range(6)))
    t = t.replace("<PHONE_NUMBER>", "+44 7" + "".join(rnd.choice("0123456789") for _ in range(9)))
    t = t.replace("<EMAIL>", "support@help-center.com").replace("<DATE_TIME>", rnd.choice(["12/05", "today", "03.11.2023", "10:30"]))
    t = re.sub(r"<NAMED_ENTITY>", lambda m: rnd.choice(BRANDS), t)
    return re.sub(r"<[A-Z_]+>", "", t)
csv.field_size_limit(10 ** 8)
with open(os.path.join(D, "smishing-imc25/dataset/final_dataset_output.csv"), encoding="utf-8", errors="replace") as f:
    for r in csv.DictReader(f):
        lang = (r.get("language") or "").lower()
        if lang == "english":
            add(fill(r["text"]), 1, "smishing_imc25")
        elif lang == "romanian":
            add(fill(r["text"]), 1, "smishing_imc25_ro")
        elif r.get("translation"):
            add(fill(r["translation"]), 1, "smishing_imc25_translated")

# ---- Enron-Spam: English e-mails (ham = real Enron mail, spam = spam traps); capped so SMS-style messages dominate
er = []
if not STRICT:
  with open(os.path.join(D, "enron-spam/enron_spam_data.csv"), encoding="utf-8", errors="replace") as f:
    for r in csv.DictReader(f):
        txt = ((r.get("Subject") or "") + "\n" + (r.get("Message") or "")).strip()
        er.append((txt[:1500], 1 if r.get("Spam/Ham") == "spam" else 0))
rnd.shuffle(er)
nh = ns = 0
for txt, lab in er:
    if lab == 0 and nh < 9000: nh += 1; add(txt, 0, "enron_ham")
    if lab == 1 and ns < 6000: ns += 1; add(txt, 1, "enron_spam")

# ---- CLAIR fraudulent e-mail corpus (419 / advance-fee), English
raw = "" if STRICT else open(os.path.join(D, "fraud419/fradulent_emails.txt"), encoding="latin-1").read()
for part in (re.split(r"\nFrom r ", raw) if raw else []):
    msg = email.message_from_string("From r " + part if not part.startswith("From r") else part)
    body = msg.get_payload(decode=False)
    if isinstance(body, list):
        body = " ".join(p.get_payload() if isinstance(p.get_payload(), str) else "" for p in body)
    subj = msg.get("Subject") or ""
    body = re.sub(r"<[^>]+>", " ", body or "")
    add((subj + "\n" + body)[:1500], 1, "clair_419")

# ---- scam-detector-ro (MIT): Romanian SMS/WhatsApp/e-mail/chat/call transcripts. Message with red flags = fraud,
# genuine thread = normal; opening lines of scam threads without red flags ("Bună, ce faci?") are left out.
for fn in ("train.jsonl", "pool_genuine.jsonl", "calib_genuine.jsonl"):
    for line in open(os.path.join(D, "scam-detector-ro/data", fn), encoding="utf-8"):
        d = json.loads(line)
        if d.get("genuine"):
            lab = 0
        elif d.get("flags"):
            lab = 1
        else:
            continue
        if d.get("channel") == "call_transcript":
            continue  # phone-call transcripts: Kira analyses written messages
        rec = d.get("recipe") or "x"
        base = re.sub(r"^(?:[a-z]_)+", "", rec) if not rec.startswith("g_") else rec
        add(d["text"], lab, "scam_detector_ro", group="r_" + rec)

# ---- Open Fraud Intelligence (CC0): example messages written for Romanian fraud patterns (kept as an external test)
for fn in ("scams_extended.json",):
    for e in json.load(open(os.path.join(D, "ofi/datasets", fn), encoding="utf-8")):
        a = e.get("ai_dataset") or {}
        if a.get("message"):
            add(a["message"], 1 if a.get("label") == "scam" else 0, "ofi_ro", split="test")
ml = json.load(open(os.path.join(D, "ofi/datasets/multilingual_dataset.json"), encoding="utf-8"))
for e in (ml.get("entries") or ml.get("patterns") or ml.get("data") or []):
    for lang in ("ro", "en"):
        t = (e.get("translations") or {}).get(lang) or {}
        if t.get("message"):
            add(t["message"], 1 if t.get("label") == "scam" else 0, "ofi_" + lang, split="test")

# ---- Kira's own data: generated normal/fraud messages (training) and hand-written cases (test only, never trained on)
for text, lab, src in extra_data.generated(rnd):
    add(text, lab, src, split="train")
for text, lab, src in extra_data.handwritten():
    add(text, lab, src, split="test")

out = os.path.join(D, "all.jsonl")
with open(out, "w", encoding="utf-8") as f:
    for r in rows:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
from collections import Counter
c = Counter((r["source"], r["label"], r["split"]) for r in rows)
for k in sorted(c): print(k, c[k])
print("total", len(rows), "->", out)
