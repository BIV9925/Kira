"""Kira text model: normalisation + hashed features.

MUST stay identical to app/src/main/java/com/kira/mobile/TextModel.java (the app computes the same features on the phone).
tools/tests checks this: train.py writes test vectors that the Java test recomputes.
"""
import re
import unicodedata

DIM_BITS = int(__import__("os").environ.get("KIRA_ML_BITS", "22"))
MAX_CHARS = 3000

# Only explicit ASCII classes (no \b \d \s \w): Java on Android uses ICU regex, where those are Unicode-aware.
B = r"(?<![a-z0-9])"
E = r"(?![a-z0-9])"
NS = r"[^ \t\n\r\f]"
TLDS = ("com|ro|net|org|info|biz|xyz|top|site|online|live|shop|store|link|click|ly|me|io|co|eu|uk|nl|de|fr|it|es|app|dev|cc|tk|ml|ga|cf|gq|"
        "ru|cn|us|club|vip|icu|cyou|sbs|buzz|win|bid|pw|in|ws|gl|gd|to|su|page|support|services|help|cloud|world|today|life|pro|tech|fun|"
        "space|website|work|bond|rest|mobi|asia|tv|md")
URL_RX = re.compile(B + r"(?:https?://|www\.)" + NS + "+|" + B + r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:" + TLDS + ")" + E + "(?:/" + NS + "*)?")
EMAIL_RX = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}")
MONEY_RX = re.compile(r"[$€£] ?[0-9][0-9.,]*(?: ?(?:million|milion|milioane|mil|bn|billion|k|m)" + E + ")?|" + B
                      + r"[0-9][0-9.,]* ?(?:lei|ron|eur|euro|euros|usd|dollars|dollar|gbp|pounds|pound|\$|€|£)" + E + "|" + B
                      + r"[0-9][0-9.,]* ?(?:million|milion|milioane|billion|miliarde)" + E)
IBAN_RX = re.compile(B + r"[a-z]{2}[0-9]{2}[a-z]{4}[0-9a-z]{8,24}" + E)
PHONE_RX = re.compile(r"\+?[0-9][0-9 \-().]{7,}[0-9]")
DIGITS_RX = re.compile(r"[0-9]+")
TOKEN_RX = re.compile(r"[a-z0-9]+")
SPACES_RX = re.compile("[\u00a0\u1680\u2000-\u200b\u2028\u2029\u202f\u205f\u3000\ufeff]")

SPECIAL = {"ziban", "zurl", "zemail", "zmoney", "zphone", "zn", "znn", "zcode", "zlong", "zexcl", "zquest", "zcaps"}

RO_WORDS = set("""si sa nu de la in cu pe ca este sunt dumneavoastra dvs va vă mai sau pentru ati ai fost care din un o ce cand acum
iti ti am avem aveti trebuie aici daca doar contul cont banii bani mesaj buna salut multumim multumesc te rog ne vom fi
lei astazi azi maine""".split())
EN_WORDS = set("""the and you your to of is are for this that with have has be will from our we on at it please not
account money hi hello thanks thank dear can now here click reply today get just been an as by if was""".split())


def _digits(m):
    n = len(m.group(0))
    return " zn " if n <= 2 else " znn " if n <= 4 else " zcode " if n <= 8 else " zlong "


def normalize(text):
    s = (text or "")[:MAX_CHARS]
    letters = [c for c in s if c.isalpha() and ord(c) < 0x250]
    caps = len(letters) >= 12 and sum(1 for c in letters if c.isupper()) * 10 >= len(letters) * 6
    s = SPACES_RX.sub(" ", s.lower())
    s = unicodedata.normalize("NFD", s)
    s = "".join(c for c in s if not unicodedata.category(c).startswith("M"))
    s = EMAIL_RX.sub(" zemail ", s)
    s = URL_RX.sub(" zurl ", s)
    s = IBAN_RX.sub(" ziban ", s)
    s = MONEY_RX.sub(" zmoney ", s)
    s = PHONE_RX.sub(" zphone ", s)
    s = DIGITS_RX.sub(_digits, s)
    s = s.replace("!", " zexcl ").replace("?", " zquest ")
    toks = TOKEN_RX.findall(s)
    if caps:
        toks.append("zcaps")
    return toks


def fnv1a(s):
    h = 0x811C9DC5
    for b in s.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def features(toks, bits=DIM_BITS):
    """Sorted unique feature indexes (binary features)."""
    mask = (1 << bits) - 1
    out = set()
    prev = "^"
    for t in toks:
        out.add(fnv1a("w|" + t) & mask)
        out.add(fnv1a("b|" + prev + "|" + t) & mask)
        prev = t
        if len(t) >= 3 and t not in SPECIAL:
            w = "<" + t + ">"
            for n in (3, 4, 5):
                for i in range(0, len(w) - n + 1):
                    out.add(fnv1a("c|" + w[i:i + n]) & mask)
    if toks:
        out.add(fnv1a("b|" + prev + "|$") & mask)
    return sorted(out)


def language(toks):
    """'ro', 'en', 'mixed' or 'other' (the model is only trusted for Romanian and English)."""
    ro = sum(1 for t in toks if t in RO_WORDS)
    en = sum(1 for t in toks if t in EN_WORDS)
    words = sum(1 for t in toks if t not in SPECIAL)
    if ro + en == 0:
        return "other" if words >= 4 else "short"
    if (ro + en) * 8 < words and words >= 12:
        return "other"
    if ro >= en * 2 or (ro > en and ro >= 2):
        return "ro"
    if en >= ro * 2 or (en > ro and en >= 2):
        return "en"
    return "mixed"
