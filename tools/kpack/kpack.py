#!/usr/bin/env python3
"""
kpack.py - creates and checks Kira Knowledge Packs (.kpack).

Needs only Python 3 and the `openssl` command (both exist in Termux / Debian).
Nothing is sent anywhere.

  python3 kpack.py keygen                     # once: makes ~/chei/kira-pack.key.pem (private, with password)
                                              #       and ~/chei/kira-pack.pub.pem (public, goes into the app)
  python3 kpack.py build FOLDER --version 2026.12.20 [--id kira-extra] [--description "..."] [--min-app 240]
  python3 kpack.py verify FILE.kpack [--pub ~/chei/kira-pack.pub.pem]

FOLDER holds the files to ship, with the same paths as inside the pack, for example:
  rules/message_rules.txt   rules/content_rules.txt   rules/disabled_rules.txt   rules/yara/*.yar
  lists/hashes.txt  lists/domains.txt  lists/packages.txt  lists/certs.txt
  lists/allow_hashes.txt  lists/allow_domains.txt  lists/allow_packages.txt  README.txt
  lists/known_apps.txt  lists/code_prints.txt   (only for Kira 2.8.0 or newer: use --min-app 280)

The private key never leaves your phone: never send it, never put it on GitHub.
"""
import argparse, datetime, getpass, hashlib, io, os, re, subprocess, sys, tempfile, zipfile

FORMAT = "kira-pack-1"
PATH = re.compile(r"^(rules/(message_rules|content_rules|disabled_rules)\.txt|rules/yara/[A-Za-z0-9_.-]{1,64}\.yar"
                  r"|lists/(hashes|domains|packages|certs|allow_hashes|allow_domains|allow_packages|known_apps|code_prints)\.txt|README\.txt)$")
KEYDIR = os.path.expanduser("~/chei")
PRIV = os.path.join(KEYDIR, "kira-pack.key.pem")
PUB = os.path.join(KEYDIR, "kira-pack.pub.pem")


def die(msg):
    print("EROARE: " + msg, file=sys.stderr)
    sys.exit(1)


def openssl(*args, data=None):
    try:
        r = subprocess.run(["openssl"] + list(args), input=data, stdout=subprocess.PIPE)
    except FileNotFoundError:
        die("lipsește openssl (instalează: apt install openssl  sau  pkg install openssl)")
    if r.returncode != 0:
        die("openssl a eșuat (" + " ".join(args[:2]) + ")")
    return r.stdout


def with_password(password, *args, data=None):
    """Runs openssl with the key password handed over through a pipe: never on the command line, never in a file."""
    if password is None:
        return subprocess.run(["openssl"] + list(args), input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    r, w = os.pipe()
    try:
        os.write(w, password.encode("utf-8") + b"\n")
        os.close(w)
        w = None
        return subprocess.run(["openssl"] + list(args) + ["-passin", "fd:%d" % r], input=data,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=(r,))
    except FileNotFoundError:
        die("lipsește openssl (instalează: apt install openssl  sau  pkg install openssl)")
    finally:
        if w is not None:
            os.close(w)
        os.close(r)


def unlock(key):
    """Asks for the key password once (three tries) and returns (password, public key PEM)."""
    encrypted = "ENCRYPTED" in open(key, encoding="ascii", errors="replace").read()
    for left in (2, 1, 0):
        password = getpass.getpass("Parola cheii pachetelor (nu se vede în timp ce scrii): ") if encrypted else None
        if encrypted and not password:
            print("Nu ai scris nimic.", file=sys.stderr)
        else:
            r = with_password(password, "pkey", "-in", key, "-pubout")
            if r.returncode == 0:
                return password, r.stdout.decode("ascii")
            if not encrypted:
                die("cheia " + key + " nu poate fi citită")
            print("Parolă greșită." + (" Mai încearcă o dată." if left else ""), file=sys.stderr)
    die("parola cheii pachetelor nu este bună. Este parola aleasă la „keygen” (cea din Vault), nu parola aplicației Kira.")


def pem_to_der(pem):
    b = re.sub(r"-----[^-]+-----|\s", "", pem)
    import base64
    return base64.b64decode(b)


def fingerprint(der):
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def keygen(_):
    if os.path.exists(PRIV):
        die(PRIV + " există deja. Nu îl suprascriu (ai pierde cheia).")
    os.makedirs(KEYDIR, mode=0o700, exist_ok=True)
    print("Alege o parolă pentru cheia pachetelor (o vei cere la fiecare pachet). Salveaz-o în Vault.")
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-aes-256-cbc", "-out", PRIV)
    os.chmod(PRIV, 0o600)
    openssl("pkey", "-in", PRIV, "-pubout", "-out", PUB)
    der = pem_to_der(open(PUB).read())
    print("\nGata.\n  cheie privată (SECRETĂ): " + PRIV + "\n  cheie publică: " + PUB)
    print("  amprenta cheii publice:\n  " + fingerprint(der))
    print("\nScrie amprenta undeva. Construiește din nou Kira (build-termux-debian.sh copiază singur cheia publică în aplicație).")


def build(a):
    folder = os.path.abspath(a.folder)
    if not os.path.isdir(folder):
        die("folderul nu există: " + folder)
    if not re.fullmatch(r"\d+(\.\d+){0,5}", a.version):
        die("versiune invalidă (ex. 2026.12.20)")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", a.id):
        die("id invalid (litere mici, cifre, . _ -)")
    key = a.key or PRIV
    if not os.path.exists(key):
        die("nu găsesc cheia privată " + key + " (rulează întâi: python3 kpack.py keygen)")
    files = []
    for dp, _, names in os.walk(folder):
        for n in sorted(names):
            full = os.path.join(dp, n)
            rel = os.path.relpath(full, folder).replace(os.sep, "/")
            if not PATH.match(rel):
                print("  ignor (nu e permis în pachet): " + rel)
                continue
            files.append((rel, open(full, "rb").read()))
    if not files:
        die("niciun fișier permis în " + folder)
    files.sort()
    m = io.StringIO()
    m.write("format=%s\nid=%s\nversion=%s\ncreated=%s\nmin_app=%d\ndescription=%s\n"
            % (FORMAT, a.id, a.version, datetime.date.today().isoformat(), a.min_app, a.description.replace("\n", " ")))
    for rel, d in files:
        m.write("file=%s %d %s\n" % (hashlib.sha256(d).hexdigest(), len(d), rel))
    manifest = m.getvalue().encode("utf-8")
    password, pub_pem = unlock(key)
    signed = with_password(password, "dgst", "-sha256", "-sign", key, data=manifest)
    if signed.returncode != 0:
        die("semnarea a eșuat: " + signed.stderr.decode("utf-8", "replace").strip()[:300])
    sig = signed.stdout
    pub_der = pem_to_der(pub_pem)
    out = a.out or "%s-%s.kpack" % (a.id, a.version)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.txt", manifest)
        z.writestr("manifest.sig", sig)
        z.writestr("key.pem", "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n" % __import__("base64").b64encode(pub_der).decode())
        for rel, d in files:
            z.writestr(rel, d)
    print("Gata: %s (%d fișiere)\nSemnat cu cheia %s" % (out, len(files), fingerprint(pub_der)))
    verify(argparse.Namespace(file=out, pub=None))


def verify(a):
    with zipfile.ZipFile(a.file) as z:
        names = set(z.namelist())
        manifest, sig = z.read("manifest.txt"), z.read("manifest.sig")
        if a.pub:
            pub_pem = open(os.path.expanduser(a.pub)).read()
        elif "key.pem" in names:
            pub_pem = z.read("key.pem").decode("ascii")
        else:
            die("pachetul nu conține key.pem; dă cheia cu --pub")
        with tempfile.TemporaryDirectory() as t:
            kp, sp, mp = os.path.join(t, "k.pem"), os.path.join(t, "s.sig"), os.path.join(t, "m.txt")
            open(kp, "w").write(pub_pem); open(sp, "wb").write(sig); open(mp, "wb").write(manifest)
            r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", kp, "-signature", sp, mp], stdout=subprocess.PIPE)
        if r.returncode != 0:
            die("semnătura NU este validă")
        declared = {}
        for line in manifest.decode("utf-8").splitlines():
            if line.startswith("file="):
                h, size, path = line[5:].split(" ", 2)
                declared[path] = (h, int(size))
        for path, (h, size) in declared.items():
            d = z.read(path)
            if len(d) != size or hashlib.sha256(d).hexdigest() != h:
                die("fișierul %s nu se potrivește cu manifestul" % path)
        extra = names - set(declared) - {"manifest.txt", "manifest.sig", "key.pem"}
        if extra:
            die("fișiere nedeclarate: " + ", ".join(sorted(extra)))
    print("Verificat: semnătură validă, %d fișiere corecte. Cheia: %s" % (len(declared), fingerprint(pem_to_der(pub_pem))))


def main():
    p = argparse.ArgumentParser(description="Pachete de cunoștințe Kira (.kpack)")
    s = p.add_subparsers(dest="cmd", required=True)
    s.add_parser("keygen", help="creează cheia pachetelor (o singură dată)").set_defaults(fn=keygen)
    b = s.add_parser("build", help="creează un .kpack semnat dintr-un folder")
    b.add_argument("folder"); b.add_argument("--version", required=True); b.add_argument("--id", default="kira-extra")
    b.add_argument("--description", default=""); b.add_argument("--min-app", type=int, default=240)
    b.add_argument("--key"); b.add_argument("--out")
    b.set_defaults(fn=build)
    v = s.add_parser("verify", help="verifică un .kpack"); v.add_argument("file"); v.add_argument("--pub")
    v.set_defaults(fn=verify)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
