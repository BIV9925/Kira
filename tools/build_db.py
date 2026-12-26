#!/usr/bin/env python3
"""Builds app/src/main/assets/database/kira.db, the offline signature database shipped inside the APK.

Sources (whole lists, downloaded at build time):
  threat  : HaGeZi Threat Intelligence Feeds (medium)  - malware, phishing, C2 domains
  scam    : HaGeZi Fake                                 - fake shops / scams
  adult   : HaGeZi NSFW          (used only if the user enables the adult filter)
  gambling: HaGeZi Gambling medium (used only if the user enables the gambling filter)
  hashes  : MalwareBazaar full export (optional, needs a free Auth-Key in env MB_AUTH_KEY)
            filtered to file types that matter on a phone.
  echap   : AssoEchap/stalkerware-indicators, CC BY 4.0 (credit in assets/licenses/sources.txt): spy apps used against
            partners/family. Hashes (SHA-256), signing certificates (SHA-1), package names, servers and web sites.
  extra   : tools/extra_hashes.txt (sha256 [name]) and tools/extra_domains.txt, if present.
The EICAR test file is always included so users can verify detection.

  python3 tools/build_db.py                 # everything, from scratch
  python3 tools/build_db.py --echap [DIR]   # only refreshes the Echap rows in the existing database (DIR = local clone)
  python3 tools/build_db.py --feed adult    # only refreshes one list of web sites (threat, scam, adult, gambling)
"""
import csv, io, os, re, shutil, sqlite3, sys, tempfile, time, urllib.request, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'app/src/main/assets/database/kira.db'
HAGEZI = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/'
FEEDS = [('threat', HAGEZI + 'tif.medium-onlydomains.txt', 20000),
         ('scam', HAGEZI + 'fake-onlydomains.txt', 1000),
         ('adult', HAGEZI + 'nsfw-onlydomains.txt', 10000),
         ('gambling', HAGEZI + 'gambling.medium-onlydomains.txt', 10000)]
MB_TYPES = {'apk', 'dex', 'elf', 'jar', 'zip', 'rar', '7z', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'rtf',
            'js', 'html', 'htm', 'sh', 'hta', 'vbs', 'lnk', 'iso', 'exe', 'dll', 'msi', 'bat', 'ps1'}
EICAR = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
EICAR_ZIPS = {
    '2546dcffc5ad854d4ddc64fbf056871cd5a00f2471cb7a5bfd4ac23b6e9eedad': 'EICAR-Test-File în arhivă ZIP (test inofensiv)',
    'e1105070ba828007508566e28a2b8d4c65d192e9eaf3b7868382b7cae747b397': 'EICAR-Test-File în arhivă ZIP dublă (test inofensiv)',
}
DOMAIN = re.compile(r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$')
SHA = re.compile(r'^[0-9a-f]{64}$')

def fetch(url, limit=200 * 1024 * 1024):
    req = urllib.request.Request(url, headers={'User-Agent': 'Kira-DB-Builder'})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read(limit + 1)
    if len(data) > limit: raise RuntimeError('download too large: ' + url)
    return data

def clean(line):
    x = line.strip().lower()
    if not x or x[0] in '#!': return None
    if x.startswith('||'): x = x[2:].split('^', 1)[0]
    parts = x.split()
    x = parts[1] if len(parts) > 1 and parts[0] in ('0.0.0.0', '127.0.0.1') else parts[0]
    x = x.removeprefix('*.').removeprefix('www.').rstrip('.')
    try: x = x.encode('idna').decode('ascii')
    except Exception: return None
    return x if DOMAIN.match(x) else None

ECHAP = 'https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/'
# Shared or public infrastructure that appears among the servers used by those apps: blocking it would break other things.
ECHAP_SKIP = {'apprtc.appspot.com'}
ECHAP_SKIP_SUFFIX = ('.windows.net', '.cloudapp.azure.com', '.elb.amazonaws.com', '.googleusercontent.com')

# Tools that many people install knowingly on their own phone (anti-theft, fleet GPS, remote support): Echap lists them because
# they are also abused. Kira only mentions them (source "echap-dual"), so their files and web sites are not marked as dangerous.
ECHAP_DUAL = {'Traccar', 'FindMyKids', 'WheresMyDroid', 'WiseMo', 'FindMyPhone', 'bark', 'SpyTec', 'Trackji', 'SentryPC',
              'SMSForward', 'AndroidLost', 'AntiFurtoDroid', 'Cerberus'}

def read_ioc(text):
    """ioc.yaml is a plain list of maps with lists inside: read without a YAML library (the phone has only Python)."""
    out, cur, path = [], None, []
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith('#'): continue
        if raw.startswith('- '): cur = {}; out.append(cur); raw = '  ' + raw[2:]; path = []
        ind = len(raw) - len(raw.lstrip()); body = raw.strip()
        if body.startswith('- '):
            cur.setdefault('/'.join(k for _, k in path), []).append(body[2:].strip().strip('\'"'))
            continue
        k, _, v = body.partition(':')
        path = [x for x in path if x[0] < ind] + [(ind, k.strip())]
        if v.strip(): cur['/'.join(x for _, x in path)] = v.strip().strip('\'"')
    return out

def load_echap(folder=None):
    """Rows (hashes, certs, packages, domains) from the Echap indicators. Only apps typed "stalkerware", not parental control."""
    def get(name):
        return (Path(folder) / name).read_text('utf-8') if folder else fetch(ECHAP + name).decode('utf-8')
    apps, watch = read_ioc(get('ioc.yaml')), read_ioc(get('watchware.yaml'))
    skip_cert = {c.upper() for a in watch for c in a.get('certificates', [])}
    hashes, certs, packages, domains = {}, {}, {}, set()
    for a in apps:
        if a.get('type') != 'stalkerware': continue
        for c in a.get('certificates', []):
            if re.fullmatch(r'[0-9A-Fa-f]{40}', c) and c.upper() not in skip_cert: certs[c.lower()] = a['name']
        for p in a.get('packages', []): packages[p] = a['name']
        if a['name'] in ECHAP_DUAL: continue
        for h in a.get('websites', []) + a.get('c2/domains', []):
            d = clean(h)
            if d and d not in ECHAP_SKIP and not d.endswith(ECHAP_SKIP_SUFFIX): domains.add(d)
    for r in csv.DictReader(io.StringIO(get('samples.csv'))):
        h = r['SHA256'].strip().lower()
        if SHA.match(h) and r['App'].strip() not in ECHAP_DUAL: hashes[h] = 'Stalkerware ' + r['App'].strip() + ' (aplicație de spionaj)'
    if len(hashes) < 2000 or len(certs) < 300 or len(packages) < 400: raise SystemExit('echap: format schimbat sau date incomplete')
    return hashes, certs, packages, domains

def add_echap(db, folder=None):
    hashes, certs, packages, domains = load_echap(folder)
    for t in ('hashes', 'certs', 'packages', 'domains'): db.execute(f"DELETE FROM {t} WHERE source IN ('echap', 'echap-dual')")
    db.executemany("INSERT OR IGNORE INTO hashes VALUES(?,?,'echap')", hashes.items())
    for table, rows in (('certs', certs), ('packages', packages)):
        db.executemany(f"INSERT OR IGNORE INTO {table} VALUES(?,?,?)",
                       ((k, n, 'echap-dual' if n in ECHAP_DUAL else 'echap') for k, n in rows.items()))
    db.executemany("INSERT OR IGNORE INTO domains VALUES(?,'threat','echap')", ((d,) for d in domains))
    n = f'echap {len(hashes)} hashes, {len(certs)} certs, {len(packages)} packages, {len(domains)} domains'
    db.execute("INSERT OR REPLACE INTO metadata VALUES('echap',?)", (time.strftime('%Y-%m-%d', time.gmtime()) + ': ' + n,))
    print(n, flush=True)

def refresh_echap(folder):
    fd, tmp = tempfile.mkstemp(suffix='.db', dir=str(OUT.parent)); os.close(fd)
    shutil.copyfile(OUT, tmp)
    db = sqlite3.connect(tmp)
    add_echap(db, folder); db.commit()
    assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    db.execute('VACUUM'); db.close(); os.replace(tmp, OUT)
    print('OK', OUT, OUT.stat().st_size, 'bytes')

def refresh_feed(cat):
    url, minimum = next((u, m) for c, u, m in FEEDS if c == cat)
    vals = {d for l in fetch(url).decode('utf-8', 'replace').splitlines() if (d := clean(l))}
    if len(vals) < minimum: raise SystemExit(f'{cat}: only {len(vals)} domains')
    fd, tmp = tempfile.mkstemp(suffix='.db', dir=str(OUT.parent)); os.close(fd)
    shutil.copyfile(OUT, tmp)
    db = sqlite3.connect(tmp)
    db.execute('DELETE FROM domains WHERE source=?', ('feed:' + cat,))
    db.executemany('INSERT OR IGNORE INTO domains VALUES(?,?,?)', ((d, cat, 'feed:' + cat) for d in vals))
    old = db.execute("SELECT value FROM metadata WHERE key='counts'").fetchone()[0]
    db.execute("UPDATE metadata SET value=? WHERE key='counts'", (re.sub(cat + r':\d+', f'{cat}:{len(vals)}', old),))
    db.execute('INSERT OR REPLACE INTO metadata VALUES(?,?)', (cat, time.strftime('%Y-%m-%d', time.gmtime()) + f': {len(vals)} domains'))
    db.commit()
    assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    db.execute('VACUUM'); db.close(); os.replace(tmp, OUT)
    print('OK', cat, len(vals), 'domains', OUT.stat().st_size, 'bytes')

def main():
    if len(sys.argv) > 1 and sys.argv[1] == '--echap': return refresh_echap(sys.argv[2] if len(sys.argv) > 2 else None)
    if len(sys.argv) > 2 and sys.argv[1] == '--feed': return refresh_feed(sys.argv[2])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(suffix='.db', dir=str(OUT.parent)); os.close(fd)
    db = sqlite3.connect(tmp)
    db.executescript('''
      CREATE TABLE hashes(sha256 TEXT PRIMARY KEY, name TEXT, source TEXT) WITHOUT ROWID;
      CREATE TABLE certs(sha256 TEXT PRIMARY KEY, name TEXT, source TEXT) WITHOUT ROWID;
      CREATE TABLE packages(name TEXT PRIMARY KEY, label TEXT, source TEXT) WITHOUT ROWID;
      CREATE TABLE domains(domain TEXT NOT NULL, category TEXT NOT NULL, source TEXT, PRIMARY KEY(domain, category)) WITHOUT ROWID;
      CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT);''')
    counts = {}
    for cat, url, minimum in FEEDS:
        print('Downloading', cat, flush=True)
        vals = {d for l in fetch(url).decode('utf-8', 'replace').splitlines() if (d := clean(l))}
        if len(vals) < minimum: raise SystemExit(f'{cat}: only {len(vals)} domains')
        db.executemany('INSERT OR IGNORE INTO domains VALUES(?,?,?)', ((d, cat, 'feed:' + cat) for d in vals))
        counts[cat] = len(vals); print(f'  {len(vals):,} domains', flush=True)

    db.execute('INSERT OR REPLACE INTO hashes VALUES(?,?,?)', (EICAR, 'EICAR-Test-File (test inofensiv)', 'eicar.org'))
    for h, n in EICAR_ZIPS.items():
        db.execute('INSERT OR REPLACE INTO hashes VALUES(?,?,?)', (h, n, 'eicar.org'))
    key = os.environ.get('MB_AUTH_KEY', '').strip()
    if key:
        print('Downloading MalwareBazaar full export (large)…', flush=True)
        raw = fetch(f'https://mb-api.abuse.ch/v2/files/exports/{key}/full.zip', 2 * 1024 * 1024 * 1024)
        z = zipfile.ZipFile(io.BytesIO(raw))
        n = 0
        with z.open(z.namelist()[0]) as f:
            for row in csv.reader(io.TextIOWrapper(f, 'utf-8', errors='replace')):
                if not row or row[0].startswith('#') or len(row) < 9: continue
                sha, ftype, fam = row[1].strip().strip('"').lower(), row[6].strip().strip('"').lower(), row[8].strip().strip('"')
                if SHA.match(sha) and ftype in MB_TYPES:
                    db.execute('INSERT OR REPLACE INTO hashes VALUES(?,?,?)', (sha, (fam if fam and fam != 'n/a' else 'Malware') + f' ({ftype})', 'MalwareBazaar')); n += 1
        counts['malwarebazaar'] = n; print(f'  {n:,} hashes', flush=True)
    else:
        print('MB_AUTH_KEY not set: skipping MalwareBazaar hashes (the app can download them later).', flush=True)

    add_echap(db)
    for name, cat in (('extra_hashes.txt', None), ('extra_domains.txt', 'threat')):
        p = ROOT / 'tools' / name
        if not p.exists(): continue
        for line in p.read_text('utf-8').splitlines():
            parts = line.strip().split(None, 1)
            if not parts or parts[0].startswith('#'): continue
            if cat is None and SHA.match(parts[0].lower()):
                db.execute('INSERT OR REPLACE INTO hashes VALUES(?,?,?)', (parts[0].lower(), parts[1] if len(parts) > 1 else 'Malware', 'extra'))
            elif cat and (d := clean(parts[0])):
                db.execute('INSERT OR IGNORE INTO domains VALUES(?,?,?)', (d, cat, 'extra'))

    db.executemany('INSERT OR REPLACE INTO metadata VALUES(?,?)', [
        ('built_at_utc', time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())),
        ('counts', ','.join(f'{k}:{v}' for k, v in counts.items()))])
    db.commit()
    assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    db.execute('VACUUM'); db.close()
    os.replace(tmp, OUT)
    print('OK', OUT, OUT.stat().st_size, 'bytes')

if __name__ == '__main__':
    main()
