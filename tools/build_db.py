#!/usr/bin/env python3
"""Builds app/src/main/assets/database/kira.db, the offline signature database shipped inside the APK.

Sources (whole lists, downloaded at build time):
  threat  : HaGeZi Threat Intelligence Feeds (medium)  - malware, phishing, C2 domains
  scam    : HaGeZi Fake                                 - fake shops / scams
  adult   : HaGeZi NSFW          (used only if the user enables the adult filter)
  gambling: HaGeZi Gambling medium (used only if the user enables the gambling filter)
  hashes  : MalwareBazaar full export (optional, needs a free Auth-Key in env MB_AUTH_KEY)
            filtered to file types that matter on a phone.
  extra   : tools/extra_hashes.txt (sha256 [name]) and tools/extra_domains.txt, if present.
The EICAR test file is always included so users can verify detection.
"""
import csv, io, os, re, sqlite3, sys, tempfile, time, urllib.request, zipfile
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

def main():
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
