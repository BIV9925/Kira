#!/usr/bin/env python3
"""
make_extra.py - prepares the folder for the public "kira-extra" pack: file hashes and web addresses of spy apps
(stalkerware) from the newest Echap list. Only facts Kira can match exactly; package names are left out on purpose,
because any app can copy a package name and packs mark a match as confirmed malware.

  python3 tools/kpack/make_extra.py FOLDER [echap-clone]     # without a clone, the newest list is downloaded from GitHub

Then sign it with the key on the phone: python3 tools/kpack/kpack.py build FOLDER --version ... (see tools/kpack/README.md)
"""
import datetime, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import build_db

README = """Pachet Kira: aplicații de spionaj (stalkerware)
Creat: {day}
Conține {h} amprente de fișiere și {d} adrese de servere.
Sursa: Echap, stalkerware-indicators, https://github.com/AssoEchap/stalkerware-indicators
Licență: Creative Commons Attribution 4.0 (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/
Modificări făcute de Kira: păstrate doar amprentele și adresele aplicațiilor de tip „stalkerware”, fără aplicațiile folosite și pe față (antifurt, GPS).
"""


def main():
    if len(sys.argv) < 2: raise SystemExit(__doc__)
    out = Path(sys.argv[1]).expanduser()
    hashes, _, _, domains = build_db.load_echap(sys.argv[2] if len(sys.argv) > 2 else None)
    (out / 'lists').mkdir(parents=True, exist_ok=True)
    (out / 'lists/hashes.txt').write_text(''.join(f'{h} | {n}\n' for h, n in sorted(hashes.items())), 'utf-8')
    (out / 'lists/domains.txt').write_text(''.join(f'{d} | threat\n' for d in sorted(domains)), 'utf-8')
    (out / 'README.txt').write_text(README.format(day=datetime.date.today().isoformat(), h=len(hashes), d=len(domains)), 'utf-8')
    print(f'Gata: {out} ({len(hashes)} amprente, {len(domains)} adrese). Acum semnează-l cu kpack.py build.')


if __name__ == '__main__':
    main()
