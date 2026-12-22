# Pachete de cunoștințe Kira (.kpack)

Un `.kpack` aduce lui Kira liste și reguli noi fără o versiune nouă a aplicației. Este semnat cu cheia ta; Kira refuză orice pachet modificat.

**Cheia privată și parola ei rămân doar pe telefonul tău.** Nu le trimite nimănui și nu le pune pe GitHub. Nici Claude nu are nevoie de ele.

Comenzile se dau în Debian (Termux), din folderul Kira, una câte una.

## O singură dată: cheia pachetelor

Fă acest pas **înainte** să compilezi Kira: `build-termux-debian.sh` pune singur cheia publică în aplicație.

```
python3 tools/kpack/kpack.py keygen
```

Alege o parolă nouă și salveaz-o în Vault. Copiază folderul `~/chei` și în backup-ul tău.

## Pentru fiecare pachet

1. Pregătește listele (descarcă lista Echap la zi):

```
python3 tools/kpack/make_extra.py ~/kira-extra
```

2. Semnează (schimbă data; cere parola cheii o singură dată):

```
python3 tools/kpack/kpack.py build ~/kira-extra --version 2026.12.22 --description "Aplicatii de spionaj (Echap, CC BY 4.0)"
```

3. Copiază fișierul în Download:

```
cp kira-extra-2026.12.22.kpack /mnt/dl/
```

4. Încearcă-l întâi pe telefonul tău: Kira › Setări › Pachete .kpack › importă fișierul.
5. Pune-l la https://github.com/BIV9925/Kira/releases : deschide versiunea curentă, Edit, trage fișierul la „Attach binaries”, Update release.

`python3 tools/kpack/kpack.py verify FIȘIER.kpack` arată dacă semnătura și fișierele sunt corecte.
