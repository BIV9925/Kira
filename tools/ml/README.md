# Modelul AI offline al Kira (analiza mesajelor)

**Nu e nevoie de nimic de aici ca să compilezi aplicația**: modelul antrenat e deja în `app/src/main/assets/ml/kira_text.bin`.
Folderul acesta e doar pentru re-antrenare (pe un calculator cu Python 3, numpy, scipy; ~3 GB RAM, ~5 minute).

## Ce e modelul
Un „filtru învățat”, ca filtrul de spam din Gmail, nu un chatbot. Textul e pregătit (litere mici, fără diacritice; linkurile,
sumele, telefoanele, IBAN-urile și codurile devin semne generice), apoi se extrag cuvinte, perechi de cuvinte și grupuri de
3-5 litere (aproape 4 milioane de „căsuțe”, 2^22). Fiecare căsuță are o pondere învățată (int8). Rezultatul este o probabilitate
de fraudă. În aplicație rulează în Java pur (`TextModel.java`), offline, în ~1 ms.

Am încercat și o rețea neuronală cu un strat ascuns (32 neuroni, 32 MB): nu a fost mai bună pe datele de test, deci varianta
liniară (4 MB) a rămas. Un model de limbaj mare (tip BERT) ar putea fi mai bun, dar are 100-500 MB și are nevoie de o bibliotecă
nativă suplimentară; nu e inclus.

Cum lucrează cu regulile (`MessageEngine.java`):
- regulile explică „de ce”; modelul prinde fraudele formulate altfel;
- modelul peste pragul „suspect” = semn real (45 de puncte); cu un link sau cu alt semn → **Suspect**;
- peste 98,5% și text de cel puțin 6 cuvinte → **Suspect** singur;
- peste pragul „atenție” → **Atenție**;
- frazele de avertizare („nu divulga codul”, „we will never ask…”) și linkurile oficiale (bcr.ro, fancourier.ro…) sunt scoase din textul pe care îl vede modelul;
- doar română și engleză; pentru alte limbi rămân doar regulile.

## Re-antrenare
```
bash tools/ml/fetch_data.sh
```
```
python3 tools/ml/prepare.py
```
```
python3 tools/ml/train.py --linear
```
```
bash tools/ml/evaluate.sh
```
```
bash tools/tests/run-tests.sh
```
`train.py` scrie modelul și `tools/tests/ml_vectors.tsv` (400 de mesaje de control: testele verifică faptul că Java pregătește
textul exact ca Python și dă aceeași probabilitate). Pragurile se aleg automat pe datele de validare: „suspect” = cel mult ~0,5%
din mesajele normale peste el, „atenție” = cel mult ~2%.

Datele de test nu sunt folosite la antrenare. Mesajele românești din scam-detector-ro sunt împărțite **pe tipuri de fraudă**,
deci testul conține tipuri și formulări pe care modelul nu le-a văzut. Colecțiile și licențele: `DATASETS.md`.
