# Modelul AI offline pentru permisiuni (Kira 2.6.0)

**Nu e nevoie de nimic de aici ca să compilezi aplicația**: modelul antrenat e deja în `app/src/main/assets/ml/kira_perm.txt`.

## Ce face
Primește lista de permisiuni cerute de o aplicație și dă o probabilitate (0-100%) ca acest set să semene cu al aplicațiilor
malware din antrenare. Este o regresie logistică: o pondere pentru fiecare permisiune, adunate. Rulează pe telefon în
`PermissionAudit.java`, în microsecunde, fără internet.

Lângă model, Kira ghicește **tipul aplicației** (`app_types.txt`: lanternă, calculator, mesagerie, bancă, control parental…)
și spune pe înțeles ce permisiuni nu se potrivesc cu tipul („o lanternă care cere SMS”). Această parte se explică singură;
modelul e doar un al doilea semn.

## Date
NATICUSdroid (Android Permissions) Dataset, A. Mathur 2021, UCI Machine Learning Repository, doi 10.24432/C5FS64, **CC BY 4.0**.
29.332 de aplicații din 2010-2019: 14.632 normale, 14.700 malware, 86 de permisiuni (o coloană greșită, „android.permission.android.permission.READ_PHONE_STATE”, e scoasă).
Setul NU e în depozit: pune `data.csv` în `~/kira-ml-data/naticusdroid/`.

## Rezultat măsurat (validare încrucișată în 5 părți: fiecare aplicație e notată de un model care nu a văzut-o)
| Prag | Acuratețe | Malware găsit | Aplicații normale semnalate |
|---|---|---|---|
| 50% | 96,0% | 96,5% | 4,7% |
| „atenție” (43%) | 95,9% | 96,7% | 5,0% |
| „ridicat” (89%) | 92,2% | 85,4% | 1,0% |

## Limite (de ce nu decide singur)
- Aplicațiile sunt din 2010-2019. Unele ponderi reflectă epoca, nu pericolul (de ex. aplicațiile noi au aproape toate notificări push Firebase,
  ceea ce coboară scorul; malware-ul vechi nu le avea). O aplicație modernă legitimă cu multe funcții (WhatsApp) poate ieși peste pragul de atenție.
- De aceea în Kira: modelul apare în Raportul Pro cu explicație și, pentru aplicații din afara magazinelor oficiale, poate adăuga cel mult
  „Atenție”, și doar împreună cu permisiuni neobișnuite pentru tipul aplicației. Nu face niciodată singur o aplicație „Suspectă” sau „Malware”.

## Re-antrenare
```
python3 tools/ml/perm/train_perm.py
```
```
bash tools/tests/run-tests.sh
```
