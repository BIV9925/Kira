# Kira – antivirus offline pentru Android

*[English summary below](#english)*

Kira scanează aplicații, fișiere și linkuri **direct pe telefon**. Nu are cont, nu are statistici,
nu trimite lista de aplicații, fișierele sau mesajele utilizatorului nicăieri.

Versiunea curentă: **2.1.5** · Android 8.0+ (minSdk 26, targetSdk 34) · pachet `com.kira.mobile`

## Descărcare
**[Kira-2.1.5.apk](https://github.com/BIV9925/Kira/raw/main/apk/Kira-2.1.5.apk)** · pachet `com.kira.mobile`, versiunea 2.1.5

SHA-256: `67bb2ac3c4a7e7d7c2022c4ec0002f2f36300189a4e99a6c697de35faa1a6b45`
(verifici cu `sha256sum Kira-2.1.5.apk`; amprenta e și în [`apk/SHA256SUMS.txt`](apk/SHA256SUMS.txt)).

APK-ul este semnat cu cheia de release a autorului (certificat `CN=Kira, O=BIV9925`, SHA-256 `20:BE:79:3D:5C:0E:A2:41:AC:E6:5C:D3:27:85:1B:72:0A:29:01:1C:F7:6A:16:3A:6C:4B:EE:5E:1A:29:CB:37`).
Versiunile până la 2.1.4 erau semnate cu o cheie de dezvoltare (debug).

### Ai instalat 2.1.4 sau mai veche? Dezinstalează o singură dată
Android acceptă o actualizare doar dacă e semnată cu aceeași cheie ca aplicația instalată. Versiunile până la 2.1.4
erau semnate cu o cheie debug, iar 2.1.5 cu cheia de release, deci actualizarea directă dă eroarea
„Aplicația nu a fost instalată” / „pachetul intră în conflict”. Pașii, o singură dată:
1. (opțional) notează setările și cheile API pe care le-ai pus în Kira; lista de carantină și istoricul se pierd;
2. dezinstalează Kira (Setări › Aplicații › Kira › Dezinstalează);
3. instalează 2.1.5. În Obtainium: șterge Kira din listă și adaug-o din nou (sau „Reinstalează”).

De aici încolo, toate actualizările se instalează normal, peste versiunea existentă.

## Ce face
| Funcție | Cum funcționează | Internet? |
|---|---|---|
| Scanare aplicații | SHA-256 al APK-ului, certificatul de semnare și numele pachetului comparate cu baza locală; reguli de cod (mineri, bot Telegram, interceptare SMS, blocare telefon); combinații de permisiuni tipice troienilor bancari, aplicațiilor spion, dropper-elor și ransomware. Permisiunile singure nu fac o aplicație „malware”. | Nu |
| Aplicații noi/actualizate | Verificate imediat la instalare și, ca plasă de siguranță, la 15 minute, cu notificare discretă. Scanare completă opțională la 24 de ore. | Nu |
| Scanare fișiere | Folder ales de utilizator (fără permisiuni) sau toată memoria (cu „Acces la toate fișierele”). Hash, EICAR, extensii duble (`factura.pdf.apk`), fișiere deghizate, APK-uri analizate complet. | Nu |
| Carantină | Fișierul e mutat în spațiul privat al aplicației, mascat (nu poate fi deschis/instalat), originalul e șters. Se poate restaura. | Nu |
| Linkuri | Lipești un link sau tot mesajul; Kira găsește toate linkurile și analizează textul. Imitații de branduri, litere false, IP-uri ascunse, redirecționări, texte tipice de înșelătorie; ~470.000 de domenii periculoase în baza locală. | Nu (opțional „Află destinația”) |
| Filtru web | Blochează site-uri periculoase / adulți / jocuri de noroc în toate aplicațiile (VPN local doar pentru DNS). | Doar DNS-ul normal al rețelei |
| Linkuri din mesaje | Selectezi textul mesajului în orice aplicație → „Verifică cu Kira” (meniul de text), sau Distribuie › Kira, sau Lipește din clipboard. Fără acces la SMS sau notificări. | Nu |
| Verificare online anonimă | Opțional, Google Safe Browsing v5: se trimit **doar primii 4 octeți din hash-ul SHA-256** al adresei, niciodată linkul. Comparația se face pe telefon. Necesită cheie API proprie. | Da, anonim |
| VirusTotal | Opțional, cu cheia ta: în detaliile unui fișier sau al unei aplicații se trimite **doar amprenta SHA-256**, niciodată fișierul. | Doar la cerere |
| Actualizare semnături | Descarcă **liste întregi** (HaGeZi; MalwareBazaar, URLhaus și ThreatFox de la abuse.ch, cu Auth-Key gratuit). Nu se trimite nimic despre utilizator. Sau import offline dintr-un fișier. | Doar la cerere (sau automat, dacă pornești asta) |
| Istoric local | Scanări, detecții și acțiuni, cu data, motivul și sursa detecției. Rămâne pe telefon și se poate șterge. | Nu |

Mai multe detalii despre ce date pleacă din telefon (și ce nu pleacă niciodată): **[PRIVACY.md](PRIVACY.md)**.

## Compilare
Poți și să compilezi singur, de exemplu pe telefon în Termux cu Debian.
```bash
git clone https://github.com/BIV9925/Kira.git
cd Kira
bash build-termux-debian.sh
```
Cerințe, pași completi, compilare fără Gradle și semnare release: **[BUILD.md](BUILD.md)**.

## Istoric
Ce s-a schimbat în fiecare versiune (2.0.0 – 2.1.6): **[CHANGELOG.md](CHANGELOG.md)**.

## Limitări (oneste)
- Fără cheie MalwareBazaar, baza conține doar semnătura de test EICAR pentru fișiere; detecția aplicațiilor se bazează pe reguli și comportament. Cu cheia (gratuită), se adaugă semnături noi la fiecare actualizare.
- Niciun antivirus nu garantează 100%. „Curat” înseamnă că nu s-a găsit nimic cunoscut sau suspect.
- Pe Android 11+, folderul Download și rădăcina memoriei se pot scana doar cu „Acces la toate fișierele”.
- Analiza mesajelor și a linkurilor este o estimare locală după conținut: nu vede expeditorul real și nu deschide site-ul. Un link care nu e pe nicio listă (locală sau Google Safe Browsing) nu este automat sigur; site-urile noi de phishing apar adesea înainte să fie listate.
- „Află destinația” întreabă doar serviciile de scurtare; dacă un serviciu ascunde destinația în spatele unei pagini cu buton sau captcha, Kira spune că n-a putut-o afla.

## Licență
Codul Kira este publicat sub **[PolyForm Strict License 1.0.0](LICENSE.md)**.
Pe scurt: poți citi codul și îl poți folosi în scop personal sau necomercial, dar **nu ai voie să-l modifici,
să faci lucrări derivate sau să-l redistribui**. Textul licenței este cel care contează, nu acest rezumat.

Required Notice: Copyright (c) 2026 BIV9925 (https://github.com/BIV9925/Kira)

Licența se aplică doar codului scris pentru Kira. Listele de semnături incluse în aplicație
(`app/src/main/assets/database/kira.db`, listele din `app/src/main/assets/`) provin din surse terțe
și își păstrează licențele lor; vezi [`app/src/main/assets/licenses/sources.txt`](app/src/main/assets/licenses/sources.txt)
(de ex. HaGeZi DNS Blocklists – GPL-3.0, MalwareBazaar – CC0).

---

<a id="english"></a>
## English

**Kira is an offline antivirus for Android.** It scans installed apps, files and links on the phone itself.
No account, no analytics, and it never uploads your app list, files or messages.

- **Apps:** APK SHA-256, signing certificate and package name checked against a local database, plus code rules
  (miners, Telegram bots, SMS interception, device lockers) and permission combinations typical of banking trojans and spyware.
- **Files:** hashes, EICAR, double extensions, disguised files, full APK analysis, ZIP/JAR/XAPK contents; quarantine with restore.
- **Links:** paste a link or a whole message; Kira finds lookalike domains, homoglyphs, hidden IPs, redirects, encoded paths
  and typical scam text. ~470,000 known-bad domains are bundled.
- **Web filter (optional):** local DNS-only VPN that blocks dangerous / adult / gambling sites in every app.
- **Optional online checks, with your own API keys:** Google Safe Browsing v5 (only a 4-byte hash prefix of the URL is sent),
  VirusTotal (only the file's SHA-256 fingerprint is sent, never the file), signature list downloads from HaGeZi and
  abuse.ch (MalwareBazaar, URLhaus, ThreatFox). See [PRIVACY.md](PRIVACY.md).

**Signing:** from 2.1.5 Kira is signed with the author's release key. If you have 2.1.4 or older (debug-signed),
uninstall it once before installing 2.1.5; later updates install normally.

**Download:** [Kira-2.1.5.apk](https://github.com/BIV9925/Kira/raw/main/apk/Kira-2.1.5.apk) (release-signed), SHA-256 `67bb2ac3c4a7e7d7c2022c4ec0002f2f36300189a4e99a6c697de35faa1a6b45`.

**Build:** `bash build-termux-debian.sh` in Termux/Debian or any Debian/Ubuntu machine (OpenJDK 17+, Gradle 8.13+,
Android SDK platform 34). Details in [BUILD.md](BUILD.md) (Romanian).

**License:** [PolyForm Strict 1.0.0](LICENSE.md). The source is public so anyone can read and audit it, but it may not be
modified, used to make derivative works, or redistributed. Bundled third-party signature lists keep their own licenses.
