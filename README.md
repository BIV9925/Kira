# Kira – antivirus offline pentru Android

*[English summary below](#english)*

Kira scanează aplicații, fișiere și linkuri **direct pe telefon**. Nu are cont, nu are statistici,
nu trimite lista de aplicații, fișierele sau mesajele utilizatorului nicăieri.

Versiunea curentă: **3.0.0** · Android 8.0+ (minSdk 26, targetSdk 34) · pachet `com.kira.mobile`

## Descărcare
**[Kira-2.9.0.apk](https://github.com/BIV9925/Kira/raw/main/apk/Kira-2.9.0.apk)** · pachet `com.kira.mobile`, versiunea 2.9.0

SHA-256: `106d42a8c180bd8fee5eabacdc194432d76635d7defd2503b7e96086bd933dde`
(verifici cu `sha256sum Kira-2.9.0.apk`; amprenta e și în [`apk/SHA256SUMS.txt`](apk/SHA256SUMS.txt)).

APK-ul este semnat cu cheia de release a autorului (certificat `CN=Kira, O=BIV9925`, SHA-256 `A8:62:5B:0A:5C:E7:5D:94:84:25:E6:A4:D1:21:10:A5:B3:8B:14:F0:25:A0:7A:C3:A5:BF:5E:E8:3B:D3:90:A2`).
Cheia s-a schimbat la 2.1.6: 2.1.5 era semnată cu o cheie mai veche, retrasă, iar versiunile până la 2.1.4 cu o cheie de dezvoltare (debug).

### Ai instalat 2.1.5 sau mai veche? Dezinstalează o singură dată
Android acceptă o actualizare doar dacă e semnată cu aceeași cheie ca aplicația instalată. Kira 2.1.6 are o cheie nouă,
deci actualizarea directă dă eroarea „Aplicația nu a fost instalată” / „pachetul intră în conflict”. Pașii, o singură dată:
1. (opțional) notează setările și cheile API pe care le-ai pus în Kira; lista de carantină și istoricul se pierd;
2. dezinstalează Kira (Setări › Aplicații › Kira › Dezinstalează);
3. instalează 2.1.6. În Obtainium: șterge Kira din listă și adaug-o din nou.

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
| Mesaje fără linkuri | Textul e analizat întotdeauna, după context (ex. „nu divulga codul” nu e o cerere de cod), cu categorie: bancă, curier, crypto, job, donații, suport fals etc. | Nu |
| Model AI offline (2.5.0) | Un model învățat din zeci de mii de mesaje de fraudă și mesaje normale (română și engleză) dă fiecărui mesaj o notă, lângă reguli. Prinde fraudele scrise altfel decât se aștepta. 4 MB, rulează doar pe telefon, ~1 ms. Detalii și acuratețea măsurată: [tools/ml/README.md](tools/ml/README.md), [CHANGELOG.md](CHANGELOG.md). | Nu |
| Rezultate simple (2.6.0) | Verdict în cuvinte simple, o propoziție de ce, permisiuni pe rânduri scurte; detaliile apar doar când apeși. | Nu |
| Urmăritori în aplicații (2.6.0) | Găsește în codul aplicațiilor SDK-urile de reclame, profilare și analiză (104 firme: AdMob, Facebook, AppsFlyer…), offline. | Nu |
| Permisiuni nejustificate (2.6.0) | Ghicește tipul aplicației (lanternă, bancă, mesagerie…) și arată ce permisiuni nu se potrivesc; plus un model AI offline antrenat pe 29.332 de aplicații. Doar „Atenție”, niciodată malware singur. | Nu |
| Kira Pro (2.6.0, gratuit) | Raport complet pe aplicație: toate permisiunile, urmăritori, rețea (cât trimite, în fundal, noaptea, domenii), scor AI, amprente, certificat; export PDF/text. | Nu |
| Carantină automată (2.6.0) | Malware confirmat (semnătură exactă) e izolat imediat; pentru aplicații Kira cere dezinstalarea; site-urile periculoase intră în filtrul web. | Nu |
| Aplicații de spionaj (2.8.0) | Peste 3.000 de amprente și 470 de certificate de stalkerware, de la asociația Echap (CC BY 4.0), incluse în aplicație. | Nu |
| Aplicații impostoare (2.8.0) | Compară numele și semnătura cu 111 aplicații des imitate (bănci, curieri, mesagerie) și cu certificatele publicate de firmele lor. | Nu |
| Cod ascuns (2.8.0) | Găsește aplicațiile împachetate sau criptate, codul deghizat și APK-urile stricate intenționat. | Nu |
| Alertă la acces periculos (2.8.0) | Notificare când o aplicație din afara magazinului primește Accesibilitate sau acces la notificări; compară versiunile și leagă semnele de la instalare. | Nu |
| Unde ajung datele (2.8.0) | Firmele și țările cu care aplicația e construită să vorbească, separat: căutat cu adevărat, cod în aplicație, doar adresă scrisă. | Nu |
| Arhive 7z și RAR (2.8.0) | Deschise cu cod propriu, fără biblioteci, și verificate fișier cu fișier, la fel ca ZIP. | Nu |
| Documente, scurtături și scripturi (2.9.0) | Linkurile din PDF, Word, .url, .ics și .eml, macro-uri, pagini salvate, SVG, scripturi. Citite ca text, nimic nu este pornit. | Nu |
| Aplicații care citesc SMS (2.9.0) | O aplicație din afara magazinului care citește SMS-urile este semnalată: „Suspect” dacă pare curier, bancă sau invitație, ori dacă este ascunsă. | Nu |
| Coduri QR dintr-o poză (3.0.0) | Alegi sau distribui o poză cu un cod; Kira arată ce conține și verifică linkul. Fără cameră, doar în memorie: nu salvează, nu deschide și nu descarcă nimic. | Nu |
| „Am fost păcălit, ce fac?” (3.0.0) | Pașii, în ordine: banca, Accesibilitatea, dezinstalarea, parolele, dovezile, DNSC (1911). | Nu |
| Certificate și Accesibilitate (3.0.0) | Avertizează când în telefon apare un certificat adăugat de altcineva decât producătorul și arată ce aplicații îți văd ecranul sau notificările. | Nu |
| Pachete de cunoștințe | Fișiere `.kpack` semnate digital cu reguli și liste noi; verificare completă înainte de instalare, rezervă și rollback. | Nu (le importi tu) |
| USB Guard | Stick USB / card SD verificat doar în citire la conectare; trucuri de viermi USB; raport parțial dacă e scos. | Nu |
| Mod offline | Un singur comutator oprește orice conexiune; jurnal local „Ce trimite Kira pe internet”. | Nu |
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
Ce s-a schimbat în fiecare versiune: **[CHANGELOG.md](CHANGELOG.md)**.

## Limitări (oneste)
- Fără cheie MalwareBazaar, baza de fișiere conține aplicații de spionaj (Echap), câteva familii de malware de sistem și testul EICAR; restul detecției se bazează pe reguli și comportament. Cu cheia (gratuită), se adaugă semnături noi la fiecare actualizare.
- Niciun antivirus nu garantează 100%. „Curat” înseamnă că nu s-a găsit nimic cunoscut sau suspect.
- Pe Android 11+, folderul Download și rădăcina memoriei se pot scana doar cu „Acces la toate fișierele”.
- Analiza mesajelor și a linkurilor este o estimare locală după conținut: nu vede expeditorul real și nu deschide site-ul. Un link care nu e pe nicio listă (locală sau Google Safe Browsing) nu este automat sigur; site-urile noi de phishing apar adesea înainte să fie listate.
- USB Guard nu poate împiedica alte aplicații să deschidă fișierele de pe stick înainte de finalul verificării (Android nu permite). Stickurile NTFS de obicei nu sunt citite deloc de Android.
- Arhivele ZIP, 7z, RAR, GZIP și TAR se deschid; cele cu parolă, împărțite în mai multe fișiere sau cu compresii rare (PPMd, BZip2 în 7z, RAR 2.x) apar ca „Analiză parțială”.
- „Unde ajung datele” arată firma și țara ei, nu locul serverului; Kira nu vede ce date pleacă, iar legăturile directe la o adresă IP nu apar.
- Rudele unui virus se recunosc doar față de amprentele primite prin `.kpack` sau învățate din malware confirmat pe telefon; Kira nu include mostre de viruși.
- YARA-lite acceptă doar un subset al limbajului YARA (fără regex, fără `??`/salturi în hex, fără module).
- Kira nu inspectează traficul de internet (doar filtrul DNS). Android permite un singur VPN deodată: filtrul web Kira nu merge în paralel cu NordVPN.
- „Află destinația” întreabă doar serviciile de scurtare; dacă un serviciu ascunde destinația în spatele unei pagini cu buton sau captcha, Kira spune că n-a putut-o afla.

## Licență
Codul Kira este publicat sub **[PolyForm Strict License 1.0.0](LICENSE.md)**.
Pe scurt: poți citi codul și îl poți folosi în scop personal sau necomercial, dar **nu ai voie să-l modifici,
să faci lucrări derivate sau să-l redistribui**. Textul licenței este cel care contează, nu acest rezumat.

Required Notice: Copyright (c) 2026 BIV9925 (https://github.com/BIV9925/Kira)

Licența se aplică doar codului scris pentru Kira. Listele de semnături incluse în aplicație
(`app/src/main/assets/database/kira.db`, listele din `app/src/main/assets/`) provin din surse terțe
și își păstrează licențele lor; vezi [`app/src/main/assets/licenses/sources.txt`](app/src/main/assets/licenses/sources.txt)
(de ex. HaGeZi DNS Blocklists – GPL-3.0, Echap stalkerware-indicators – CC BY 4.0).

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

**Signing:** from 2.1.6 Kira is signed with the author's new release key (certificate SHA-256 `A8:62:5B:0A:5C:E7:5D:94:84:25:E6:A4:D1:21:10:A5:B3:8B:14:F0:25:A0:7A:C3:A5:BF:5E:E8:3B:D3:90:A2`).
If you have 2.1.5 or older, uninstall it once before installing 2.1.6 or newer; later updates install normally.

**Download:** [Kira-2.9.0.apk](https://github.com/BIV9925/Kira/raw/main/apk/Kira-2.9.0.apk) (release-signed), SHA-256 `106d42a8c180bd8fee5eabacdc194432d76635d7defd2503b7e96086bd933dde`.

**Build:** `bash build-termux-debian.sh` in Termux/Debian or any Debian/Ubuntu machine (OpenJDK 17+, Gradle 8.13+,
Android SDK platform 34). Details in [BUILD.md](BUILD.md) (Romanian).

**License:** [PolyForm Strict 1.0.0](LICENSE.md). The source is public so anyone can read and audit it, but it may not be
modified, used to make derivative works, or redistributed. Bundled third-party signature lists keep their own licenses.
