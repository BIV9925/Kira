# Confidențialitate – ce pleacă din telefon

*[English below](#english)*

Kira este gândită să funcționeze **fără internet**. Scanarea aplicațiilor, a fișierelor și a linkurilor se face pe telefon,
cu baza de semnături inclusă în aplicație. Kira nu are cont, nu are statistici (analytics), nu are reclame și nu are
un server propriu. Autorul Kira nu primește nicio dată de la aplicație.

## Ce NU pleacă niciodată din telefon
- lista aplicațiilor instalate;
- fișierele tale sau conținutul lor;
- mesajele sau textul pe care îl lipești pentru verificare;
- linkurile complete pe care le verifici;
- istoricul scanărilor (este doar local și îl poți șterge din aplicație);
- site-urile pe care le vizitezi când e pornit filtrul web nu ajung la autorul Kira; întrebările DNS neblocate merg doar la serverul DNS
  al rețelei tale, ca și fără Kira;
- (2.6.0, Kira Pro) statisticile de date per aplicație și jurnalul de domenii per aplicație: se calculează și se păstrează doar pe telefon
  (jurnalul de domenii doar dacă îl pornești, 7 zile, se poate șterge din Setări › Kira Pro); rapoartele Pro se salvează doar unde alegi tu.

- (2.8.0) ce știe Kira despre aplicațiile tale ca să le compare: versiunile dinainte, de unde a venit un APK, când a primit o aplicație
  Accesibilitate sau acces la notificări. Totul rămâne în memoria privată a lui Kira.

- (3.0.0) pozele cu coduri QR: poza și textul codului sunt citite doar în memorie, nu se salvează și nu se trimit; linkul din cod nu este deschis.
  Dacă ai pornit verificarea online a linkurilor, pentru el se trimit doar primii 4 octeți din hash, ca la orice link;
- (3.0.0) lista certificatelor adăugate și a aplicațiilor cu Accesibilitate.

## Ce poate pleca, doar dacă pornești funcția respectivă
Toate funcțiile de mai jos sunt **oprite implicit** și folosesc **cheile tale** (gratuite), introduse de tine în Setări.
Cheile rămân pe telefon și sunt trimise doar serviciului căruia îi aparțin.

| Funcție | Unde | Ce se trimite | Ce NU se trimite |
|---|---|---|---|
| Verificare online a linkurilor | Google Safe Browsing v5 (`safebrowsing.googleapis.com`) | Primii **4 octeți** din hash-ul SHA-256 al adresei normalizate, plus cheia ta Google. Comparația finală se face pe telefon. | Linkul, mesajul, domeniul în clar |
| Verificare VirusTotal | VirusTotal (`www.virustotal.com`) | **Amprenta SHA-256** a fișierului sau a APK-ului ales de tine, plus cheia ta VirusTotal. Doar când apeși butonul. | Fișierul, numele lui, lista de aplicații |
| Actualizare semnături | abuse.ch: MalwareBazaar, URLhaus, ThreatFox (`*.abuse.ch`) | Cererea de descărcare a listelor publice întregi, cu cheia ta abuse.ch (Auth-Key). | Orice informație despre telefon sau despre fișierele tale |
| Actualizare semnături | HaGeZi DNS Blocklists (`raw.githubusercontent.com`) | Doar cererea de descărcare a listelor publice. | Orice informație despre tine |
| „Află destinația” (linkuri scurtate) | Serviciul de scurtare din link (de ex. bit.ly) | O cerere `HEAD` la linkul scurtat, doar când apeși butonul, ca să afli unde duce. Site-ul final nu este deschis. | Mesajul în care era linkul |
| Filtru web | DNS-ul normal al rețelei tale | Întrebările DNS obișnuite pentru site-urile care nu sunt blocate (exact ce ar trimite telefonul și fără Kira). | Istoricul; Kira nu-l salvează |

**Mod offline** (Setări › Confidențialitate și internet) oprește toate conexiunile de mai sus dintr-un singur comutator.
Fiecare conexiune făcută de Kira (sau blocată de modul offline) e notată local în **„Ce trimite Kira pe internet”**:
ora, site-ul, motivul și ce s-a trimis. Jurnalul nu conține linkuri complete sau chei, rămâne pe telefon și se poate șterge.

**Pachetele de cunoștințe** (`.kpack`) și **USB Guard** nu folosesc internetul: pachetele le importi tu dintr-un fișier,
iar stickurile sunt citite local, fără să fie modificate.

Ca la orice conexiune la internet, serviciile de mai sus văd adresa IP a telefonului în momentul cererii.
Fiecare are propria politică de confidențialitate: Google, VirusTotal (Google), abuse.ch, GitHub.

## Permisiuni
Kira **nu** cere acces la cameră, la SMS, la notificări sau la Accesibilitate. „Acces la toate fișierele” este opțional și e folosit
doar pentru scanarea memoriei și verificarea automată a descărcărilor. „Acces la datele de utilizare” (2.6.0) este opțional,
pentru Kira Pro: Kira citește doar câți octeți a trimis și a primit fiecare aplicație, din statisticile Android. Codul este public în acest depozit, deci oricine
poate verifica ce face aplicația.

## Contact
Întrebări despre confidențialitate sau despre datele tale: **[B.I.Valentin@proton.me](mailto:B.I.Valentin@proton.me)** (BIV9925, autorul Kira).

---

<a id="english"></a>
## English – what leaves the phone

Kira works **offline**. Apps, files and links are scanned on the device against the bundled signature database.
There is no account, no analytics, no ads and no Kira server; the author receives no data from the app.

**Never sent:** your installed app list, your files or their contents, the messages or text you paste, full URLs you check,
or your local scan history. The sites you visit while the web filter is on never reach the author of Kira; DNS queries that are
not blocked go only to your network's own DNS server, as they would without Kira.

**Sent only if you turn the feature on (all off by default, using your own API keys):**
- **Google Safe Browsing v5:** only a 4-byte prefix of the SHA-256 hash of the normalized URL, plus your API key. Matching is done on the phone.
- **VirusTotal:** only the SHA-256 fingerprint of a file/APK you pick, plus your API key, when you tap the button. Never the file.
- **Signature updates:** downloads of whole public lists from abuse.ch (MalwareBazaar, URLhaus, ThreatFox, with your Auth-Key)
  and HaGeZi (via raw.githubusercontent.com). Nothing about you or your device is sent.
- **"Find destination" for short links:** a single HEAD request to the URL shortener, only when you tap it.
- **Web filter:** a local DNS-only VPN; non-blocked queries go to your network's normal DNS server. No browsing log is kept.

**Offline mode** turns all of the above off with one switch. Every connection Kira makes (or that offline mode blocked)
is noted locally under "Ce trimite Kira pe internet" (time, site, purpose, what was sent; no full URLs or keys).
Knowledge Packs (imported from a file) and USB Guard (read-only) never use the internet.

These services see your IP address when a request is made, as with any internet connection.

**Contact:** privacy questions go to [B.I.Valentin@proton.me](mailto:B.I.Valentin@proton.me) (BIV9925, the author of Kira).
