# Declarații în Play Console

Răspunsuri propuse, după ce face codul din versiunea 3.0.2. Citește-le înainte să le trimiți: declarația o faci tu, ca dezvoltator.

## Permisiuni și servicii
| Declarație | Răspuns propus | Ce ceri în video |
|---|---|---|
| `MANAGE_EXTERNAL_STORAGE` | Funcție de bază: **antivirus**. Scanează toată memoria și descărcările noi. Selectorul de fișiere nu ajunge, pentru că un fișier periculos poate fi în orice folder. | Setări › Protecție › Fișiere noi, mesajul Kira, accesul Android, o scanare |
| `QUERY_ALL_PACKAGES` | Funcție de bază: **antivirus**. Trebuie să vadă fiecare aplicație instalată. Lista rămâne pe telefon. | Scanarea aplicațiilor |
| `VpnService` | Categoria **securitatea dispozitivului**. VPN local, doar DNS, blochează site-uri periculoase. Nu redirecționează și nu modifică traficul pentru bani. | Setări › Filtru web, mesajul Kira, acordul Android, un site blocat |
| `FOREGROUND_SERVICE_SPECIAL_USE` | Antivirus pe telefon: scanări care continuă în fundal, verificarea fișierelor și aplicațiilor noi și, din 3.0.2, filtrul DNS local cât timp e pornit. Niciun alt tip de serviciu nu se potrivește. | Notificarea permanentă în timpul unei scanări și cea a filtrului web |

Text în engleză pentru formulare:
```
Kira is an on-device antivirus. All-files access is used to scan the whole storage and new downloads for malware; files are read locally and never uploaded. QUERY_ALL_PACKAGES is used to check every installed app against a local signature database; the list never leaves the device. VpnService is an optional local DNS filter (device security) that blocks malicious domains using on-device lists; it is not a remote VPN and no traffic is redirected or monetized. The specialUse foreground service keeps user-visible scans and real-time checks of new files and apps running, and keeps the optional local DNS filter answering while the user has it on.
```

## Siguranța datelor
Google consideră „colectare” orice dată care pleacă din telefon, chiar dacă nu ajunge la tine. De aceea varianta prudentă este:

| Întrebare | Răspuns propus | De ce |
|---|---|---|
| Aplicația colectează date? | **Da** | Unele funcții opționale trimit date altor servicii |
| Istoric de navigare web | Colectat, **opțional**, procesat temporar; scop: funcționalitate, securitate | Filtrul web trimite întrebările DNS la serverul rețelei; Safe Browsing primește 4 octeți din amprenta linkului; serviciul de scurtare primește linkul scurtat |
| Fișiere și documente | Colectat, **opțional**; scop: securitate | VirusTotal primește amprenta SHA-256, nu fișierul |
| Aplicații instalate | **Nu este colectată** lista; amprenta unei singure aplicații poate merge la VirusTotal, la cerere | |
| Datele sunt distribuite? | **Nu**, dacă trimiterea pornește la cererea clară a utilizatorului | Excepția Google pentru acțiuni pornite de utilizator |
| Toate datele sunt criptate în tranzit? | **Nu** | Restul conexiunilor sunt HTTPS, dar întrebările DNS ale filtrului merg necriptate, ca în orice rețea obișnuită |
| Se poate cere ștergerea datelor? | Autorul nu deține date; istoricul local se șterge din aplicație | |

## Restul formularelor
- **Reclame:** nu.
- **Acces la aplicație:** tot conținutul este disponibil fără cont. Cheile API (Google, VirusTotal, abuse.ch) sunt opționale; spune asta în instrucțiuni.
- **Public țintă:** 18+. Nu bifa grupe de vârstă pentru copii.
- **Clasificarea conținutului:** categoria utilitare, fără violență, fără conținut generat de utilizatori.
- **Aplicație de știri / guvernamentală / financiară / de sănătate:** nu.
