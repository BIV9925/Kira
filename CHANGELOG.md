# Istoricul versiunilor Kira

Versiunile sunt trecute de la cea mai nouă la cea mai veche.

## 3.0.4
- **Instagram** nu mai este semnalat când este actualizat de „Meta App Installer” în loc de Google Play. Dacă o aplicație are semnătura publicată de producătorul ei, felul în care își împachetează și își încarcă codul nu mai este un semn rău, ci doar o notă în raport. O imitație nu poate avea semnătura asta și este verificată ca înainte.
- După o actualizare a Kira, avertismentele rămase de la ultima scanare sunt verificate din nou, singure.
- Raportul unei aplicații și listele arată același rezultat.
- **Domenii contactate:** Kira recunoaște și alte adrese de reclame Google (2mdn.net, googletagservices.com), urmărirea Pinterest și serverele de descărcare Google.

## 3.0.3
- **Filtrul web** întreabă acum prin sistemul DNS al telefonului, pe rețeaua folosită chiar atunci. Înainte, cu Wi-Fi și date mobile pornite deodată, putea alege rețeaua greșită.
- **Site-uri pentru adulți:** lista are acum 315.368 de site-uri, față de 105.229.
- Când pornești o categorie, filtrul o aplică imediat. Înainte, un site deschis cu puțin timp în urmă rămânea accesibil, pentru că Android îi ținea minte adresa.
- Telefonul și browserele nu mai află prin filtru de servere DNS criptate care l-ar ocoli. Pagina filtrului spune ce să verifici dacă un site tot se deschide.
- Dacă telefonul închide Kira sau rețeaua nu răspunde o vreme, filtrul repornește singur.
- Dacă tot nu primește răspuns, pagina filtrului arată și eroarea exactă.
- **Instagram:** Kira păstra rezultatul vechi până la o actualizare a aplicației. Acum verifică din nou.
- Pagina filtrului se actualizează singură când filtrul se oprește.

## 3.0.2
Filtrul web nu mai taie internetul.
- **Filtrul web verifică întâi** că rețeaua îi răspunde lui Kira. Dacă nu, nu pornește și spune de ce. Dacă răspunsurile dispar mai târziu, se oprește singur și te anunță.
- Filtrul rulează acum cu o notificare permanentă, ca orice VPN, ca telefonul să nu-l „înghețe” în fundal. Are și buton „Oprește”.
- Conexiunile IPv6 nu mai sunt blocate cât timp e pornit filtrul, iar Wi-Fi-ul nu mai este socotit date mobile.
- „VPN mereu activ” și „Blochează conexiunile fără VPN” nu mai pot fi pornite pentru Kira: Android ar fi blocat tot în afară de DNS. După repornirea telefonului, Kira repornește singură filtrul.
- Pagina filtrului arată câte întrebări au primit răspuns.
- **Instagram** nu mai este semnalat pentru „cod ascuns”: fișierul lui își spune deschis numele de cod. Codul ascuns în imagini sau alte fișiere este semnalat ca înainte.
- **Linkurile care descarcă direct un program** (.exe, .msi, .jar…) primesc „Atenție”. Fișierul de test EICAR și pagina de test AMTSO sunt recunoscute și explicate.
- Citirea codurilor QR din poze foarte mari folosește mult mai puțină memorie.
- Kira din Google Play recunoaște și APK-ul Kira de pe GitHub, care are altă semnătură.
- PRIVACY.md explică mai exact ce se întâmplă cu întrebările DNS.

## 3.0.1
Pregătită pentru Google Play și Android 16.
- Construită pentru Android 16 (API 36), cerut de Google Play. Butonul Înapoi și marginile ecranului folosesc regulile noi.
- Înainte de filtrul web, „Acces la toate fișierele” și datele de utilizare, Kira spune ce citește și de ce, apoi întreabă.
- În „Despre Kira” este un link către politica de confidențialitate, care are acum și o adresă de contact.
- Reparată o metodă care nu există pe Android 8.0 și 8.1 și putea opri pregătirea bazei de semnături.
- `KIRA_AAB=1 bash build-termux-debian.sh` face pachetul `.aab` pentru Google Play. Compilarea fără Gradle merge din nou.

## 3.0.0
O versiune mare: mai puține alarme greșite, amenințări care dispar imediat ce sunt rezolvate și ajutor după o înșelătorie.

**Mai puține alarme greșite**
- **Galeria Xiaomi** nu mai apare ca „miner”. Un singur cuvânt găsit în cod nu mai înseamnă alarmă: pentru „miner” trebuie cel puțin două semne diferite.
- Toate regulile care acuzau după un singur semn slab au fost recitite: bot Telegram, comenzi de administrare, blocarea telefonului, tuneluri, documente PDF, scurtături. Semnele slabe singure sunt doar informare.
- **Aplicațiile preinstalate** nu mai primesc buton roșu „Dezinstalează”. Un semn slab la ele nu mai înseamnă „Suspect”.
- Raportul spune **ce cuvânt a găsit și în ce fișier**.
- Sunt citite și aplicațiile împărțite în mai multe fișiere APK. Când codul nu poate fi citit, Kira spune asta, în loc de „Nu am găsit urmăritori”.

**Amenințările rezolvate dispar imediat**
- După carantină, ștergere sau dezinstalare, chiar și din altă aplicație, amenințarea dispare de pe Acasă, din liste, numărători și notificări, fără o scanare nouă. Un fișier restaurat apare din nou.
- Dacă fișierul nu a putut fi mutat, rămâne în listă și Kira spune de ce.

**Pagina de permisiuni**
- Trei părți: **obișnuite**, **acces special** și cele care apar doar în „Toate permisiunile”, fiecare cu locul unde se găsește în Android.
- Nume clare pentru Notificări și Dispozitive din rețeaua ta. Vechiul „Fișiere și poze: nepermisă” nu mai apare lângă „Poze: permisă”.
- La o permisiune neobișnuită scrie **la ce i-ar folosi, probabil**. E o presupunere, nu o dovadă, iar Kira o spune.

**Nou**
- **Cod QR dintr-o poză**: alegi sau distribui poza, Kira arată ce conține codul și verifică linkul. Nu folosește camera, nu salvează, nu deschide și nu descarcă nimic.
- **„Am fost păcălit, ce fac?”**: pașii în ordine, fără internet.
- **Certificate adăugate în telefon**: cel care pune unul îți poate citi traficul criptat. Kira te anunță când apare unul necunoscut.
- **Cine are Accesibilitate**: lista aplicațiilor care îți văd ecranul sau notificările.
- **Scanare completă** pentru un singur fișier mare, cu buton de oprire.

**Detecții noi**
- Aplicație din afara magazinului cu **VPN propriu și Accesibilitate** (felul de lucru al troianului RemControl) și instalatoarele de același tip.
- Tunel sau proxy ascuns împreună cu Accesibilitate (tip TrickMo). Singur, un tunel nu e o alarmă.
- Mesaje care se dau drept DNSC, „prelungirea contractului” de telefonie cu cod SMS, codul semnăturii electronice, felicitări și cadouri de sărbători cu link.
- Pagini care imită Google Play.

**Reparații după raportul de audit**
- Carantina verifică fiecare copie, octet cu octet, înainte să șteargă originalul. La restaurare la fel.
- Limite pentru listele descărcate, pachetele .kpack, folderele foarte adânci și cererile DNS.
- Un fișier căruia telefonul nu îi spune mărimea este citit până la limită, iar dacă nu a fost citit tot, apare „Verificat parțial”.
- Un „folder” dintr-o arhivă ZIP care ascunde date este verificat ca fișier.

## 2.9.0
Tot codul a fost recitit, iar ce a ratat sau a acuzat greșit versiunea 2.8.0 la proba cu fișiere inofensive a fost reparat.

**Aplicații**
- O aplicație din afara magazinului care **citește SMS-urile** nu mai apare „Curat”. Dacă pare curier, bancă, ANAF, invitație sau galerie, ori dacă nu are iconiță, este „Suspect”. Un backup de SMS sau un ceas primește doar „Atenție”.
- **Nume imitate cu un cuvânt în plus** („BT Pay Reactivare”) sunt prinse. „Curs BCR”, care doar pomenește banca, primește „Atenție”.
- Semne noi: aplicații ascunse de urmărire, împrumuturi care cer contactele, apeluri redirecționate, copierea cardului prin NFC, o aplicație ascunsă în alta.

**Linkuri**
- Nu mai sunt acuzate greșit: mail.yahoo.com, finance.yahoo.com, Google și Amazon din alte țări.
- Mărci noi, printre care Digi, E.ON, DPD, GLS, Glovo, Bolt, Vinted, Salt, OTP, Telegram, Ledger, erovinieta și Poliția. Este prins și mybcr-george.com.
- **Găzduirea gratuită** (pages.dev și altele): o pagină obișnuită primește „Atenție”, una cu nume de bancă sau „login” primește „Suspect”.

**Mesaje**
- SMS-ul cu coletul reținut este prins și fără diacritice.
- Tipare noi: rudă cu număr temporar, bani „trimiși din greșeală”, IBAN schimbat, șeful fals, șantaj, contul tău folosit pentru alți bani, chirie din străinătate, bilete, animale „gratuite”, credit cu comision, leacuri-minune, grupuri cu „semnale”, invitații .apk.
- Nu mai sunt acuzate: anunțul unui număr nou, sfaturile băncii împotriva fraudelor, știrile despre crypto.

**Fișiere**
- Linkurile din PDF, Word, .url, .ics și .eml sunt verificate, pe telefon.
- Se deschid și arhivele **GZIP și TAR**, și orice ZIP, chiar dacă are alt nume (de exemplu .txt).
- Sunt semnalate: nume întors cu un semn invizibil, macro care pornește singur, șablon Word adus de pe internet, pagină care cere cardul în numele unei firme, pagină care fabrică un fișier, imagine SVG cu script, scripturi care descarcă și pornesc programe.

**Reparații**
- Carantina nu mai lasă copii pe jumătate sau duble, iar restaurarea unui fișier mare nu mai blochează ecranul.
- La actualizarea Kira se păstrează semnăturile descărcate cu cheia ta sau importate.
- Filtrul web pornește din nou după repornirea telefonului.
- O regulă YARA scrisă greșit nu le mai oprește pe celelalte din același fișier.
- `kpack.py build` cere parola o singură dată și spune clar când este greșită.

## 2.8.0
**Ecrane noi, mai simple**
- **Setări este o listă de butoane.** Fiecare buton deschide pagina lui, cu informația și cu locul pentru cheie sau link. Nimic nu a fost scos, doar mutat.
- **Butonul i, sus în dreapta**: explicațiile lungi stau acolo, nu pe ecran.
- **Acasă**: starea telefonului, scanarea și „Cere atenția ta”. În Setări › Ecranul Acasă poți alege „Panou”, cu șase butoane mari.
- **Aplicații**: amenințările și cele de urmărit sunt primele, restul se caută sau se deschide cu „Arată toate”. Fiecare aplicație are pagina ei.
- **Înapoi** merge la pagina dinainte, nu mai iese din raport.
- **Pachete .kpack**: pagina lor spune de unde se iau (doar de pe github.com/BIV9925/Kira/releases).

**Stickuri și carduri**
- Alertele unui card dispar după ce îl scoți. Raportul rămâne doar în Fișiere › Stick USB / card SD și are buton „Șterge raportul”.
- Pe un card de instalare (Fedora, Ubuntu, Windows) modulele din folderele de pornire sunt numărate separat, ca fișiere de sistem normale, nu ca „de urmărit”.
- O aplicație dezinstalată dispare din listele Kira fără o scanare nouă.
- Un text partajat prea lung (peste 50.000 de caractere) este refuzat cu un mesaj, nu verificat pe jumătate.

**Detecții noi** (toate pe telefon, fără internet)
- **Aplicații de spionaj**: peste 3.000 de amprente, 472 de certificate, 615 pachete și 1.270 de domenii de stalkerware, de la asociația Echap (stalkerware-indicators, CC BY 4.0). Un certificat sau o amprentă cunoscută înseamnă malware confirmat; doar numele pachetului înseamnă „Suspect”. Pentru astfel de aplicații Kira explică întâi ce poate face persoana care le-a instalat, nu te grăbește să le ștergi.
- **Aplicații impostoare**: „BT Pay”, „George”, „WhatsApp” și alte 108 aplicații des imitate. Kira compară semnătura cu certificatul publicat de firma adevărată și vede literele false și numele de tip „BCR Actualizare”.
- **Lanțul instalării**: „primită prin WhatsApp, a primit Accesibilitate după 4 minute, fără iconiță” cântărește mai mult decât fiecare semn separat.
- **Alertă la acces periculos**: o aplicație din afara magazinului tocmai a primit Accesibilitate sau acces la notificări (se poate opri din Setări).
- **Ecranul blocat**: o alertă despre o aplicație de spionaj nu apare pe el, ca persoana care a instalat-o să nu o vadă.
- **Ce s-a schimbat la actualizare**: dacă o versiune nouă cere în plus SMS, Accesibilitate sau își ascunde codul, Kira spune.
- **Cod ascuns sau împachetat**: componente fără cod, fișiere criptate, cod deghizat în imagini, APK-uri stricate intenționat.
- **Rude ale unui virus cunoscut**: același cod cu alte nume. Kira învață din malware confirmat pe telefon și din pachete .kpack; nu include mostre.
- **Unde ajung datele**: firmele și țările cu care aplicația e construită să vorbească (de ex. „Israel (AppsFlyer), Rusia (2GIS)”). Separă ce a căutat aplicația cu adevărat, ce cod are în ea și ce e doar o adresă scrisă.
- **Arhive 7z și RAR** (RAR 3-7): deschise și verificate fișier cu fișier. Cele cu parolă sunt „Analiză parțială”, niciodată „Curat”.
- **Primul pachet .kpack** public se pregătește cu `tools/kpack/make_extra.py`; pașii sunt în `tools/kpack/README.md`.
- În lista surselor am corectat afirmația neverificată că datele abuse.ch ar fi CC0.
- 391 de teste offline.

## 2.7.1
**Întărire de securitate după raportul APK Auditor**
- **Fără HTTP necriptat**: Kira vorbește cu internetul doar prin HTTPS, pe orice versiune de Android, și are încredere doar în certificatele de sistem (`network_security_config.xml`). Linkurile scurte `http://` sunt întrebate prin `https://`, deci acum merg și pe Android 9+.
- **Ce trimit alte aplicații către Kira este verificat**: textul primit e limitat, id-ul stickului USB e validat, iar un fișier `file://` care arată spre datele private ale lui Kira este refuzat. Un mesaj stricat de la altă aplicație nu mai poate opri Kira.
- **Baza de date**: numărarea rândurilor nu mai lipește text în comenzi SQL (toate interogările folosesc parametri).
- **Fișierele temporare** rămase după o scanare întreruptă sunt șterse la pornire (erau deja doar în memoria privată a lui Kira).

## 2.7.0
**Apărare împotriva backdoor-urilor de sistem (firmware) și a aplicațiilor false de investiții (GhostBroker)**
- **Verifică sistemul** (Aplicații › Sistemul telefonului, și automat o dată pe zi): fără root, Kira verifică
  - **aplicațiile preinstalate**: amprenta (MD5 + SHA-256) fiecărui APK de sistem față de fișierele infectate cunoscute și baza de malware, plus semnătura (certificate de malware, chei publice de test AOSP);
  - **bibliotecile de sistem** care se pot citi (/system/lib, /system/lib64, framework): de ex. `libandroid_runtime.so` infectat de Keenadu, framework-ul infectat de Triada, fișiere care nu există pe telefoanele curate;
  - **proprietățile de sistem** puse de Triada și **modelele** de tablete raportate public cu firmware infectat;
  - **aplicațiile de sistem cu trafic ciudat**: multe date trimise în fundal sau noaptea (cu „Acces la datele de utilizare”), și cele care au încercat să contacteze serverul unui backdoor.
- **Scor de securitate al dispozitivului**: bootloader (blocat / deblocat; GrapheneOS = blocat cu cheie proprie, fără penalizare), vechimea actualizării de securitate, root, sistem semnat cu chei publice de test, sistem de dezvoltare, depanare USB pornită. Intră în scorul de sănătate de pe ecranul principal.
- **Filtrul web blochează serverele backdoor-urilor** (170 de domenii C2: Keenadu, Triada, GhostBroker, BadBazaar, NGate, SpyLoan…). Când o aplicație încearcă să le contacteze, Kira afișează o notificare cu numele aplicației (Android 10+). Și linkurile către ele sunt „malware confirmat”.
- **Aplicație de sistem infectată**: Kira nu o poate șterge (nimeni nu poate fără root), dar te ajută: „Deschide în Setări (Dezactivează)”, comanda de dezactivare pentru calculator (copiată cu un buton) și pașii următori pe înțeles (resetarea din fabrică nu ajută, firmware oficial, retur, parole schimbate de pe alt dispozitiv).
- **GhostBroker** (ESET, decembrie 2026: aplicația falsă de investiții „AuroraEx” cu 133 de exploit-uri de root): reguli noi pentru exploit-uri de root pentru kernel, oprirea SELinux, activarea ascunsă a Accesibilității și a drepturilor de administrator; amprentele și serverele GhostBroker.
- **Aplicații de investiții / tranzacționare / cripto instalate dintr-un link** (nu din magazin): „Atenție”, cu explicația înșelătoriilor de tip „investiție doar pe bază de invitație”; „Suspect” dacă cer Accesibilitate, filmarea ecranului, administrator, se ascund sau au cod de root.
- Sursele indicatorilor sunt scrise în aplicație, în assets/licenses/sources.txt: Kaspersky (articole publice), ESET malware-ioc (BSD-2-Clause), AOSP.
- 312 teste offline.

## 2.6.2
**Ce a arătat Raportul Pro pentru Paidwork (20 decembrie)**
- **Securitate și confidențialitate, separat.** Paidwork are 14 rețele de reclame în cod, dar ieșea „Pare în regulă (Curat, risc 0/100)”. Riscul 0/100 rămâne corect pentru malware (nu are), dar acum primul rând spune și **„Confidențialitate: slabă — 14 firme de reclame sau profilare primesc date”**, iar verdictul devine „Fără malware, dar te urmărește mult”. Trepte: bună (fără reclame), medie (1-3 firme de reclame, ID-ul de reclame sau o permisiune neobișnuită), slabă (4+ firme de reclame sau permisiuni nejustificate). La apăsare: ce înseamnă și ce poți face.
- **Tipul aplicației**: Paidwork era ghicit „e-mail / documente / notițe” (după categoria „productivitate” declarată de aplicație). Tip nou: **aplicație care te plătește** (reclame, sondaje, sarcini, cashback: Paidwork, Swagbucks, Mistplay, Freecash, Honeygain…). Categoria „productivitate” înseamnă acum „productivitate / lucru”, nu „e-mail”. Când tipul e ghicit doar din categorie, Kira spune că poate fi greșit.
- **Lista completă de permisiuni (Pro) pe înțeles**: grupată în sensibile, pentru reclame, normale și altele, cu nume clare în loc de BIND_GET_INSTALL_REFERRER_SERVICE, RECEIVE, ACCESS_ADSERVICES_TOPICS etc. (ex. „Află din ce reclamă/link ai instalat-o”, „Primește notificări push”, „Subiectele tale de interes, pentru reclame”).
- **Permisiuni doar pentru reclame** (ID-ul de reclame, subiecte de interes, sursa instalării) sunt semnalate separat.
- **Semnătura „CN=Android, O=Google Inc.”** are acum o explicație: e numele tipic al cheilor create de Google Play pentru dezvoltatori; contează amprenta, nu numele.
- 289 de teste offline.

## 2.6.1
**Ce a găsit Kyoto la primul test pe telefon**
- **Toți urmăritorii se văd**: în loc de „și încă 16”, rândul se deschide cu săgeata ▸ și arată lista completă, grupată pe tipuri, cu ce face fiecare tip.
- Trei rânduri clare: 🎯 reclame și profilare, 📈 statistici despre cum folosești aplicația, 🛠 **rapoarte de blocare** (înainte „erori”, care părea că are Kira erori): când aplicația se blochează, trimite producătorului ce s-a întâmplat; de obicei inofensiv.
- **Butonul Înapoi**: din detaliile unei aplicații deschise din „Raport de confidențialitate” sau din „Analizează o aplicație anume”, Înapoi te întoarce la listă, nu mai închide tot raportul.
- **Fișiere mari** (înainte, peste 150 MB Kira refuza): amprenta SHA-256 verifică tot fișierul până la 4 GB, iar regulile de conținut citesc începutul (8 MB), sfârșitul (8 MB) și bucăți de 1 MB luate la întâmplare din tot fișierul, în total cel puțin un sfert (din 200 MB, cel puțin 50 MB; cel mult 512 MB, ca să nu dureze prea mult). Rezultatul spune cât s-a citit. Bucățile se schimbă la fiecare scanare.
- 276 de teste offline.

## 2.6.0
**Interfață simplă, Kira Pro (gratuit), urmăritori, permisiuni nejustificate, rețea per aplicație, carantină automată**
- **Rezultate pe înțelesul tuturor**, peste tot (aplicații, fișiere, linkuri, mesaje): mai întâi verdictul în cuvinte simple („Pare în regulă”, „Atenție”, „Link periculos – nu-l deschide”), apoi o singură propoziție de ce. Detaliile tehnice (SHA-256, surse, raportul complet) sunt la o atingere, în „Detalii tehnice”.
- **Permisiunile, compacte**: câte un rând scurt pe permisiune (iconiță, nume, „permisă” / „nepermisă”), cele permise primele. Apeși pe rând ca să vezi la ce folosește de obicei, riscul și dacă e neobișnuită pentru acel tip de aplicație. Înainte (ex. Findmykids) era un text lung greu de citit.
- **Urmăritori în aplicații**: Kira citește numele claselor din codul aplicației (classes.dex) și găsește SDK-urile de reclame, profilare, analiză, înregistrare ecran și raportare erori: 104 firme (Google AdMob, Facebook, AppsFlyer, AppLovin, Adjust…). Offline, ca proiectul Exodus Privacy, cu listă proprie Kira. Rezultat simplu: „Trimite date la firme de reclame sau profilare: …”.
- **Permisiuni nejustificate**: Kira ghicește tipul aplicației (35 de tipuri: lanternă, calculator, mesagerie, bancă, control parental, sănătate…) și semnalează permisiunile care nu se potrivesc („o lanternă care cere SMS și contacte”). Plus un **model AI offline** pentru permisiuni, antrenat pe 29.332 de aplicații (NATICUSdroid, CC BY 4.0): pe aplicații nevăzute la antrenare are acuratețe 96%; peste pragul de atenție găsește 97% din malware cu 5% alarme pe aplicații normale. Pentru că setul e din 2010-2019, modelul singur nu decide nimic: o permisiune sau un scor mare dau cel mult „Atenție”, și doar pentru aplicații din afara magazinelor oficiale.
- **Kira Pro, gratuit** (Setări › Kira Pro și butonul „Raport Pro” la fiecare aplicație): toate permisiunile cu ce e normal pentru tipul ei, urmăritorii cu clasa găsită în cod, rețeaua, scorul AI cu acuratețea măsurată, SHA-256, certificat, sursa instalării, date de instalare. **Export ca PDF sau text.** Modul Pro deschide detaliile tehnice peste tot.
- **Rețea per aplicație** (Pro, cu acordul tău): cât a trimis și a primit fiecare aplicație în ultimele 7 zile, pe Wi-Fi și date mobile, în fundal și noaptea (statisticile Android, „Acces la datele de utilizare”; merge și cu NordVPN). Opțional, **jurnal de domenii per aplicație** cu filtrul web Kira pornit: „Findmykids → 12 domenii, 4 de reclame” (Android 10+, doar pe telefon, 7 zile; nu în același timp cu alt VPN).
- **„Cine îmi urmărește datele?”** (Aplicații): raport de confidențialitate pentru toate aplicațiile, cele cu cei mai mulți urmăritori de reclame primele.
- **Carantină automată pentru malware confirmat** (pornită implicit, Setări › Protecție automată): un fișier cu semnătura exactă a unui malware cunoscut (inclusiv fișierul de test EICAR) e mutat imediat în carantină, la verificarea automată a descărcărilor, la scanări și la verificarea unui fișier, cu notificare; se poate restaura. Fișierele doar „Suspecte” nu sunt mutate singure. Aplicațiile instalate cu malware confirmat primesc imediat o notificare cu butonul „Dezinstalează” (Android nu permite nici unei aplicații să șteargă singură alta). Site-urile periculoase confirmate sunt puse pe lista filtrului web; cele suspecte au buton „Blochează în filtrul web”.
- **Mesaje: linia „🤖 Analiza AI”**, de ex. „seamănă cu fraudele de tip „Premiu fals” (87%)” sau „nu seamănă cu fraudele cunoscute (2%)”.
- 260 de teste offline (47 noi).

## 2.5.0
**Model AI offline pentru mesaje + cazurile găsite pe telefon cu 2.4.0**
- **Model AI offline** (4 MB, în aplicație, fără descărcare): antrenat pe ~54.000 de mesaje publice reale și sintetice (SMS-uri de phishing raportate de oameni, spam, e-mailuri „nigeriene”, mesaje românești de la bănci, curieri, familie). Rulează pe telefon în ~1 ms, nu trimite nimic. Lucrează împreună cu regulile: regulile explică „de ce”, modelul prinde fraudele formulate altfel. Doar română și engleză. Detalii și licențe: `tools/ml/`.
- **Măsurat pe mesaje pe care modelul nu le-a văzut** (reguli + model): SMS-uri de phishing reale în engleză semnalate 92% (înainte, doar cu reguli: Suspect 19,5%); fraude românești de tipuri nevăzute la antrenare 91% (înainte 52%); e-mailuri cu taxă în avans 96%. Alarme false „Suspect” pe mesaje normale: 0,3% e-mailuri, 0,5% SMS-uri, 0,8% mesaje românești dificile (bănci, curieri). Nu e 100%: cam 1 fraudă din 12 tot trece.
- **E-mailul „Fundația Buffett ți-a donat 4.750.500 $, răspunde ca să confirmi”** (era Curat 0/100): reguli noi pentru donații, loterii, moșteniri și despăgubiri false de la persoane celebre sau fundații, plus „răspunde / trimite datele ca să revendici”, în română și engleză → Suspect 75.
- **Reguli în engleză** pentru tipurile existente: cod WhatsApp „trimis din greșeală”, carduri cadou, „bank will never…” recunoscut ca avertisment, taxe mici în $/£.
- **Linkuri de spam pe stocare în cloud** (ex. `storage.googleapis.com/<aleator>/<aleator>.html#/…base64`): nu mai spune greșit că googleapis.com „nu e Google”. Spune că pagina e urcată de oricine pe Google Cloud / Amazon S3 / Azure / Firebase / IPFS, explică numele aleatoriu și parametrii ascunși după „#”, **decodează destinația** (și base64 dublu sau JSON) și dă **Suspect**. Paginile de login pe astfel de spații → Phishing probabil.
- **La mesaje, „Curat” devine „Nu am găsit semne clare”**: un text nu poate fi dovedit sigur. Raportul arată și procentul modelului AI.
- Mai puține alarme false: codul de la wifi/interfon, taxa plătită la curier, notificări bancare cu link oficial (bcr.ro…) sau cu IBAN, mulțumiri pentru donații.
- 213 teste offline (39 noi), inclusiv verificarea că telefonul pregătește textul exact ca la antrenare.

## 2.4.0
Include toate cele patru etape planificate (2.1.7, 2.2.0, 2.3.0, 2.4.0) într-o singură versiune.

**Etapa 2.1.7 – mesaje, fișiere, stări noi**
- **Mesajele sunt analizate întotdeauna**, chiar dacă nu conțin niciun link (înainte apărea doar „Niciun link găsit”). Un text prea scurt primește „Imposibil de analizat”, nu „Curat”.
- **Reguli de mesaje mutate din cod într-un fișier** (`assets/rules/message_rules.txt`, cu versiune), cu ~45 de reguli în română, engleză și olandeză: „cont de siguranță”, falși angajați ai băncii, recuperare crypto, taxe pentru joburi, donații false, falși agenți Apple/Microsoft, AnyDesk/TeamViewer, antivirus fals, marketplace (OLX), curierat (DHL, Fan, Sameday), autorități, „mamă, mi-am schimbat numărul”, premii și carduri cadou. Fiecare rezultat are o **categorie** („Tip”).
- **Cele 17 cazuri din raportul de test** sunt acum teste automate (inclusiv SMS-urile legitime de la bănci care nu trebuie semnalate).
- **Arhive și cod sursă fără alarme false:** o arhivă cu codul sursă Kira (care conține regulile și semnăturile Kira ca text) nu mai iese „MALWARE 100”. Cuvintele „XMRig”, „EICAR” etc. în `.txt`, `.md` sau cod sursă sunt doar referințe. `gradle-wrapper.jar`, `gradlew` sunt recunoscute ca unelte de dezvoltare. Un miner real (executabil/bibliotecă) rămâne semnalat. EICAR e „Malware confirmat” doar pentru fișierul de test adevărat.
- **Stări noi:** Curat, Atenție, Suspect, Malware, Malware confirmat, **Corupt**, **Analiză parțială**, **Imposibil de analizat**. Arhivele criptate cu parolă, 7z/RAR (care nu pot fi deschise), bombele ZIP, arhivele prea adânci sau fișierele prea mari dau „Analiză parțială”, cu motivul.
- Eticheta „Sursă: fișier APK neinstalat” nu mai apare la arhive ZIP.

**Etapa 2.2.0 – pachete de cunoștințe**
- **Pachete `.kpack` semnate** (Setări › Pachete de cunoștințe): reguli de mesaje, reguli de conținut, reguli YARA, liste de semnături, domenii, pachete, certificate și excepții anti-fals-pozitiv, fără o versiune nouă a aplicației.
- Kira instalează un pachet **doar** dacă semnătura e validă (cheie de încredere), fiecare fișier se potrivește cu manifestul (SHA-256 și mărime), nu încearcă să scrie în afara folderului și toate regulile se compilează. Refuză versiunile mai vechi sau egale (anti-retrogradare). Pachetul anterior rămâne ca rezervă: **„Revino la pachetul anterior”** (rollback) și revenire automată dacă aplicarea eșuează.
- Cheie necunoscută: Kira arată amprenta și te întreabă; o accepți doar dacă ai verificat-o pe altă cale.
- Unealtă pentru crearea pachetelor: `tools/kpack/kpack.py` (Python + openssl, fără internet).

**Etapa 2.3.0 – USB Guard**
- La conectarea unui **stick USB sau card SD**, Kira îl verifică **doar în citire**: automat dacă protecția automată e pornită, altfel printr-o notificare pe care o atingi. Fără „Acces la toate fișierele”, Android îți cere o dată să alegi stickul; Kira ține minte permisiunea.
- Trucuri tipice de viermi USB: scurtături `.lnk` sau programe cu numele unui folder ascuns, foldere cu nume invizibil, `autorun.inf`.
- Dacă scoți stickul în timpul verificării, raportul spune **„Analiză parțială”** și câte fișiere au rămas neverificate. Carantina cere mereu confirmarea ta.

**Etapa 2.4.0 – confidențialitate, aplicații, YARA-lite**
- **Mod offline** (Setări): oprește toate conexiunile (actualizări, Safe Browsing, VirusTotal, „Află destinația”).
- **„Ce trimite Kira pe internet”**: jurnal local cu fiecare conexiune făcută (ora, site-ul, motivul, ce s-a trimis). Nu conține linkuri complete sau chei.
- **Explicații pentru permisiuni** la fiecare aplicație: ce face permisiunea, pentru ce o folosește normal o aplicație și când devine riscantă; dacă e acordată sau doar cerută; Accesibilitate / notificări / administrator activ.
- **„Analizează o aplicație anume”** în tab-ul Aplicații.
- **Mai puține alarme false la aplicații legitime** (de ex. Huawei Health): Accesibilitate + suprapunere sau SMS dau „Suspect” doar la aplicații instalate din afara magazinului ȘI cu încă un semn real. Textul „cer prea mult” devine „acces larg (nu înseamnă periculos)”.
- **YARA-lite**: un subset documentat al limbajului YARA, scris în Java (fără biblioteci native), cu 7 reguli de bază (LNK cu comenzi ascunse, autorun, macro-uri Office, PDF cu acțiuni, HTML smuggling, DEX ascuns în APK).
- Teste automate offline: 173 (`bash tools/tests/run-tests.sh`).

## 2.1.6
- **Cheie de semnare nouă** (certificat SHA-256 `A8:62:5B:0A:5C:E7:5D:94:84:25:E6:A4:D1:21:10:A5:B3:8B:14:F0:25:A0:7A:C3:A5:BF:5E:E8:3B:D3:90:A2`). Cine are 2.1.5 sau mai veche dezinstalează o singură dată (vezi README). Versiunea 2.1.5 a fost retrasă.
- **EICAR „Eroare internă la citire (IOException)” reparat.** Unele aplicații care oferă fișierul (Download prin selector, manageri de fișiere, cloud) trimit tot conținutul, apoi „închid cu eroare”. Kira arunca toată citirea. Acum păstrează ce a primit și îl analizează, încearcă o a doua metodă de deschidere (descriptor de fișier), iar dacă tot nu merge arată motivul exact și ce poți face.
- **„Află destinația” arată cu adevărat destinația.** Kira urmează lanțul de servicii de scurtare (cel mult 6 pași, fără bucle), citește și paginile cu „meta refresh” sau script de redirecționare, verifică local fiecare pas și arată lanțul complet, domeniul inițial și domeniul final. Dacă serviciul nu dă nicio destinație (link inexistent, expirat, blocat), Kira spune clar asta, în loc să repete prima analiză. Site-ul final tot nu este deschis.
- **Analiza linkurilor:** destinații ascunse după `#`, în parametri codați de mai multe ori (până la 6 niveluri), în base64 sau lipite în cale (`/go/https://…`). Linkurile din linkuri sunt urmărite pe 3 niveluri, iar destinația cea mai adâncă este cea afișată. Un site oficial folosit ca trambulină (de ex. `google.com/url?q=…`) e semnalat cu „Linkul pare de la X, dar te duce la Y”.
- **Mesaje: analiză după context, nu doar după cuvinte.** „Nu divulga nimănui codul” nu mai este tratat ca o cerere de cod, deci SMS-urile reale de la bănci (cod OTP, 3D Secure, tranzacții) nu mai apar ca înșelătorii. În schimb sunt detectate: furtul de cont WhatsApp/Telegram („ți-am trimis un cod din greșeală”, „votează-mă”, codul de 6 cifre), codurile de redirecționare a apelurilor (`**21*…`), cererile de cod, PIN, CVV și parolă, inclusiv când sunt ascunse după „nu spune nimănui, dar…”.
- **Scor de risc recalibrat** pentru linkuri și mesaje: semnele independente se combină, nu se adună. Un singur cuvânt sau câteva semne slabe nu mai dau verdict „Suspect”. Lângă scor apare treapta (0–19 risc scăzut, 20–39 atenție, 40–69 suspect, 70–89 risc ridicat, 90–100 periculos) și certitudinea (confirmat de o listă sau estimare locală).
- **Google Safe Browsing:** rezultatul spune explicit că lipsa de pe listă nu dovedește că site-ul e sigur. La fel și „nu au fost găsite semne locale”.
- **Protecția automată:** fișierele terminate (închise după scriere sau redenumite la final) sunt verificate după 0,4 secunde, nu 2,5. Dacă un fișier descărcat este mutat la coș imediat (`.trashed-…`), Kira îl găsește și îl verifică totuși.
- **Teste automate offline:** `bash tools/tests/run-tests.sh` (doar JDK, fără SDK Android sau internet): 72 de teste pentru linkuri, redirecționări, mesaje legitime și înșelătorii, scor și citirea EICAR.

## 2.1.5
- **Semnată cu cheia de release a autorului**, nu cu cheia debug. Cine are 2.1.4 sau mai veche trebuie să dezinstaleze o singură dată (vezi README); actualizările următoare se instalează normal.
- `build-termux-debian.sh` folosește automat cheia din `~/chei/kira-release.jks`, cere parola la tastatură (nu o scrie pe disc), verifică parola înainte de compilare și refuză un APK „release” semnat cu cheia debug. Fără cheie compilează debug, cu avertisment.
- `tools/build-without-gradle.sh` folosește aceeași cheie; parolele nu mai apar în linia de comandă.
- Lint-ul de release este oprit la compilare (cerea descărcări în plus și era lent pe telefon).

## 2.1.4
- **Blocarea pe GrapheneOS.** Aplicațiile din magazinul GrapheneOS / Accrescent / Droid-ify nu erau recunoscute ca „din magazin”, deci fiecare era citită complet. Motorul de reguli crea un text temporar de 1 MB pentru fiecare bucată citită, iar memoria cache a scanării se rescria pe disc după fiecare aplicație (SharedPreferences). Android face ecranul să aștepte după aceste scrieri, de unde blocarea și butonul „Oprește” care nu răspundea. Acum: automat Aho-Corasick pe octeți (fără texte temporare, testat identic cu metoda veche), buffer reutilizabil, cache într-un fișier propriu scris în loturi din fundal, magazinele GrapheneOS adăugate, iar „Oprește scanarea” oprește și în mijlocul unui fișier.
- **Scanare manuală (EICAR):** mesaje exacte („fișierul nu mai există”, „Android a refuzat accesul”, „eroare internă: tip”). Dacă legătura din selector nu merge și Kira are acces la toate fișierele, fișierul e citit direct de pe disc.
- **Verificare automată:** pe lângă evenimentele din foldere, Kira ascultă baza media a Android (prinde descărcările scrise de alte aplicații și cele redenumite la final), plus o verificare la 2 minute. Fișierele descărcate care dispar înainte de scanare sunt notate în istoric.
- **Aplicații noi verificate imediat la instalare** (comutator separat, pornit implicit), cu notificare discretă „Kira a verificat X”. Ca plasă de siguranță, verificarea periodică rulează la 15 minute (minimul permis de Android).
- **URLhaus și ThreatFox** (abuse.ch, cu aceeași cheie ca MalwareBazaar) la actualizarea semnăturilor. Platformele mari (GitHub, Google Drive, Discord etc.) nu sunt blocate în întregime.
- **Sursa fiecărei detecții** apare în detalii: MalwareBazaar, ThreatFox, URLhaus, HaGeZi, Google Safe Browsing, VirusTotal, Regulile Kira sau Analiza Kira.
- **Istoric local** al scanărilor, detecțiilor și acțiunilor (carantină, restaurare, încredere), cu data, motivul și sursa. Linkurile verificate nu sunt notate. Se poate șterge.
- **„Ce pleacă din telefon”**: pagină în Setări și pe Acasă.
- **VirusTotal (opțional, cheia ta)**: buton în detaliile fișierelor și aplicațiilor; se trimite doar amprenta SHA-256, niciodată fișierul.

## 2.1.3
- **Fără blocări („nu răspunde”).** Cauza: actualizarea semnăturilor scria sute de mii de domenii într-o singură tranzacție, iar ecranele Acasă / Setări numărau baza direct pe ecran. Acum baza folosește jurnal WAL (citirile nu mai așteaptă după scriere), actualizarea lasă loc altor operații la fiecare 5000 de rânduri, iar statisticile se calculează o singură dată, în fundal, și sunt ținute minte.
- **„Camere” separate.** Aplicații, fișiere, verificarea automată, linkuri, actualizări și statistici au fiecare firul lor (`Workers`), cu prioritate mică pentru lucrul greu. Ecranul nu mai așteaptă după nimic; pornirea aplicației nu mai așteaptă scanarea aplicațiilor noi.
- **Scanarea continuă în fundal.** Scanările de aplicații și de fișiere rulează în `ScanEngine` + `GuardService` (serviciu cu notificare și buton „Oprește scanarea”). Nu se mai opresc la schimbarea tab-ului sau la ieșirea din aplicație.
- **Verificare automată a fișierelor noi** (opțională, din Setări › Protecție automată): orice fișier nou din Download, Documents, Bluetooth, WhatsApp, Telegram este scanat după ce termină de descărcat; aplicațiile instalate sau actualizate sunt verificate imediat. Necesită „Acces la toate fișierele” și afișează o notificare mică permanentă.
- **Scanare completă la 24 de ore** (pornită implicit, se oprește din Setări): toate aplicațiile + fișierele schimbate în folderele de mai sus.
- **Scorurile de pe Acasă** sunt arcade animate cu procent, colorate de la roșu la verde.
- `largeHeap` activat; memoria se eliberează la cererea Android (`onTrimMemory`).

## 2.1.2
- **Verificarea online nu mai poate bloca ecranul.** Verificarea Google are o limită totală de 8 secunde (inclusiv căutarea DNS, pe care Android nu o limitează singur). Dacă Google nu răspunde, Kira afișează „Verificarea online n-a răspuns” și rezultatul local. Linkurile au acum coada lor, deci nu mai așteaptă după o scanare de telefon sau de fișiere, iar orice eroare oprește bara de progres.
- „Află destinația” are și ea limită de timp (12 secunde) și mesaje clare.
- Normalizarea pentru Safe Browsing respectă exemplele oficiale Google, inclusiv IP-uri scrise ca număr (`3279880203` → `195.127.0.11`). Paginile de test Google (`testsafebrowsing.appspot.com/s/malware.html`, `phishing.html`, `unwanted.html`) sunt verificate în teste.
- Hash-urile EICAR (`eicar.com`, `eicar_com.zip`, `eicarcom2.zip`) sunt mereu în bază, chiar și după o actualizare sau un import.
- De reținut: tab-ul Linkuri verifică **site-ul**, nu fișierul. `secure.eicar.org` este un site legitim, deci linkul apare „Curat”. Fișierul EICAR descărcat este detectat ca MALWARE în tab-ul Fișiere, și în interiorul arhivelor ZIP.

## 2.1.1
- **Google Safe Browsing reparat.** Google răspundea în format binar (protobuf), iar Kira îl citea ca JSON („Value � of type java.lang.String cannot be converted to JSONObject”). Acum cererea cere explicit JSON (`$alt=json`), răspunsul e validat înainte de citire, iar erorile apar în română: cheie invalidă, API neactivat, restricții pe cheie, limită depășită, fără internet. La „Salvează” cheia este testată imediat.
- **Codificare dublă și `%uXXXX`.** `example.org/%2570%2561%2579%2570%2561%256C` este raportat ca „Codificare dublă” plus „paypal” în adresă. Codificarea `%u0070` (nestandard) este decodată și semnalată.
- **Adrese IP clasificate:** publică, rețea locală (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7), localhost (127/8, ::1, `localhost`), link-local (169.254/16, fe80::/10), nulă (0.0.0.0, ::), rezervată (192.0.2/24, 198.51.100/24, 203.0.113/24, 2001:db8::/32, multicast). IP-urile ascunse în hexazecimal / octal / zecimal și IPv4 ascuns în IPv6 (`::ffff:…`, NAT64) sunt arătate cu adresa reală.
- **Niveluri de risc** pentru linkuri: *Amenințare confirmată* (bază locală sau Google), *Phishing probabil* (imitație de brand, truc „@”, litere false), *Adresă suspectă* și *doar necriptat* (http singur nu mai e prezentat ca pericol).
- Redirecționări: `url`, `next`, `redirect`, `return`, `continue` etc., inclusiv codificate de două ori; un site oficial care trimite la alt site oficial rămâne „Curat”.
- Cardurile Sănătate / Confidențialitate nu mai au marginea de sus tăiată.
- 57 de teste de linkuri (nivelurile 1–10, redirect, encoding, IPv4, IPv6) trec toate.

## 2.1.0
**Motor URL**: domeniul real (inclusiv sufixe ca `co.uk`, `web.app`, `github.io`), subdomenii înșelătoare
(`paypal.example.org`), imitații în fiecare parte a numelui (`rev0lut-secure`, `paypa1`), litere false din alt alfabet
(`аррle.com` cu chirilice), decodarea `%xx` (`/%70%61%79%70%61%6C/` → `/paypal/`), IP-uri ascunse în hexazecimal/octal/zecimal
(`0xC0A80001`, `3232235521`, `0300.0250.0.1`), redirecționări în parametri („Te trimite către: …”, analizate și ele),
legături `data:`/`javascript:`, găzduire gratuită, extensii ieftine (.top, .xyz, .click…).
**Phishing**: analiza textului mesajelor lipite (colet/taxe, cont blocat, premii, urgență, cereri de coduri/card, investiții,
„rudă cu număr nou”), branduri românești (ING, BT, BCR, BRD, Raiffeisen, CEC, Revolut, ANAF, Poșta Română, FAN Courier,
Sameday, Cargus, eMAG, OLX, Orange, Vodafone, Digi…). „Află destinația” pentru linkuri scurtate: la apăsare, întreabă doar
serviciul de scurtare (HEAD, fără a deschide site-ul final).
**Fișiere**: arhive ZIP/JAR/XAPK scanate în interior (adâncime 3, max. 5000 fișiere, 300 MB dezarhivat, detecție „bombă ZIP”,
căi `../`), APK-uri din arhive analizate complet (permisiuni, semnătură, cod).
**Aplicații**: minerii declarați (nume/pachet spune ce fac, au iconiță) apar ca ATENȚIE „Minează criptomonede (declarat)”;
cei ascunși rămân MALWARE. Aplicațiile preinstalate sunt verificate cu regulile grave (mineri, interceptare SMS, root, exfiltrare Telegram),
nu cu cele minore. Aplicațiile din magazine oficiale: semnături.
**Filtru web** (blocare site-uri periculoase / adulți / jocuri de noroc): VPN local care primește DOAR întrebările DNS; verifică
domeniul în listele de pe telefon (~470.000 domenii incluse) și trimite restul la DNS-ul normal al rețelei. Nu salvează istoricul.
Limitări: un singur VPN activ pe Android; „DNS privat” trebuie să fie Oprit/Automat; browserele cu DNS securizat setat manual îl ocolesc.
**Acasă**: scor de sănătate (cu explicație), scor de confidențialitate (atinge → aplicațiile care au primit prea multe date
personale, cu link direct la permisiunile lor), amenințările se pot vedea apăsând pe ele, secțiunile informative sunt pliabile,
bara de jos are iconițe.


## 2.0.3 – aplicațiile preinstalate de producător
- Aplicațiile instalate de producător la prima pornire (Xiaomi, WPS, Amazon etc.) nu au marcaj de „sistem” și nici magazin
  de proveniență. Kira le recunoaște acum după certificatul comun cu aplicațiile de sistem (sau după instalarea odată cu
  sistemul) și le verifică doar după semnături, fără euristici.
- „Fără iconiță” și „semnată cu cheie de dezvoltare” nu mai sunt avertismente; apar doar ca informație în detalii.

## 2.0.2 – fără alarme false
- Aplicațiile preinstalate și cele instalate dintr-un magazin oficial (Play, Galaxy Store, Xiaomi, Huawei, F-Droid etc.)
  sunt verificate doar după semnături sigure (hash, certificat, nume pachet). Euristicile și regulile de cod se aplică
  doar aplicațiilor instalate din afara magazinelor, unde apar de fapt troienii.
- În aplicații se scanează doar codul compilat (.dex/.so), nu paginile HTML sau listele din assets.
- Reguli mai stricte: „root permanent” cere scrierea unui binar `su` în sistem (bibliotecile care DETECTEAZĂ root nu mai sunt
  semnalate); „interceptare SMS” cere și retrimiterea mesajelor; „pagină de phishing” se aplică doar fișierelor salvate.
- Motivul afișat este întotdeauna cel mai grav (ex. „miner de criptomonede”, nu „semnat cu cheie debug”).
- Butonul „Am încredere” ignoră o aplicație cât timp semnătura ei rămâne aceeași (resetare din Setări).

## 2.0.1 – instalare permisă de Play Protect
Play Protect („protecție avansată împotriva fraudei”) blochează aplicațiile instalate din browser, mesagerie sau
manager de fișiere dacă declară oricare dintre: `RECEIVE_SMS`, `READ_SMS`, `BIND_NOTIFICATION_LISTENER_SERVICE`,
`BIND_ACCESSIBILITY_SERVICE`. Kira 2.0.0 avea serviciul de citire a notificărilor; în 2.0.1 a fost eliminat și
înlocuit cu acțiunea „Verifică cu Kira” din meniul de selecție a textului (`PROCESS_TEXT`), care nu cere nicio permisiune.
Nu adăuga înapoi aceste patru permisiuni, altfel instalarea va fi blocată din nou.


## 2.0.0 – prima versiune Kira 2
Rescriere completă față de PrivateGuard 1.0.3 / Kira 1.2.0:
- Motor real de semnături (hash SHA-256, certificat de semnare, nume de pachet) + reguli de cod + euristici comportamentale.
- Scanare de fișiere (folder ales sau toată memoria), detecție EICAR, extensii duble, fișiere deghizate.
- Carantină: fișierul e mutat în spațiul privat al aplicației, mascat, și se poate restaura.
- Verificare automată a aplicațiilor noi sau actualizate (JobScheduler).
- Verificarea linkurilor cu o bază locală de ~278.000 de domenii periculoase, imitații de branduri, punycode, IP, `@`, scurtătoare.
- Verificare online opțională prin Google Safe Browsing v5: se trimit doar primii 4 octeți din hash-ul adresei.
- Linkuri din mesaje prin „Acces la notificări” (eliminat în 2.0.1, vezi mai sus).
- Eliminat: serviciul de Accesibilitate (risc mare pentru confidențialitate, blocat des de Play Protect) și VPN-ul DNS care trimitea toate domeniile vizitate la Cloudflare.
- Eliminat: trimiterea URL-ului complet la URLhaus (Kira 1.2.0); înlocuit cu prefixe de hash.
- targetSdk 34, pachet `com.kira.mobile`.
