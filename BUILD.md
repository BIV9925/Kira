# Compilare Kira

Kira se compilează direct pe telefon, în **Termux cu Debian** (proot-distro), sau pe orice calculator cu Debian/Ubuntu.

## Cerințe
OpenJDK 17+, Gradle 8.13+, Android SDK cu `platforms;android-36` și build-tools 35/36 (AAPT2 ARM64).

## Compilare
```bash
bash build-termux-debian.sh
```
Baza de semnături este deja inclusă (`app/src/main/assets/database/kira.db`), deci nu e nevoie de internet la compilare.
Pentru liste proaspete: `KIRA_REBUILD_DB=1 bash build-termux-debian.sh`.
Pentru a include și semnăturile complete MalwareBazaar (sute de mii de hash-uri): `MB_AUTH_KEY=cheia_ta KIRA_REBUILD_DB=1 bash build-termux-debian.sh`.
Poți adăuga semnături proprii în `tools/extra_hashes.txt` (`sha256 nume`) și `tools/extra_domains.txt`.

Teste automate (doar JDK, fără SDK Android, fără internet, durează câteva secunde):
```bash
bash tools/tests/run-tests.sh
```

Alternativ, fără Gradle (aapt2 + javac + d8/dx + apksigner): `ANDROID_JAR=.../android-36/android.jar bash tools/build-without-gradle.sh`.


### Pașii completi în Termux
```bash
# în Termux
termux-setup-storage
proot-distro login debian

# în Debian
apt install -y unzip wget python3 default-jdk-headless
# Gradle 8.13 (cel din Debian e prea vechi)
wget https://services.gradle.org/distributions/gradle-8.13-bin.zip
unzip -q gradle-8.13-bin.zip -d /opt
export PATH=/opt/gradle-8.13/bin:$PATH

git clone https://github.com/BIV9925/Kira.git   # sau descarci arhiva ZIP de pe GitHub
cd Kira
export ANDROID_HOME=/opt/android-sdk             # unde ai SDK-ul Android
bash build-termux-debian.sh
```
APK-ul ajunge în `build-output/` și este copiat și în `/sdcard/Download/`.

## Semnare release (cheia ta)
Varianta debug e semnată cu o cheie de test, publică pentru oricine, iar Android/Play Protect o tratează ca pe o aplicație
de dezvoltare. Versiunile publicate (de la 2.1.5) sunt semnate cu o cheie de release creată **o singură dată**, pe telefon.
Fără ea nu mai poți publica actualizări, iar cine o are poate publica „actualizări” false. Deci: nu o pierde și nu o da nimănui.

**1. Creează cheia (o singură dată, în Debian):**
```bash
mkdir -p ~/chei && chmod 700 ~/chei
keytool -genkeypair -v -storetype PKCS12 -keystore ~/chei/kira-release.jks -alias kira \
  -keyalg RSA -keysize 4096 -validity 10000 -dname "CN=Kira, O=BIV9925"
chmod 600 ~/chei/kira-release.jks
```
`keytool` cere de două ori o parolă (nu se vede când scrii). Folosește o parolă lungă și notează-o într-un manager de parole.

**2. Compilează:** `bash build-termux-debian.sh`. Scriptul găsește singur `~/chei/kira-release.jks`, îți cere parola,
compilează varianta release și verifică să nu fie semnată cu cheia debug. Rezultat: `build-output/Kira-<versiune>-release.apk`
(copiat și în Download). Opțional: `KIRA_KEYSTORE=/altă/cale.jks`, `KIRA_KEY_ALIAS`, `KIRA_KEYSTORE_PASS`.
Dacă cheia lipsește, scriptul compilează varianta debug și te avertizează să nu o publici.

**3. Backup:** păstrează copii ale fișierului `kira-release.jks` în cel puțin două locuri în afara telefonului
(stick USB / calculator și un cloud). Fișierul e protejat de parolă, dar parola nu o ține lângă el.

**Nu pune niciodată cheia (`.jks`), parola sau `~/.gradle/gradle.properties` în depozit sau în chat.**
`.gitignore` blochează `*.jks`, `*.keystore`, `*.p12`, `*.pem`, `*.key`. Ține cheia în `~/chei`, nu în folderul `Kira`.

(Varianta mai veche cu parola scrisă în `~/.gradle/gradle.properties`, `KIRA_STORE_FILE=…`, funcționează în continuare,
dar parola stă atunci pe disc în clar.)

Kira nu folosește permisiunile pe care Play Protect le blochează la instalare (SMS, Accesibilitate, citirea notificărilor).
Pentru încredere maximă, aplicația poate fi publicată pe Google Play sau F-Droid; acolo trece prin verificarea magazinului.


## Pachete de cunoștințe (opțional)
Ca să creezi pachete `.kpack` pe care Kira să le accepte fără întrebări:
1. O singură dată: `python3 tools/kpack/kpack.py keygen` (creează `~/chei/kira-pack.key.pem`, privată, cu parolă, și `~/chei/kira-pack.pub.pem`, publică). Notează amprenta afișată.
2. Compilează din nou Kira: `build-termux-debian.sh` copiază automat **doar cheia publică** în aplicație (fișierele `.pem` nu ajung niciodată pe GitHub).
3. Pune fișierele într-un folder (ex. `pachet/lists/domains.txt`, `pachet/rules/message_rules.txt`) și rulează
   `python3 tools/kpack/kpack.py build pachet --version 2026.12.20`.
4. Copiază `.kpack` pe telefon și importă-l din Setări › Pachete de cunoștințe.

Cheia privată și parola ei nu se trimit nimănui.

## Teste automate
`bash tools/tests/run-tests.sh` (doar JDK, fără internet): mesaje, linkuri, arhive, YARA-lite, pachete, USB, modelul AI.

Modelul AI offline (`app/src/main/assets/ml/kira_text.bin`) e deja antrenat și intră în APK automat: compilarea nu se schimbă.
Re-antrenarea (opțională, pe calculator): [tools/ml/README.md](tools/ml/README.md).

## Test rapid
1. Creează un fișier text care conține exact șirul EICAR (vezi eicar.org) și scanează-l din „Fișiere” → trebuie să apară MALWARE.
2. În „Linkuri”, verifică `http://paypa1.com/login` → Suspect.
3. Lipește un mesaj de tipul „The Buffett Foundation has donated $4,750,500.00 to you. Kindly reply to confirm your email.” → Suspect.
