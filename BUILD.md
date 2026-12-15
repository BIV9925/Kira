# Compilare Kira

Kira se compilează direct pe telefon, în **Termux cu Debian** (proot-distro), sau pe orice calculator cu Debian/Ubuntu.

## Cerințe
OpenJDK 17+, Gradle 8.13+, Android SDK cu `platforms;android-34` și build-tools 34/35 (AAPT2 ARM64).

## Compilare
```bash
bash build-termux-debian.sh
```
Baza de semnături este deja inclusă (`app/src/main/assets/database/kira.db`), deci nu e nevoie de internet la compilare.
Pentru liste proaspete: `KIRA_REBUILD_DB=1 bash build-termux-debian.sh`.
Pentru a include și semnăturile complete MalwareBazaar (sute de mii de hash-uri): `MB_AUTH_KEY=cheia_ta KIRA_REBUILD_DB=1 bash build-termux-debian.sh`.
Poți adăuga semnături proprii în `tools/extra_hashes.txt` (`sha256 nume`) și `tools/extra_domains.txt`.

Alternativ, fără Gradle (aapt2 + javac + d8/dx + apksigner): `ANDROID_JAR=.../android-34/android.jar bash tools/build-without-gradle.sh`.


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

## Semnare release (aplicație „de încredere”)
Varianta debug e semnată cu o cheie de test, iar Android/Play Protect o tratează ca pe o aplicație de dezvoltare. Pentru o aplicație
semnată ca un produs final, creează O SINGURĂ DATĂ o cheie și păstreaz-o (fără ea nu mai poți publica actualizări):
```bash
keytool -genkeypair -v -keystore ~/kira-release.jks -alias kira -keyalg RSA -keysize 4096 -validity 10000
cat >> ~/.gradle/gradle.properties <<EOT
KIRA_STORE_FILE=/root/kira-release.jks
KIRA_STORE_PASSWORD=parola_ta
KIRA_KEY_ALIAS=kira
KIRA_KEY_PASSWORD=parola_ta
EOT
bash build-termux-debian.sh     # produce build-output/Kira-<versiune>-release.apk
```
Kira nu folosește permisiunile pe care Play Protect le blochează la instalare (SMS, Accesibilitate, citirea notificărilor).
Pentru încredere maximă, aplicația poate fi publicată pe Google Play sau F-Droid; acolo trece prin verificarea magazinului.

**Nu pune niciodată cheia (`.jks`), parolele sau `gradle.properties` din `~/.gradle` în depozit.** Fișierul `.gitignore` le exclude deja.

## Test rapid
1. Creează un fișier text care conține exact șirul EICAR (vezi eicar.org) și scanează-l din „Fișiere” → trebuie să apară MALWARE.
2. În „Linkuri”, verifică `http://paypa1.com/login` → Suspect.
