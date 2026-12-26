#!/usr/bin/env bash
# Compilează Kira în Debian (Termux / proot-distro), la fel ca versiunile anterioare.
# Necesită: OpenJDK 17+, Gradle 8.13+, Android SDK cu platforms;android-36 și build-tools 35/36 (AAPT2 ARM64).
set -Eeuo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-arm64}"
export ANDROID_HOME="${ANDROID_HOME:-/opt/android-sdk}"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/cmdline-tools/latest/bin:$PATH"
fail() { echo "EROARE: $*" >&2; exit 1; }

command -v java >/dev/null || fail "OpenJDK lipsește (apt install openjdk-21-jdk)."
command -v gradle >/dev/null || fail "Gradle lipsește (este necesar Gradle 8.13+)."
command -v python3 >/dev/null || fail "Python 3 lipsește."
[ -d "$ANDROID_HOME" ] || fail "Android SDK nu există la $ANDROID_HOME."
JV="$(java -version 2>&1 | awk -F '[\".]' '/version/ {print $2; exit}')"
[ "${JV:-0}" -ge 17 ] || fail "Este necesar Java 17+; detectat: ${JV:-?}."
GV="$(gradle --version 2>/dev/null | awk '/^Gradle / {print $2; exit}')"
[ "$(printf '%s\n' "$GV" "8.13" | sort -V | head -n1)" = "8.13" ] || fail "Gradle $GV este prea vechi (minim 8.13)."

SDKMANAGER="$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager"
if [ ! -f "$ANDROID_HOME/platforms/android-36/android.jar" ]; then
  [ -x "$SDKMANAGER" ] || fail "Lipsește platforms;android-36 și sdkmanager."
  yes | "$SDKMANAGER" --licenses >/dev/null 2>&1 || true
  "$SDKMANAGER" "platforms;android-36" "build-tools;35.0.0" "platform-tools"
fi
[ -f "$ANDROID_HOME/platforms/android-36/android.jar" ] || fail "Android SDK Platform 36 nu este instalat."

# AAPT2 nativ ARM64 (cel descărcat de Gradle din Maven este x86-64 și nu rulează pe telefon).
AAPT2_BIN=""
for v in 36.0.0 35.0.0 34.0.0; do c="$ANDROID_HOME/build-tools/$v/aapt2"; if [ -x "$c" ] && "$c" version >/dev/null 2>&1; then AAPT2_BIN="$c"; break; fi; done
if [ -z "$AAPT2_BIN" ]; then for c in "$ANDROID_HOME"/build-tools/*/aapt2; do if [ -x "$c" ] && "$c" version >/dev/null 2>&1; then AAPT2_BIN="$c"; break; fi; done; fi
if [ -z "$AAPT2_BIN" ] && command -v aapt2 >/dev/null && aapt2 version >/dev/null 2>&1; then AAPT2_BIN="$(command -v aapt2)"; fi
[ -n "$AAPT2_BIN" ] || fail "Nu există AAPT2 executabil pentru $(uname -m)."
echo "AAPT2: $AAPT2_BIN"

DB="$ROOT/app/src/main/assets/database/kira.db"
echo "[1/4] Baza de semnături"
if [ "${KIRA_REBUILD_DB:-0}" = "1" ] || [ ! -s "$DB" ]; then
  python3 "$ROOT/tools/build_db.py" || fail "Generarea bazei de semnături a eșuat."
else
  echo "Folosesc baza existentă ($(du -h "$DB" | cut -f1)). Pentru liste proaspete: KIRA_REBUILD_DB=1 bash build-termux-debian.sh"
fi
python3 - "$DB" <<'PY' || fail "Baza SQLite este invalidă."
import sqlite3,sys
db=sqlite3.connect(sys.argv[1])
assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
print('SQLite OK: %d domenii, %d semnături de fișiere' % (db.execute('SELECT COUNT(*) FROM domains').fetchone()[0], db.execute('SELECT COUNT(*) FROM hashes').fetchone()[0]))
PY

# Cheia PUBLICĂ pentru pachetele de cunoștințe (.kpack), dacă ai creat-o cu tools/kpack/kpack.py keygen.
# Doar cheia publică intră în aplicație; cheia privată rămâne în ~/chei. (*.pem nu ajunge niciodată pe GitHub: e în .gitignore)
mkdir -p "$ROOT/app/src/main/assets/keys"
if [ -f "$HOME/chei/kira-pack.pub.pem" ]; then
  cp "$HOME/chei/kira-pack.pub.pem" "$ROOT/app/src/main/assets/keys/kira-pack.pub.pem"
  echo "Cheia publică pentru pachete inclusă: ~/chei/kira-pack.pub.pem"
else
  echo "Nicio cheie pentru pachete (~/chei/kira-pack.pub.pem). Kira va accepta doar pachete cu chei confirmate de tine în aplicație."
fi

echo "[2/4] Compilez Kira"
# Semnare release cu cheia ta. Cheia și parola NU stau niciodată în depozit.
#  - cheia: KIRA_KEYSTORE=/cale/catre/cheie.jks, altfel ~/chei/kira-release.jks dacă există
#  - parola: KIRA_KEYSTORE_PASS (opțional); altfel scriptul o cere de la tastatură (nu se vede pe ecran)
#  - alias: KIRA_KEY_ALIAS (implicit: kira)
# Varianta veche cu ~/.gradle/gradle.properties (KIRA_STORE_FILE=…) funcționează în continuare.
KS="${KIRA_KEYSTORE:-}"
[ -z "$KS" ] && [ -f "$HOME/chei/kira-release.jks" ] && KS="$HOME/chei/kira-release.jks"
if [ -n "$KS" ]; then
  [ -f "$KS" ] || fail "Cheia de semnare nu există: $KS"
  command -v keytool >/dev/null || fail "keytool lipsește (vine cu OpenJDK)."
  ALIAS="${KIRA_KEY_ALIAS:-kira}"
  if [ -z "${KIRA_KEYSTORE_PASS:-}" ]; then
    read -r -s -p "Parola cheii Kira ($KS): " KIRA_KEYSTORE_PASS; echo
  fi
  export KIRA_KEYSTORE_PASS
  keytool -list -keystore "$KS" -storepass:env KIRA_KEYSTORE_PASS -alias "$ALIAS" >/dev/null 2>&1 \
    || fail "Parolă greșită sau cheia nu conține aliasul „$ALIAS”."
  # Parola ajunge la Gradle doar prin mediul procesului (nu pe disc, nu în linia de comandă).
  export ORG_GRADLE_PROJECT_KIRA_STORE_FILE="$KS" ORG_GRADLE_PROJECT_KIRA_KEY_ALIAS="$ALIAS"
  export ORG_GRADLE_PROJECT_KIRA_STORE_PASSWORD="$KIRA_KEYSTORE_PASS" ORG_GRADLE_PROJECT_KIRA_KEY_PASSWORD="${KIRA_KEY_PASS:-$KIRA_KEYSTORE_PASS}"
  echo "Semnez cu cheia ta: $KS (alias $ALIAS)"
  TASK=assembleRelease; APK="$ROOT/app/build/outputs/apk/release/app-release.apk"; KIND=release
elif grep -qs '^KIRA_STORE_FILE=' "$HOME/.gradle/gradle.properties"; then
  TASK=assembleRelease; APK="$ROOT/app/build/outputs/apk/release/app-release.apk"; KIND=release
else
  TASK=assembleDebug; APK="$ROOT/app/build/outputs/apk/debug/app-debug.apk"; KIND=debug
  echo "ATENȚIE: nu am găsit cheia ta (~/chei/kira-release.jks). Compilez varianta DEBUG: doar pentru teste, NU o publica."
fi
# KIRA_AAB=1: pachetul .aab pentru Google Play, semnat cu aceeași cheie (Play îl folosește drept cheie de încărcare).
if [ "${KIRA_AAB:-0}" = "1" ]; then
  [ "$KIND" = release ] || fail "Pentru Google Play e nevoie de cheia ta de release (~/chei/kira-release.jks)."
  gradle --no-daemon --stacktrace -Pandroid.aapt2FromMavenOverride="$AAPT2_BIN" clean bundleRelease
  AAB="$ROOT/app/build/outputs/bundle/release/app-release.aab"
  [ -s "$AAB" ] || fail "Gradle nu a generat fișierul AAB."
  VERIFY="$(jarsigner -verify "$AAB" 2>&1)" || fail "Semnătura AAB nu este validă."
  echo "$VERIFY" | grep -q "jar verified" || fail "Fișierul AAB nu este semnat."
  VERSION=$(sed -n "s/.*versionName '\(.*\)'.*/\1/p" app/build.gradle)
  mkdir -p build-output
  cp -f "$AAB" "build-output/Kira-$VERSION.aab"
  for d in /mnt/dl /sdcard/Download; do [ -d "$d" ] && cp -f "$AAB" "$d/Kira-$VERSION.aab" && break; done || true
  echo "GATA: build-output/Kira-$VERSION.aab (îl încarci în Play Console)"
  exit 0
fi
gradle --no-daemon --stacktrace -Pandroid.aapt2FromMavenOverride="$AAPT2_BIN" clean $TASK

[ -s "$APK" ] || fail "Gradle nu a generat APK-ul."
echo "[3/4] Verific APK-ul"
APKSIGNER=""; for c in "$ANDROID_HOME"/build-tools/*/apksigner; do [ -x "$c" ] && APKSIGNER="$c"; done
if [ -n "$APKSIGNER" ]; then
  "$APKSIGNER" verify "$APK" || fail "Semnătura APK nu este validă."
  CERTS="$("$APKSIGNER" verify --print-certs "$APK")"
  echo "$CERTS" | grep -E "certificate (DN|SHA-256 digest)" || true
  if [ "$KIND" = release ] && echo "$CERTS" | grep -q "CN=Android Debug"; then
    fail "APK-ul release este semnat cu cheia DEBUG. Nu-l publica."
  fi
fi

echo "[4/4] Copiez APK-ul"
VERSION=$(sed -n "s/.*versionName '\(.*\)'.*/\1/p" app/build.gradle)
mkdir -p build-output
cp -f "$APK" "build-output/Kira-$VERSION-$KIND.apk"
for d in /mnt/dl /sdcard/Download; do [ -d "$d" ] && cp -f "$APK" "$d/Kira-$VERSION.apk" && echo "Copiat în $d/Kira-$VERSION.apk" && break; done || true
echo "GATA: build-output/Kira-$VERSION-$KIND.apk"
