#!/usr/bin/env bash
# Builds Kira without Gradle: aapt2 + javac + d8/dx + zipalign + apksigner.
# Usage: ANDROID_JAR=/path/android-36/android.jar bash tools/build-without-gradle.sh
set -Eeuo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ANDROID_JAR="${ANDROID_JAR:?set ANDROID_JAR to platforms/android-36/android.jar}"
OUT="$ROOT/build-output"; W="$OUT/work"
rm -rf "$W"; mkdir -p "$W"/{res,gen,classes,dex}
M="$ROOT/app/src/main"
VERSION=$(sed -n "s/.*versionName '\(.*\)'.*/\1/p" "$ROOT/app/build.gradle")
VCODE=$(sed -n "s/.*versionCode \([0-9]*\).*/\1/p" "$ROOT/app/build.gradle")

[ -s "$M/assets/database/kira.db" ] || python3 "$ROOT/tools/build_db.py"

echo "[1/5] Resurse"
# AGP keeps the package name in build.gradle (namespace); aapt2 alone needs it in the manifest.
sed 's|<manifest |<manifest package="com.kira.mobile" |' \
  "$M/AndroidManifest.xml" > "$W/AndroidManifest.xml"
aapt2 compile --dir "$M/res" -o "$W/res/res.zip"
aapt2 link -o "$W/base.apk" -I "$ANDROID_JAR" --manifest "$W/AndroidManifest.xml" \
  --java "$W/gen" -A "$M/assets" --min-sdk-version 26 --target-sdk-version 36 \
  --version-code "$VCODE" --version-name "$VERSION" --rename-manifest-package com.kira.mobile \
  --custom-package com.kira.mobile "$W/res/res.zip"

echo "[2/5] Java"
# android.jar has no LambdaMetafactory: javac takes it from the build-tools (d8 removes the need for it on the phone)
LAMBDA=""; STUBS="$(dirname "$(readlink -f "$(command -v aapt2)")")/core-lambda-stubs.jar"; [ -f "$STUBS" ] && LAMBDA=":$STUBS"
javac -nowarn -encoding UTF-8 -source 8 -target 8 -bootclasspath "$ANDROID_JAR" -classpath "$ANDROID_JAR$LAMBDA" \
  -d "$W/classes" $(find "$M/java" "$W/gen" -name '*.java') 2>&1 | grep -v "^warning: \[options\]" || true
[ -f "$W/classes/com/kira/mobile/MainActivity.class" ] || { echo "javac a eșuat"; exit 1; }

echo "[3/5] DEX"
if command -v d8 >/dev/null; then
  d8 --min-api 26 --lib "$ANDROID_JAR" --output "$W/dex" $(find "$W/classes" -name '*.class')
else
  dalvik-exchange --dex --min-sdk-version=26 --output="$W/dex/classes.dex" "$W/classes"
fi
cp "$W/base.apk" "$W/unsigned.apk"
(cd "$W/dex" && zip -q -j "$W/unsigned.apk" classes.dex)

echo "[4/5] Aliniere + semnare"
zipalign -f -p 4 "$W/unsigned.apk" "$W/aligned.apk"
KS="${KIRA_KEYSTORE:-}"
[ -z "$KS" ] && [ -f "$HOME/chei/kira-release.jks" ] && KS="$HOME/chei/kira-release.jks"
if [ -n "$KS" ]; then
  # Cheia ta de release: parola se cere la tastatură dacă nu e dată în KIRA_KEYSTORE_PASS.
  [ -f "$KS" ] || { echo "EROARE: cheia nu există: $KS" >&2; exit 1; }
  if [ -z "${KIRA_KEYSTORE_PASS:-}" ]; then read -r -s -p "Parola cheii Kira ($KS): " KIRA_KEYSTORE_PASS; echo; fi
  export KIRA_KEYSTORE_PASS
else
  # Fără cheia ta: cheie de test locală (DEBUG, doar pentru teste, nu pentru publicare).
  KS="$HOME/.android/kira-debug.keystore"
  if [ ! -f "$KS" ]; then
    mkdir -p "$(dirname "$KS")"
    keytool -genkeypair -keystore "$KS" -storepass android -keypass android -alias kira -keyalg RSA -keysize 3072 \
      -validity 10000 -dname "CN=Kira Debug, O=Kira" >/dev/null 2>&1
  fi
  export KIRA_KEYSTORE_PASS=android
  echo "ATENȚIE: semnez cu o cheie de TEST. Nu publica acest APK."
fi
APK="$OUT/Kira-$VERSION.apk"
apksigner sign --ks "$KS" --ks-pass env:KIRA_KEYSTORE_PASS --key-pass env:KIRA_KEYSTORE_PASS \
  --ks-key-alias "${KIRA_KEY_ALIAS:-kira}" --min-sdk-version 26 --out "$APK" "$W/aligned.apk"
apksigner verify "$APK"
echo "[5/5] Gata: $APK ($(du -h "$APK" | cut -f1))"
