#!/usr/bin/env bash
# Kira offline tests: link engine, message engine, risk score, file reading (EICAR), archives and false positives,
# YARA-lite, Knowledge Packs (signature, tampering, rollback).
# Needs only a JDK (javac/java). No Android SDK, no internet, no libraries.
# Usage, from the Kira folder:  bash tools/tests/run-tests.sh
set -euo pipefail
export LANG=C.UTF-8 LC_ALL=C.UTF-8
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$ROOT/app/src/main/java/com/kira/mobile"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
javac -encoding UTF-8 -nowarn -d "$OUT" \
  $(find "$ROOT/tools/tests/stubs" -name '*.java') \
  "$SRC/LinkAnalyzer.java" "$SRC/MessageEngine.java" "$SRC/TextModel.java" "$SRC/YaraLite.java" "$SRC/Verdict.java" "$SRC/TolerantInputStream.java" "$SRC/StreamFeeder.java" "$SRC/ContentRules.java" \
  "$SRC/ContentAnalyzer.java" "$SRC/FileClues.java" "$SRC/Hashing.java" "$SRC/TrackerDetector.java" "$SRC/PermissionAudit.java" "$SRC/KnowledgePack.java" "$SRC/UsbHeuristics.java" "$SRC/SystemDefense.java" "$SRC/IntentGuard.java" \
  "$SRC/KnownApps.java" "$SRC/Dex.java" "$SRC/CodePrint.java" "$SRC/PackerDetector.java" "$SRC/AppHistory.java" "$SRC/InstallChain.java" "$SRC/SideloadRisk.java" "$SRC/AppRules.java" "$SRC/SafeCopy.java" "$SRC/QrDecoder.java" "$SRC/QrContent.java" "$SRC/Shrink.java" "$SRC/DnsWire.java" "$SRC/DnsHealth.java" "$SRC/DataPlaces.java" \
  "$SRC/ArchiveSource.java" "$SRC/Lzma.java" "$SRC/SevenZip.java" "$SRC/Rar.java" \
  "$ROOT/tools/tests/src/com/kira/mobile/KiraTests.java"
java -Dfile.encoding=UTF-8 -Dstdout.encoding=UTF-8 -cp "$OUT" com.kira.mobile.KiraTests "$ROOT/app/src/main/assets" "$ROOT"
