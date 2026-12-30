#!/usr/bin/env bash
# Build the native SafeMessenger Android APK without Gradle.
# Requirements: JDK 17+, Android SDK platform-33+/36 + build-tools 34+/36, BouncyCastle bcprov-jdk18on 1.81.
# Optional env overrides: ANDROID_HOME, BCPROV_JAR, JAVA_HOME, OUTPUT_APK
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(cd .. && pwd)"
TC="${ANDROID_TOOLCHAIN:-$ROOT/.research/android-toolchain}"
if [ -z "${JAVA_HOME:-}" ] && [ -d "$TC/jdk-17.0.21.1+2" ]; then export JAVA_HOME="$TC/jdk-17.0.21.1+2"; fi
if [ -n "${JAVA_HOME:-}" ]; then export PATH="$JAVA_HOME/bin:$PATH"; fi
SDK="${ANDROID_HOME:-$TC/sdk}"
BT="$SDK/build-tools/36.0.0"
AJ="$SDK/platforms/android-36/android.jar"
BC="${BCPROV_JAR:-$TC/bcprov.jar}"
OUT="${OUTPUT_APK:-$ROOT/SafeMessenger-Android.apk}"
for f in "$AJ" "$BT/aapt2" "$BT/d8" "$BT/apksigner" "$BT/zipalign" "$BC"; do
  [ -e "$f" ] || { echo "missing required build file: $f" >&2; exit 1; }
done
rm -rf build && mkdir -p build/gen build/classes build/dex
"$BT/aapt2" compile --dir app/src/main/res -o build/res.zip
"$BT/aapt2" link -o build/base.apk -I "$AJ" --manifest app/src/main/AndroidManifest.xml \
  -R build/res.zip --java build/gen --min-sdk-version 26 --target-sdk-version 34 \
  --version-code 1 --version-name 1.0.1 -A app/src/main/assets --auto-add-overlay
find app/src/main/java build/gen -name '*.java' > build/sources.txt
javac -encoding UTF-8 -source 8 -target 8 -Xlint:-options -classpath "$AJ:$BC" -d build/classes @build/sources.txt
find build/classes -name '*.class' > build/classes.txt
"$BT/d8" --lib "$AJ" --min-api 26 --output build/dex @build/classes.txt "$BC"
(cd build/dex && zip -q ../base.apk classes.dex)
"$BT/zipalign" -f 4 build/base.apk build/aligned.apk
KS="debug.keystore"
if [ ! -f "$KS" ]; then
  keytool -genkeypair -keystore "$KS" -alias android -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass android -keypass android -dname 'CN=SafeMessenger, O=SafeMessenger'
fi
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --v1-signing-enabled true --v2-signing-enabled true --out build/SafeMessenger-debug.apk build/aligned.apk
cp build/SafeMessenger-debug.apk "$OUT"
echo "Built $OUT"
