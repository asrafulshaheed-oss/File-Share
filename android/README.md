# SafeMessenger for Android (dedicated app)

Native Android APK for SafeMessenger — **no Python runtime and no Termux required**.

- **App id:** `com.safemessenger.app` · **minSdk 26** · **targetSdk 34** · tested on vivo V2338A (Android 16, arm64-v8a)
- **Protocol:** wire-compatible with `safe-mesenger.py` (hybrid X25519 + ML-KEM-768 handshake, Ed25519 identity/signatures, AES-256-GCM / sm-shake frames) and the same encrypted frame protocol.
- **UI:** the same premium SafeMessenger browser GUI from the desktop project, embedded in a local WebView served by the app's own Java HTTP/SSE server (`127.0.0.1:4455`).
- **Backend:** pure Java port of the core protocol + state (no Python): identity/TOFU/pinning, safety number, messaging + delivery/read receipts + typing, resumable parallel file/folder transfers with SHA-256 verification, voice messages (browser MediaRecorder + upload), call signaling (WebRTC media in WebView), reconnect dialer + offline text queue.
- **Transports:** outgoing TCP, TLS, WS, WSS, HTTP long-poll; incoming raw TCP + WebSocket upgrade (use `tcp://<ip>:4444` or `ws://<ip>:4444`; incoming direct TLS is not enabled in this build).
- **Storage:** app-specific external storage `Android/data/com.safemessenger.app/files/sm-home` (`identity.json`, `state.json`, `downloads/`, `Voice Messages/`). Received files/voice can be saved to public `Downloads/SafeMessenger/` with the **Open / save file** link.

## Build

```bash
./build.sh   # needs JDK 17+, Android SDK platform 36 + build-tools 36.0.0, BouncyCastle bcprov-jdk18on 1.81
```

Default local toolchain lives in `../.research/android-toolchain` (gitignored); override with `ANDROID_HOME`, `BCPROV_JAR`, `OUTPUT_APK`.

## Install & test over adb

```bash
adb install -r -g ../SafeMessenger-Android.apk
adb shell am start -n com.safemessenger.app/.MainActivity
adb logcat -s SafeMessenger        # prints GUI_URL= and PEER_FP=
adb forward tcp:14455 tcp:4455      # optional: use the phone GUI/API from your computer
```

Permissions: microphone/camera are requested at first launch and WebView permission requests are granted for voice messages and WebRTC calls.
