<div align="center">

# 💬 SafeMessenger

**Private, serverless, end-to-end encrypted messaging — plus resumable file & folder sharing, voice messages, offline dictation, and audio/video calls. Python for desktop, dedicated native APK for Android.**

[![Python](https://img.shields.io/badge/Python-3.6%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](#quick-start)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20macOS%20%7C%20Windows%20%7C%20Android%20%7C%20iOS-0ea5e9?style=for-the-badge)](#quick-start)
[![Crypto](https://img.shields.io/badge/Crypto-X25519%20%2B%20ML--KEM--768%20%2B%20AES--256--GCM-10b981?style=for-the-badge)](#security)
[![Transports](https://img.shields.io/badge/Transports-TCP%20%7C%20TLS%20%7C%20HTTP%20%7C%20HTTPS%20%7C%20WS%20%7C%20WSS%20%7C%20Poll-8b5cf6?style=for-the-badge)](#connections)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20required-f59e0b?style=for-the-badge)](#quick-start)
[![Android APK](https://img.shields.io/badge/Android%20APK-Download-3DDC84?style=for-the-badge&logo=android&logoColor=white)](../../releases/latest)

**Desktop: one Python file · Android: dedicated APK · No account · No central server · No cloud · No telemetry.**

</div>

> [!IMPORTANT]
> **`safe-mesenger.py` works completely alone.** The companion files (`dictation.py`, `dictaion.py`, `mic.py`, `camera.py`, `audio_or_video_calls.py`) are optional — a missing or broken module never stops the app.

| 🧩 File | Role |
|---|---|
| `safe-mesenger.py` | Main desktop application — GUI + API + CLI + crypto + transfers |
| `SafeMessenger-Android.apk` | Dedicated Android app APK — download from [Releases](../../releases/latest) |
| `android/` | Android app source, Gradle-free build script and guide (`android/README.md`) |
| `README.md` | This guide |
| `Extra/README2.md` | FileShare (`file-share.py`) guide |
| `dictation.py` / `dictaion.py` | Optional local/offline dictation for voice messages |
| `mic.py` | Optional local microphone recorder (`record` CLI command) |
| `camera.py` | Optional local camera snapshot helper |
| `audio_or_video_calls.py` | Optional audio/video call signaling + ICE config |
| `encrypt.sh` | Existing SHENC offline encryption reference (compatible) |
| `Tailscale_Connection.md` | Tailscale Funnel guide (also mirrored at `Extra/Tailscale_Connection.md`) |

---

<details>
<summary><b>📚 Table of Contents</b> — click to expand</summary>

1. [Quick start](#quick-start)
- [📱 Android app (dedicated APK)](#android-app)
2. [Features at a glance](#features)
3. [How connections work](#connections)
4. [Security & cryptography](#security)
5. [File and folder sharing](#files)
6. [Voice messages and dictation](#voice)
7. [Audio / video calls](#calls)
8. [Optional companion modules](#modules)
9. [Browser GUI guide](#gui)
10. [CLI reference](#cli)
11. [Offline encryption (SHENC v2)](#shenc)
12. [Environment variables](#env)
13. [Limits and defaults](#limits)
14. [Troubleshooting](#troubleshooting)
15. [Verification checklist](#verification)

</details>

---

<details>
<summary><b><a id="quick-start"></a>🚀 1. Quick start</b> — requirements, first run, first conversation</summary>

### Requirements

**Python 3.6+** (tested on Python 3.14) on Linux, macOS, Windows, Android (Termux), iOS (a-Shell/Pythonista), or any OS with a modern browser.

**No pip packages are required.** If the `cryptography` package is installed, AES-256-GCM and fast X25519/Ed25519 are used automatically; otherwise pure Python works everywhere.

### Launch modes

```bash
# GUI in your default browser (opens automatically)
python3 safe-mesenger.py

# CLI + still serves the browser GUI (no browser opened automatically)
python3 safe-mesenger.py --cli

# CLI only, no GUI/API server
python3 safe-mesenger.py --no-gui

# On a phone / Termux, pick a name and port
python3 safe-mesenger.py --name Alice --port 4444 --cli
```

### What startup prints

- **This device / Fingerprint** — your encrypted identity (Ed25519 fingerprint).
- **Listening** — the one port that handles peers **and** the browser GUI.
- **Peer address** — share `host:port` / `tcp://...` / `https://...` with peers.
- **Browser GUI** — `http://127.0.0.1:<port>/g/<token>/` (keep this token private; see [Security](#security)).
- **Downloads** — where received files/folders are saved.
- **Modules** — status of `dictation`, `mic`, `camera`, `calls`.

First run creates a home directory (default `.safe-menger` next to `safe-mesenger.py`; override with `--home` or `SAFE_MESSENGER_HOME`) containing `identity.json`, `state.db`, `partials/`, `staging/` and `modules/`.

### Pre-flight checks

```bash
python3 safe-mesenger.py --self-test        # crypto, handshake, SHENC, paths, modules
python3 safe-mesenger.py --setup-dictation  # module discovery + dictation status/hints
python3 safe-mesenger.py --help             # every option and CLI help
```

### Typical first conversation

1. **Alice** starts the app and gives **Bob** her **peer address** (e.g. `192.168.1.20:4444`, only the address — **not** her GUI URL/token).
2. **Bob** starts the app, enters Alice's address in the GUI **Connect** box, runs `connect 192.168.1.20:4444`, or launches `python3 safe-mesenger.py --peer 192.168.1.20:4444`.
3. Both compare the **safety number** out-of-band (in person/another channel) and mark the peer **Verified**.
4. Chat, send voice messages, share files/folders, or start an audio/video call.

</details>

---

<details>
<summary><b><a id="android-app"></a>📱 Android app (dedicated APK)</b> — install, features, permissions, build</summary>

**No Python runtime and no Termux required on Android.** Download the latest APK from [GitHub Releases](../../releases/latest) or use [`SafeMessenger-Android.apk`](SafeMessenger-Android.apk).

### Install

```bash
# over USB / wireless adb (recommended)
adb install -r -g SafeMessenger-Android.apk
adb shell am start -n com.safemessenger.app/.MainActivity
```

Or copy `SafeMessenger-Android.apk` to the phone and allow "Install unknown apps" when prompted.

### Features

- **App id:** `com.safemessenger.app` · **minSdk 26** · **targetSdk 34** · tested on Android 16 (arm64-v8a)
- **Wire-compatible with `safe-mesenger.py`:** same hybrid X25519 + ML-KEM-768 handshake, Ed25519 identity/signatures, AES-256-GCM / sm-shake frames, and encrypted session protocol.
- **Native Java core + embedded GUI:** same premium SafeMessenger interface inside a local WebView served by the app's own Java HTTP/SSE server (`127.0.0.1:4455`).
- **Full messaging:** text chats, delivery/read receipts, typing indicators, offline queue, auto-reconnect dialer, unread counts, safety numbers, verify/block.
- **File & folder sharing:** resumable parallel transfers, SHA-256 verification, nested/empty folders, unique names (never overwrites), safe paths.
- **Voice messages:** record with the browser MediaRecorder inside the app, send, receive and play inline. Received media can be saved to public `Downloads/SafeMessenger/` with **Open / save file**.
- **Audio/video calls:** WebRTC signaling runs inside the encrypted session; calls are gated by the browser WebView media support.
- **Transports:** outgoing TCP, TLS, WS, WSS, HTTP long-poll; incoming raw TCP and WebSocket upgrade (`tcp://<ip>:4444` or `ws://<ip>:4444`).
- **Storage:** `Android/data/com.safemessenger.app/files/sm-home` (`identity.json`, `state.json`, `downloads/`, `Voice Messages/`).
- **Permissions:** microphone and camera are requested at first launch; WebView permission requests are granted for voice messages and calls.

### Known limits

- Local dictation (TinyASR) is not bundled in the Android APK yet (the GUI shows "Dictation module not installed").
- Incoming direct TLS listener is not enabled in this build (outgoing TLS/WSS works, and incoming TCP/WebSocket works).
- Call signaling is tested; actual WebRTC media depends on the Android WebView WebRTC stack.

### Build from source

```bash
cd android
./build.sh   # JDK 17+, Android SDK platform 36 + build-tools 36.0.0, BouncyCastle bcprov-jdk18on 1.81
```

See [`android/README.md`](android/README.md) for the full Android notes.

</details>


---

<details>
<summary><b><a id="features"></a>✨ 2. Features at a glance</b> — the full capability matrix</summary>

| Area | Capabilities |
|---|---|
| 🔐 **Encryption** | True end-to-end encryption with no server or third party. Hybrid post-quantum handshake: **X25519 + ML-KEM-768 (FIPS 203)** with transcript-bound **HKDF-SHA-512** session keys; **Ed25519** identities and signatures; **AES-256-GCM** (or a pure-stdlib SHAKE256 + HMAC-SHA256 AEAD fallback). |
| 🌐 **Transports** | **One port auto-detects everything**: raw TCP, direct TLS, HTTP/HTTPS WebSocket upgrade, HTTP/HTTPS long-polling, and the browser GUI/API. Outgoing addresses accept `tcp://`, `tls://`, `http://`, `https://`, `ws://`, `wss://`, `poll://`, `polls://`, `polltls://`, bare `host:port` (and tunnel base paths). **HTTPS/WSS is the primary secure transport profile.** |
| 👥 **Multi-peer** | Multiple peers/devices at the same time: the app dials/accepts many peers concurrently, each with its own encrypted session, chat history and transfer queue. Reconnects automatically with backoff and resumes work. |
| 📁 **Files & folders** | Any file type, any size, single or batch, recursive folders (folders in folders, hidden files/folders, empty directories, zero-byte files), Unicode names, multiple files/folders in one offer, mtime preservation, SHA-256 verification, never overwrites existing files, path-sandboxed. |
| ♻️ **Resume** | Resumable transfers: chunked parallel streams (`--jobs`, default 3), partial files stored under `<home>/partials/<bid>/`, byte-exact resume after drops/restarts. Connection loss is tolerated for `--grace` seconds (default 300 = 5 minutes) before pausing, and transfers remain resumable later. |
| 💬 **Messaging** | Text messages with delivery/read receipts, typing indicators, unread counts, offline queue, message history, searchable by peer, block/unblock, disconnect/reconnect, rename device. |
| 🎙️ **Voice** | Record in the browser GUI (MediaRecorder) or from the CLI via `mic.py`/audio file; auto-delivered without consent; saved in `Voice Messages/`; playable in the GUI; optional **offline local dictation** (`dictation.py`/`dictaion.py`) with `transcribe` in GUI or CLI. |
| 📞 **Calls** | WebRTC media peer-to-peer in the browser, with call invite/ring/accept/decline/hangup and SDP/ICE relayed **inside the encrypted session** (no signaling server). Gated on the optional `audio_or_video_calls.py` module; optional STUN/TURN configuration. |
| 🖥️ **Browser GUI** | Premium dark WhatsApp/Messenger-style GUI served by the same Python file: sidebar with device card/connect form/conversation list; chat pane with bubbles; attach files/folders; drag-and-drop; voice recording/playback/transcription; right-side security/transfer/connection/module cards; two-step consent modal; safety-number modal; rename modal; call overlay; live SSE updates. |
| ⌨️ **CLI** | Complete CLI shell for every operation (messages, files/folders, consent, transfers, voice, record, transcribe, calls, safety, verification, blocking, targets, rename). |
| 🧰 **Offline crypto** | Offline SHENC v2 encryption via `--encrypt/--decrypt`, fully compatible with `encrypt.sh` (SHENC002/SHENC003; decrypts old SHENC001 too). |
| 📱 **Android app** | Dedicated native APK with pure Java protocol core and embedded GUI — no Python runtime / Termux needed on phone. See [Android app](#android-app). |
| 🧩 **Optional modules** | Missing/broken `dictation.py`, `dictaion.py`, `mic.py`, `camera.py`, `audio_or_video_calls.py` never crash the app; status is shown by `features`, `status`, the GUI modules card, and `--setup-dictation`. |

</details>

---

<details>
<summary><b><a id="connections"></a>🌐 3. How connections work</b> — one port, every transport, auto-fallback</summary>

### One port for everything

`safe-mesenger.py` listens on one TCP port (default **4444**; `--port` or `SAFE_MESSENGER_PORT`). The first bytes of each connection decide the protocol:

| Incoming first bytes | Detected as | Used for |
|---|---|---|
| TLS ClientHello (`0x16`) | **TLS** (static self-signed cert) then content sniff | `tls://`, `https://`, `wss://`, `polls://`, `polltls://`, HTTPS GUI |
| `SMESGR1\n` | Raw encrypted app protocol | `tcp://`, bare `host:port` |
| `GET`/`POST`/`HEAD`... | HTTP/1.1 parser | GUI/API pages, WebSocket upgrade `/sm/ws`, long-poll `/sm/p/*` |

The port automatically serves **TCP + TLS + WebSocket (ws/wss) + HTTP/HTTPS long-poll + GUI/API** simultaneously. If the port is busy the app tries the next free port unless `--strict-port` is given; the actual port is printed and shown in `status`.

### Outgoing peer addresses

Enter addresses in the GUI **Connect** box, CLI `connect <address>`, `--peer` (repeatable), or they are saved automatically as targets:

| Address form | Attempt order |
|---|---|
| `host:port` / `host[:port]` | tries `tcp`, `tls`, `ws`, `poll` (plus `:443`/`:80` fallbacks) |
| `tcp://host[:port]` | raw TCP encrypted session |
| `tls://host[:port]` | direct TLS encrypted session |
| `http://host[:port][/base]` | WebSocket first, then HTTP long-poll fallback |
| `https://host[:port][/base]` | WSS first, then HTTPS long-poll fallback (**main focus**) |
| `ws://...` / `wss://...` | WebSocket (plain / TLS) |
| `poll://...` / `polls://...` / `polltls://...` | long-poll (plain / TLS) |
| `[ipv6]:port` or bare IPv6 | supported |

Failed attempts fall back to the next transport and remember the last working kind per target. Dialing retries automatically with backoff (1 s → 12 s max) until disabled/removed. A target is bound to the peer identity first seen; a different identity later at the same address is refused with a security alert. Simultaneous dials are resolved deterministically (one session kept).

### HTTPS / tunnels / reverse proxies

`https://host[:port][/base]` uses WSS (falling back to HTTPS long-poll) and is the recommended public path. `http://`/`https://` addresses with a base path are supported for forwarded/tunnel URLs. TLS uses a built-in self-signed certificate for transport compatibility only — **it is not the identity**. Every connection is separately authenticated end-to-end by the Ed25519 + hybrid KEM handshake, so a proxy or tunnel cannot read or impersonate peers. Browsers opening the HTTPS GUI will show a self-signed certificate warning; that is expected unless you front it with your own TLS proxy.

### 📡 Tailscale Funnel — stable HTTPS address

Need a stable `https://…ts.net` address for `file-share.py` even behind CGNAT? Use the full step-by-step guide:

- [`Tailscale_Connection.md`](Tailscale_Connection.md)
- [`Extra/Tailscale_Connection.md`](Extra/Tailscale_Connection.md) (identical mirror)

It covers Omarchy/Arch and other OS installs, `tailscale funnel --bg 4444`, reboot/Wi-Fi changes, troubleshooting, and the security warning about exposing the listener publicly.

</details>

---

<details>
<summary><b><a id="security"></a>🔐 4. Security & cryptography</b> — post-quantum handshake, TOFU, local data</summary>

### End-to-end identity and session encryption

- **Identity** (`<home>/identity.json`, mode 0600): Ed25519 signing key, X25519 key, ML-KEM-768 keypair, display name, random instance id. The fingerprint is `SHA-256("SM-ID-v1" || id_pub || x_pub || kem_ek)[:32 hex]`.
- **Handshake** (every connection): both sides generate fresh ephemeral X25519 and ephemeral ML-KEM-768 keys. Ephemeral X25519 ECDH and ML-KEM-768 encapsulation/decapsulation are combined with the full handshake transcript via HKDF-SHA-512 into independent send/receive 256-bit keys. Each side signs the transcript with its Ed25519 identity key and proves possession of the matching X25519/ML-KEM keys. The session picks the strongest common AEAD capability.
- **AEAD**: **AES-256-GCM** when `cryptography` is installed; otherwise pure Python **sm-shake** = per-frame key via HMAC-SHA256, SHAKE256 keystream, HMAC-SHA256 encrypt-then-MAC tag. Both use sequence-derived unique nonces and authenticated headers/sequence numbers; replays/reorders/tampering are rejected and close the session.
- **Post-quantum / future resistance**: breaking the session requires breaking both X25519 and ML-KEM-768; 256-bit symmetric keys protect the payload. ML-KEM-768 is implemented in pure Python following FIPS 203 (adapted from kyber-py); Ed25519/X25519 have pure-Python fallbacks too. No algorithm can promise against unknown future cryptanalysis or a compromised endpoint, but there is no classical-only single point of failure.
- **Safety number**: each peer pair gets a symmetric 12-group, 60-digit safety number derived from SHA-512 over both identity bundles. Compare it with your peer out-of-band and mark them **Verified** (GUI: shield/Verify; CLI: `safety <peer>`, `verify <peer>` / `unverify <peer>`).
- **Trust on first use (TOFU) and pinning**: peers are stored by fingerprint in SQLite. If a peer later presents a different identity bundle, the connection is refused and a security alert is shown. New identities using the name of an already-verified peer trigger a warn alert. Blocked peers are refused.
- **No server, no accounts, no cloud, no telemetry**: peers talk directly. Optional STUN/TURN relays only see encrypted WebRTC media (DTLS-SRTP) and only if you explicitly configure them.

### GUI/API token and local safety

- The browser GUI and its JSON API live under a random per-run capability URL: `/g/<token>/...` (token from `os.urandom(18)`). Requests with a wrong/missing token get 404. The token changes on every restart.
- `/api/*` accepts commands as powerful as the desktop app (send files, calls, rename, etc.). **Share only your peer address with other people, never your GUI URL/token.** Use `--no-gui` to disable the GUI/API entirely.
- Responses include strict security headers (no-store, nosniff, no-referrer, CSP). The GUI does not load any external script/font/resource.
- GUI over plain HTTP on a LAN exposes the token/API to that LAN. Prefer `http://127.0.0.1:<port>/g/<token>/` on the same machine, or open `https://<host>:<port>/g/<token>/` (accepting the self-signed certificate), or put it behind your own TLS reverse proxy/VPN. Browser microphone/camera (voice recording and WebRTC calls) require a **secure browser context**: `http://127.0.0.1`, `http://localhost`, or HTTPS.

### Local data at rest

- `state.db` (SQLite WAL) stores peers, targets, messages and transfer metadata. Message rows and transfer metadata are encrypted with a key derived from the local Ed25519 identity seed; this protects against casual inspection of the database, **not** against an attacker who can read `identity.json` or your OS account. `identity.json` holds raw private keys (mode 0600).
- Received files/folders and voice messages are saved as normal files in the download folder (`--dir`, default `<home>/downloads`) so other apps can use them. Use `--encrypt`/`encrypt.sh` if you want them encrypted at rest.
- Original files/folders you send are only read and copied (voice) — never modified, moved or deleted.

</details>

---

<details>
<summary><b><a id="files"></a>📁 5. File and folder sharing</b> — consent, sandboxing, resume, integrity</summary>

Rules enforced by both GUI and CLI:

1. **Explicit two-step consent for files/folders** — receiving a `file` or `folder` offer never saves anything automatically.
   - **GUI**: incoming offer modal → **Review & continue** → tick the confirmation checkbox → **Accept & save** (or Decline/Later). Without accepting, the sender waits; the offer stays pending in the right panel/queue.
   - **CLI**: `pending` lists offers; `accept <bid>` asks **twice** (first `y`/`yes`, then literally type `YES` to confirm); `decline <bid>` refuses.
   - **API**: `POST /api/decide` with `{"bid": ..., "accept": true|false}` (the GUI performs the two-step UI itself; API callers are trusted via the token).
2. **Text and voice messages do not need consent** — they are delivered and stored automatically (voice in `Voice Messages/`). Incoming calls ring and require accept/decline (or timeout).
3. **Never overwrite**: if `name.ext` exists, received content gets a unique name (`name (1).ext`, `name (2).ext`, ...). Existing files are never modified. For folders, the top-level folder also gets a unique name.
4. **Path sandbox**: relative paths are validated (`safe_relpath`) and joined with `_safe_join`; `..`, absolute paths, drive letters, NUL/control chars and escaped paths are rejected. Malicious/invalid offers are refused and reported as invalid, never written outside the download folder. Windows reserved names and bad characters are sanitized (`safe_component`).
5. **Everything supported**: any file type (audio, video, archives, documents, binaries, ...), any size (streamed in 512 KiB chunks, no whole-file memory load), single files, multiple files in one offer, recursive folders, hidden files/folders (Unix dotfiles and Windows hidden attributes are just entries), empty folders, nested empty folders, zero-byte files, Unicode names. Symlinks are never followed/sent. Limits: up to 250,000 entries and 200,000 directories per folder batch, up to 1,000 batch items in a sync message; requests larger than that are split across control frames.
6. **Integrity**: every file's SHA-256 is computed by the sender and verified by the receiver before finalizing; a completed transfer is only reported `done` after verification. Files are written to a partial then atomically moved into place. File mtimes are restored; directory mtimes preserved best effort. Empty directories are created explicitly (including top-level empty folders).
7. **Destination layout**:
   - single file → `<download_dir>/<unique basename>`
   - multi-file batch → each basename in `<download_dir>/` (uniquely named)
   - folder → `<download_dir>/<unique folder name>/<entry relative path>`
   - voice message → `<download_dir>/Voice Messages/<unique name>`
8. **Parallel, chunked, resumable**:
   - `--jobs N` (default 3) parallel data streams per transfer; separate threads for sessions, hashing/verification, HTTP, GUI events.
   - Partial data is persisted in `<home>/partials/<bid>/<tid>.part`.
   - If the connection drops, the app retries dialing/reconnecting. The transfer is not abandoned during `--grace` seconds (default **300 s**; adjust with `--grace SECONDS` / `SAFE_MESSENGER_GRACE`). On reconnect a sync exchange (`sync` / `sync_ack`) reports per-file byte offsets and resumes from the existing partial bytes. Even after grace expiry the transfer is marked `interrupted` and remaining partials stay until you cancel, so a later reconnect/sync can resume it.
   - Completed partial directories are cleaned up; originals stay unchanged no matter how many times you send them.
   - `cancel` (CLI `cancel <bid>`, GUI ×, `/api/cancel`) aborts an outgoing or incoming transfer and notifies the peer. The receiver cleans up partials.
9. **Offline behavior**: text messages are queued (`queued`) and delivered when the peer reconnects. File/folder offers created while offline wait (`waiting_peer`) and are offered on reconnect. Read receipts and typing indicators update live when connected.
10. **Staging/upload API**: the GUI uploads files by streaming raw bodies to `/api/stage_file?uid=&rel=&size=&mtime=` (any size, `Content-Length` required, chunked transfer-encoding not accepted), then calls `/api/stage_send` with `uid`, `kind` (`file`/`folder`), `name`, optional `note`/`empty_dirs`. This lets the browser send a folder tree without re-reading files into memory.

### CLI file examples

```text
sm> peers
sm> connect 192.168.1.20:4444
sm> use alice
sm> files ./report.pdf ./photos        # sends files + recursive folder
sm> pending                            # receiver sees incoming offers
sm> accept 3fa9c2d1                    # asks twice on receiver
sm> transfers
sm> cancel 3fa9c2d1
```

</details>

---

<details>
<summary><b><a id="voice"></a>🎙️ 6. Voice messages and dictation</b> — browser/CLI recording, offline TinyASR + Whisper + Vosk</summary>

### Sending and receiving voice

- **GUI**: click the microphone button in the composer. The browser records via MediaRecorder (with permission), shows recording UI (stop/cancel), and uploads to `/api/voice_upload?peer=&name=&mime=&duration=` (max 100 MiB). The received bubble plays audio inline, shows duration and a **Transcribe** button when dictation is available.
- **CLI**:
  - `voice <audio-file>` — send an existing audio file as a voice message.
  - `record [seconds]` — record locally with the optional `mic.py` module and send it; without seconds it records until stopped/Enter depending on backend.
  - `transcribe <message-id>` — run local dictation on a received or sent voice message and store the transcript.
- **API**: `POST /api/voice_path` with `{"peer": ..., "path": "/local/audio.wav", "duration": 3.5, "name": "note.wav"}` (server-side local file) or `POST /api/voice_upload?...` (raw body). `POST /api/transcribe` with `{"message_id": ...}`.
- Voice messages are **auto-accepted** (no consent prompt), saved in `<download_dir>/Voice Messages/`, and their sender copy is also stored in voice folder until sent. Maximum voice message: **100 MiB**; duration stored up to 24 h. Original file is copied, never moved/deleted. Text messages are up to 100,000 characters.

### Local dictation (`dictation.py` / `dictaion.py`)

Dictation is entirely local/offline (no cloud APIs). Backends are tried in this order:

| Order | Backend | How to enable |
|---|---|---|
| 1 | Custom command | env `SAFE_MESSENGER_DICTATION_CMD` / `DICTATION_CMD` / `SM_DICTATION_CMD`; template may use `{audio}` or `{path}`, otherwise audio path is appended. Example: `SAFE_MESSENGER_DICTATION_CMD='my-stt --model small {audio}'` |
| 2 | **TinyASR** | TelegramMessenger/TinyASR INT4 Zipformer models (~30–38 MiB/language pack, 75 languages) via the Rust C library (`ctypes`). Build once next to `safe-mesenger.py`: `git clone --depth 1 --filter=blob:none --sparse https://github.com/dkaraush/tinyasr.git tinyasr && cd tinyasr && git sparse-checkout set include src && cargo build --release --features c-api`, link the shared lib (Linux: `gcc -shared -Wl,--whole-archive target/release/libtinyasr.a -o target/release/libtinyasr.so -lpthread -ldl -lm`), and download a pack from [TelegramMessenger/TinyASR](https://huggingface.co/TelegramMessenger/TinyASR) `models/` (e.g. `en-ru-uk.tzf.gz`, plus `silero_vad.onnx.gz` and `tinypar.tpar.gz`) into `tinyasr/models/`. `TINYASR_LANGUAGE` picks the language (default `en`, then `bn`, then the model's first); `TINYASR_MODEL_PATH`, `TINYASR_LIB_PATH`, `TINYASR_DIR`, `TINYASR_BEAM` (default 4), `TINYASR_THREADS` also available. Audio is decoded to 16 kHz mono float32 (stdlib WAV fast path, else ffmpeg) and streamed in 5 s chunks with bounded RAM; the model loads once per process. Verified: JFK sample transcribed correctly in ~0.1–0.3 s; WAV/MP3/WebM/stereo-44.1 kHz all work |
| 3 | `faster-whisper` | `pip install faster-whisper` (CTranslate2 Whisper, CPU/GPU). `WHISPER_MODEL` default `base`, `WHISPER_DEVICE` default `auto`, `WHISPER_COMPUTE_TYPE` default `int8`, `WHISPER_LANGUAGE` optional |
| 4 | `openai-whisper` | `pip install openai-whisper` (`WHISPER_MODEL`, `WHISPER_LANGUAGE`) |
| 5 | whisper.cpp CLI | install `whisper-cli` or `whisper-cpp`, set `WHISPER_MODEL_PATH=/path/ggml-base.bin` (or directory) and optional `WHISPER_CPP_BIN` |
| 6 | `whisper` CLI | install openai-whisper CLI on PATH |
| 7 | Vosk | `pip install vosk` and set `VOSK_MODEL_PATH=/path/to/model` (must contain `conf/model.conf`) |

`DICTATION_TIMEOUT` (default 900 s) limits each transcription. Module contract: `VERSION`, `backend()`, `available()` (dict/bool/tuple), `status()`, `transcribe(path)` → `str` or `{"text", "backend", "error", ...}`, `setup_instructions()`. The app stores `meta.transcript` and `meta.transcript_backend`; failures raise/report cleanly and never crash. `--setup-dictation` prints detected statuses and setup hints. `dictaion.py` is an alias that re-exports `dictation.py` if you prefer that spelling.

</details>

---

<details>
<summary><b><a id="calls"></a>📞 7. Audio / video calls</b> — WebRTC media, encrypted signaling, optional STUN/TURN</summary>

Calls are **WebRTC peer-to-peer** media, but all call control (invite, ring, accept, decline, hangup, SDP offers/answers, ICE candidates) travels inside the existing E2E-encrypted session — there is no signaling server. The optional `audio_or_video_calls.py` module enables and configures calls; without it loaded/available, invites/accept are refused cleanly while all other features keep working.

- **GUI**: call buttons in the chat header (audio/video) or incoming call overlay with **Accept** / **Hang up**. During a call: mute microphone, toggle camera, hang up. Remote/local video and audio elements are built in; browsers capture media with `getUserMedia` (needs localhost or HTTPS).
- **CLI**: `call [audio|video] [peer]`, `answer`, `decline-call`, `hangup`, `callstatus`. CLI handles signaling; actual media rendering is in the browser GUI (open the printed GUI URL in a browser on each side for media).
- **Lifecycle**: invite → `ringing` → callee accept → `active` → hangup; decline ends both sides; busy peers reject a second incoming call; missed rings time out via the watchdog.
- **Ring timeout**: `SAFE_MESSENGER_RING_TIMEOUT` seconds, clamped 10–300, default 60.
- **ICE / STUN / TURN** (optional; **default is no third-party servers**, so direct/LAN media works without leaking IPs to anyone):
  - `SAFE_MESSENGER_ICE_SERVERS` = JSON list, e.g.
    `[{"urls":"stun:stun.example.org:3478"},{"urls":["turn:turn.example.org:3478?transport=udp"],"username":"u","credential":"p"}]`
    (also accepts `{"ice_servers":[...]}` or a list of URL strings). Only `stun:`, `stuns:`, `turn:`, `turns:` URLs are accepted.
  - Or `SAFE_MESSENGER_ICE_FILE=/path/servers.json`, or an `ice_servers.json` file next to the module.
- **Module controls**: `SAFE_MESSENGER_CALL_AUDIO=0` / `SAFE_MESSENGER_CALL_VIDEO=0` disable audio/video calls. `call_config()` returns `{ice_servers, audio, video, ring_timeout, ...}`; `on_event(event, state)` and `recent_events(limit)` provide a small audit trail.
- Media is encrypted by WebRTC (DTLS-SRTP) between browsers. If peers are behind NAT and you add TURN, the TURN server relays encrypted packets only.

</details>

---

<details>
<summary><b><a id="modules"></a>🧩 8. Optional companion modules</b> — search order, loader safety, contracts</summary>

### Search order and loader behavior

For each slot the loader searches these directories in order (first match wins):

1. `SAFE_MESSENGER_MODULES` (os.pathsep-separated list of dirs/files)
2. `--modules-dir DIR` (repeatable)
3. `<home>/modules`
4. the directory containing `safe-mesenger.py` (`SCRIPT_DIR`)
5. the current working directory

File names per slot:

| Slot | File names (first found) | Purpose |
|---|---|---|
| `dictation` | `dictation.py`, `dictaion.py` | transcribe voice messages |
| `mic` | `mic.py` | record audio locally for CLI `record` |
| `camera` | `camera.py` | local camera snapshot helper |
| `calls` | `audio_or_video_calls.py`, `audio_video_calls.py`, `audio or video calls.py`, `calls.py` | call gating/ICE config/events |

The loader never lets a module break the app: import errors, `sys.exit`, exceptions in `available()`, etc. are caught and reported as `status=error`/`loaded=false`/`available=false` with a reason. Status values: `ready`, `unavailable`, `missing`, `error`. Recognized metadata: `VERSION` (or `__version__`/`version`), `BACKEND`/`backend`/`ENGINE`/`engine` (value or callable), `available()` (bool, dict, or `(bool, reason)` tuple). `features`/GUI modules card/`--setup-dictation` show path, backend, status and reason.

### Module contracts

- **dictation.py / dictaion.py**: `VERSION`, `available()`, `status()`, `backend()`, `transcribe(path) -> str | {text, backend, error?}`, `setup_instructions()`. See [Voice and dictation](#voice).
- **mic.py**: `VERSION`, `available()`, `status()`, `backend()`, `devices()`, `record(path, seconds=None) -> {path, duration, backend, size}`. Backends in order:
  1. custom command `SAFE_MESSENGER_RECORD_CMD` / `SM_RECORD_CMD` / `SAFE_MESSENGER_MIC_CMD` with `{path}` and `{seconds}` placeholders (path appended if `{path}` missing; if no `{path}` and seconds omitted, `{seconds}` becomes empty);
  2. `arecord` (ALSA) when a capture device is present;
  3. `ffmpeg` capturing pulse/alsa on Linux or avfoundation on macOS.
  Env: `SAFE_MESSENGER_MIC_DEVICE` (default `default`), `SAFE_MESSENGER_MIC_FORMAT` (`pulse|alsa|avfoundation`). Failures remove the output and raise `RuntimeError`; empty files are rejected. Maximum requested duration is validated (0 < seconds ≤ 900).
- **camera.py**: `VERSION`, `available()`, `status()`, `backend()`, `devices()`, `capture(path=None) -> {path, backend, size, device}`. Backends:
  1. custom command `SAFE_MESSENGER_CAMERA_CMD` / `SM_CAMERA_CMD` with `{path}` and `{device}` placeholders (path appended if `{path}` missing);
  2. `ffmpeg` (v4l2 / avfoundation);
  3. `fswebcam`; 4. `imagesnap`.
  Env: `SAFE_MESSENGER_CAMERA_DEVICE` (default first `/dev/video*` on Linux), `SAFE_MESSENGER_CAMERA_CMD`. If `path` is omitted a temp file is created and returned in the result.
- **audio_or_video_calls.py**: `VERSION`, `BACKEND="webrtc-signaling"`, `available()`, `status()`, `call_config()`, `ice_servers()`, `on_event(event, state)` (non-raising audit hook), `recent_events(limit)`. See [Audio/video calls](#calls).

The built-in modules shipped in this directory implement all of the above and were tested with custom-command fixtures and failure cases. `python3 safe-mesenger.py --setup-dictation` is the quickest way to see what is detected on a machine (it also shows the searched directories).

</details>

---

<details>
<summary><b><a id="gui"></a>🖥️ 9. Browser GUI guide</b> — layout, interactions, and the complete HTTP API</summary>

Open the printed URL `http://127.0.0.1:<port>/g/<token>/` (auto-opened unless `--no-open`, `--cli` or `--no-gui`). The page is a single self-contained WhatsApp/Messenger-style dark UI; all data arrives over live SSE (`/g/<token>/events`) with automatic resync if events overflow.

- **Left sidebar**
  - **Brand/status dot** — live connection indicator.
  - **This device card** — avatar initials, name, fingerprint; pencil button opens **Rename this device**.
  - **Addresses button** (network icon) — shows this device's shareable peer addresses (`ip:port`, copyable).
  - **Connect box** — paste peer address (works with `host:port`, `tcp://`, `tls://`, `http(s)://`, `ws(s)://`, tunnel URLs) and click **Connect**.
  - **Conversations** — peers sorted by recent activity with online dot, unread badge, verified/blocked tags, last-message preview and time. Click a peer to switch chat; conversation state is independent per peer, so you can talk/share with many peers simultaneously.
- **Chat pane**
  - **Header** — peer avatar/name/status, verified chip, safety/verify shield button, audio call and video call buttons, connections panel toggle.
  - **Empty state** — quick 3-step guide, your shareable addresses with copy buttons, feature chips.
  - **Messages** — WhatsApp-style bubbles: text, file/folder cards with progress bar, percentage, size, saved location, and **Cancel** on active transfers; incoming file/folder offers show Accept/Decline/Review actions; consent is always two steps with a checkbox. Voice bubbles have play/pause, duration, progress, **Transcribe** (when dictation module ready) and show stored transcripts. Delivery ticks: clock (queued/sending), check (sent), double check (delivered), blue/read. Clicking relevant control can copy/verify; blocked peers show a banner.
  - **Typing indicator** appears live when the peer is typing.
  - **Composer** — attach **files** (multi-select), attach a **folder** (recursive), drag-and-drop files/folders anywhere on the chat pane, type a message, click **Send** (Enter sends, Shift+Enter newline), click **microphone** to record a voice message (stop/cancel bar while recording; upload progress bar shown; requires microphone permission and secure context).
- **Right panel — Security & Connections** (toggle from header, close button; responsive layout):
  - **Safety number card** — 12-group safety number, verified/unverified chip, alert banner for name/identity warnings, **Verify… / View / unverify**, **Block / Unblock**, **Disconnect** when online, full fingerprint. The modal shows the same number and toggles verification.
  - **Active transfers card** — incoming/outgoing offers and transfers with state, progress bar, saved location, and cancel ×.
  - **Connections card** — saved peer targets with online/dialing/retry/error status, enable/disable toggle, remove button.
  - **This device card** — shareable addresses, copy GUI link, fingerprint, downloads path, secure-context tip.
  - **Optional modules card** — dictation/microphone/camera/calls loaded/available/backend status with refresh button.
- **Call overlay** — full-screen call stage with remote video, local self preview, remote audio, peer avatar/name/state, **Accept** (incoming), **Mute**, **Camera**, **Hang up/decline**. Toasts notify incoming messages, offers, call events, errors.
- **Media playback** — voice messages are streamed via `GET /g/<token>/media/<fid>` with HTTP Range support (seeking) and HEAD.

### HTTP API summary (behind `/g/<token>/`)

All JSON POST endpoints require `Content-Type: application/json` except raw streaming uploads. Errors return JSON `{"error": ...}` with 4xx/5xx.

| Method & path | Purpose |
|---|---|
| `GET /` | GUI page |
| `GET /events` | SSE stream (`snapshot`, `peers`, `message`, `message_update`, `transfer`, `call`, `call_signal`, `typing`, `read`, `toast`, ...) |
| `GET /media/<fid>` | stream saved voice/media file (Range/HEAD) |
| `GET /api/state` | full snapshot (self, peers, targets, transfers, features, active call...) |
| `GET /api/features` | optional module and calls config |
| `GET /api/history?peer=&limit=&before=` | message history |
| `POST /api/send_text` | `{peer, text}` |
| `POST /api/send_files` | `{peer, paths:[...], note?}` |
| `POST /api/decide` | `{bid, accept:true|false}` |
| `POST /api/cancel` | `{bid}` |
| `POST /api/connect` | `{target, enabled?}` |
| `POST /api/target_remove` | `{target}` |
| `POST /api/disconnect` | `{peer}` |
| `POST /api/mark_read` | `{peer}` |
| `POST /api/typing` | `{peer, on}` |
| `POST /api/verify` | `{peer, verified:true|false}` |
| `POST /api/peer_action` | `{peer, action: "block"|"unblock"|"unverify"}` |
| `POST /api/rename` | `{name}` |
| `POST /api/transcribe` | `{message_id}` |
| `POST /api/voice_path` | `{peer, path, duration?, name?, mime?}` |
| `POST /api/call` | `{peer, action: "invite"|"accept"|"decline"|"hangup"|"sdp"|"ice", call_id?, video?, sdp?/candidate?}` |
| `POST /api/stage_mkdir` | `{uid, rel?}` (create dirs inside staging) |
| `POST /api/stage_send` | `{uid, kind, name, note?, empty_dirs?}` (send staged batch) |
| `POST /api/stage_abort` | `{uid}` (delete unused staging dir) |
| `POST /api/stage_file?uid=&rel=&size=&mtime=` | raw body upload to staging (Content-Length required) |
| `POST /api/voice_upload?peer=&name=&mime=&duration=` | raw body voice upload (Content-Length required) |

`--no-gui` disables the GUI and all API/SSE/media routes (404).

</details>

---

<details>
<summary><b><a id="cli"></a>⌨️ 10. CLI reference</b> — all options, every shell command, walkthrough</summary>

### Command-line options (`python3 safe-mesenger.py --help`)

```text
usage: safe-mesenger.py [options]

  -h, --help                  show help and CLI shell command list
  --version                   show version (safe-mesenger.py 1.0.0)
  --port N                    listen port (default 4444; env SAFE_MESSENGER_PORT)
  --home DIR                  data home (identity, state.db, partials, staging,
                              cert; default .safe-menger next to the script or
                              env SAFE_MESSENGER_HOME)
  --dir DIR                   download/save folder (default <home>/downloads)
  --name NAME                 this device's display name (stored in identity)
  --peer ADDRESS              peer address to dial; repeatable
  --grace SECONDS             reconnect grace before pausing transfers
                              (default 300 = 5 minutes; env SAFE_MESSENGER_GRACE)
  --jobs N                    parallel streams per transfer (default 3;
                              env SAFE_MESSENGER_JOBS)
  --cli                       interactive terminal UI; GUI server still runs
                              (not auto-opened) unless --no-gui
  --no-open, --no-browser     do not open the browser automatically
  --no-gui                    disable browser GUI/API server (implies --cli)
  --strict-port               fail instead of trying port+1..port+24 when busy
  --verbose                   verbose diagnostic logging
  --modules-dir DIR           extra directory for optional modules (repeatable)
  --self-test                 run crypto/handshake/SHENC/path/module self-tests
  --setup-dictation           show module status, searched dirs, setup hints
  --encrypt PATH [PATH ...]   in-place SHENC v2 encryption, then exit
  --decrypt PATH [PATH ...]   in-place SHENC v2 decryption, then exit
  --password-env VAR          env var holding SHENC password
                              (default SAFE_MESSENGER_PASSWORD)
  --password-stdin            read SHENC password from first line of stdin
  --shenc-iterations N        PBKDF2 iterations for --encrypt (default 2000000
                              = SHENC002/SHA-512; other values = SHENC003/SHA-256)
```

Notes:

- `--encrypt` and `--decrypt` are mutually exclusive and exit after finishing.
- `--cli` prints the full command list with `help` inside the shell; `--no-gui` is the same shell with no GUI server.
- `--peer ADDRESS` adds the target enabled/persisted at startup, equivalent to `connect <address>`.
- Without a password and non-interactive stdin, SHENC requires `SAFE_MESSENGER_PASSWORD` or `--password-stdin` (interactive TTY asks twice for encrypt and once for decrypt).

<details>
<summary><b>🧭 Interactive CLI shell commands</b> — click to expand the full command table</summary>

```text
help | ?                       show command help
status                         device, addresses, GUI URL, modules, active chat
features | modules             optional module / feature availability
peers                          list peers (fingerprint, online, unread, verified)
targets                        list saved peer addresses / dialers
connect <address>              add and dial a peer address
target enable|disable|remove <address>
disconnect <peer>              close current connection to a peer
use <peer> | chat <peer>       select active chat (name, fingerprint or prefix)
rename <newname>               rename this device
send <text>                    send text to active chat
send @<peer> <text>            send text to a specific peer
files <path> [path...]         send files/folders to active chat
files @<peer> <path> [...]     send files/folders to a specific peer
voice <audio-file>             send an audio file as a voice message
record [seconds]               record + send a voice message using mic.py
transcribe <message-id>        local dictation for a received/sent voice message
history [peer] [limit]         show recent messages (default active, 30)
pending | offers               list pending incoming offers
accept <bid>                   accept incoming file/folder offer (asks twice)
decline <bid>                  decline incoming offer
cancel <bid>                   cancel active transfer (incoming or outgoing)
transfers                      show active transfers and progress
safety [peer]                  show safety number / verification state
verify <peer> | unverify <peer>
block <peer> | unblock <peer>
call [audio|video] [peer]      invite a peer to an E2E-signalled WebRTC call
answer                         accept an incoming call
decline-call | hangup          decline incoming / end active call
callstatus                     show current call state
quit | exit                    stop SafeMessenger
```

`<peer>` can be a peer name, full fingerprint, unique name/fingerprint prefix, or full fingerprint. `@peer` works with any command that takes text/paths. Batch IDs can be shortened to a unique prefix (as shown by `pending`/`offers`). Relative paths resolve from the current working directory; quote paths with spaces. `Ctrl+C` interrupts the prompt / stops the app.

</details>

### CLI walkthrough

```text
$ python3 safe-mesenger.py --cli --name Alice --peer 192.168.1.20:4444

sm> peers
sm> connect 192.168.1.20:4444
sm> safety bob
sm> verify bob
sm> use bob
sm> send hello Bob — this is end-to-end encrypted
sm> files ./demo.zip ./project-folder
sm> transfers
sm> voice ./note.wav
sm> history 10
sm> pending
sm> accept 8a2f19c0
sm> quit
```

</details>

---

<details>
<summary><b><a id="shenc"></a>🔒 11. Offline encryption (SHENC v2)</b> — compatible with `encrypt.sh`</summary>

`safe-mesenger.py` can also encrypt/decrypt files and folders **in place** using the same SHENC format as `encrypt.sh` v2:

```bash
# Encrypt a folder (password from env)
SAFE_MESSENGER_PASSWORD='your passphrase' python3 safe-mesenger.py --encrypt ./secret-folder

# Decrypt it
SAFE_MESSENGER_PASSWORD='your passphrase' python3 safe-mesenger.py --decrypt ./secret-folder

# Password on stdin, custom iteration count
printf '%s\n' 'your passphrase' | python3 safe-mesenger.py --encrypt file.bin --password-stdin --shenc-iterations 2000000
```

- Default `--shenc-iterations 2000000` produces **SHENC002** (PBKDF2-HMAC-SHA512 2,000,000 iterations + AES-256-CBC + HMAC-SHA256 tag); any other allowed value (100,000–50,000,000) produces **SHENC003** (PBKDF2-HMAC-SHA256). Decryption auto-detects SHENC001/002/003, verifies the trailing 64-hex HMAC before touching the file, and rejects tampered/wrong-password files with the file left unchanged. Atomic temp-file replace is used.
- Files are encrypted in place **without a backup** — keep your password safe. Do not encrypt `safe-mesenger.py` itself; it is skipped for safety. Symlinks are never followed/skipped. Folder traversal skips symlinks, hardlinks and special files; use `encrypt.sh` for identical CLI behavior.
- Interoperability is verified both ways: `encrypt.sh` ciphertext decrypts with safe-mesenger (`--decrypt`, `shenc_decrypt_bytes`, `shenc_decrypt_stream`), and safe-mesenger ciphertext decrypts with `encrypt.sh --decrypt`. `--encrypt`/`--decrypt` are independent of the messenger and work even with `--no-gui`.

</details>

---

<details>
<summary><b><a id="env"></a>⚙️ 12. Environment variables</b> — full reference table</summary>

| Variable | Used by | Meaning |
|---|---|---|
| `SAFE_MESSENGER_HOME` | app | Data home (default `<script dir>/.safe-menger`) |
| `SAFE_MESSENGER_PORT` | app | Listen port (default 4444) |
| `SAFE_MESSENGER_GRACE` | app | Reconnect grace seconds (default 300) |
| `SAFE_MESSENGER_JOBS` | app | Parallel streams per transfer (default 3) |
| `SAFE_MESSENGER_MODULES` | loader | Extra module search dirs (`os.pathsep`-separated) |
| `SAFE_MESSENGER_PASSWORD` | SHENC CLI | Default password env for `--encrypt`/`--decrypt` |
| `SAFE_MESSENGER_DICTATION_CMD`, `DICTATION_CMD`, `SM_DICTATION_CMD` | dictation | Custom transcription command template (`{audio}`/`{path}`) |
| `TINYASR_MODEL_PATH`, `TINYASR_LIB_PATH`, `TINYASR_DIR` | dictation (TinyASR) | Model pack file/dir, `libtinyasr` shared library, or tinyasr checkout root (defaults: `tinyasr/models/`, `tinyasr/target/release/libtinyasr.so`) |
| `TINYASR_LANGUAGE` | dictation (TinyASR) | Language code in the model pack, e.g. `en`, `bn`, `ru` (default: `en` if present, else `bn`, else first) |
| `TINYASR_BEAM`, `TINYASR_THREADS` | dictation (TinyASR) | Beam width (default 4; 1 = greedy) and inference threads (default `min(4, CPUs)`) |
| `WHISPER_MODEL` | dictation | Model name (default `base`) |
| `WHISPER_DEVICE` | dictation | faster-whisper device (`auto`/`cpu`/`cuda`) |
| `WHISPER_COMPUTE_TYPE` | dictation | faster-whisper compute (`int8` default) |
| `WHISPER_LANGUAGE` | dictation | Optional language code |
| `WHISPER_MODEL_PATH`, `WHISPER_CPP_BIN` | dictation | whisper.cpp model/binary |
| `VOSK_MODEL_PATH` | dictation | Vosk model directory |
| `DICTATION_TIMEOUT` | dictation | Timeout seconds (default 900) |
| `SAFE_MESSENGER_RECORD_CMD`, `SM_RECORD_CMD`, `SAFE_MESSENGER_MIC_CMD` | mic | Custom recorder template (`{path}`, `{seconds}`) |
| `SAFE_MESSENGER_MIC_DEVICE`, `SAFE_MESSENGER_MIC_FORMAT` | mic | Capture device/format |
| `SAFE_MESSENGER_CAMERA_CMD`, `SM_CAMERA_CMD` | camera | Custom capture template (`{path}`, `{device}`) |
| `SAFE_MESSENGER_CAMERA_DEVICE` | camera | Camera device (default first `/dev/video*`) |
| `SAFE_MESSENGER_ICE_SERVERS` | calls | JSON ICE server list/object/URL list |
| `SAFE_MESSENGER_ICE_FILE` | calls | Path to JSON ICE list (default `ice_servers.json` beside module) |
| `SAFE_MESSENGER_RING_TIMEOUT` | calls | Ring timeout 10–300 s (default 60) |
| `SAFE_MESSENGER_CALL_AUDIO`, `SAFE_MESSENGER_CALL_VIDEO` | calls | Set `0`/`false` to disable audio/video invites |

</details>

---

<details>
<summary><b><a id="limits"></a>📏 13. Limits and defaults</b> — performance and safety bounds</summary>

| Setting | Default / limit |
|---|---|
| Listen port | 4444 (`--port`, tries next ports if busy unless `--strict-port`) |
| Reconnect grace | 300 s (`--grace`); dial backoff 1 s → 12 s |
| Parallel transfer streams | 3 (`--jobs`, clamped 1..64) |
| Data chunk size | 512 KiB frames; socket buffer 4 MiB; queue 12 MiB |
| Text message | max 100,000 characters |
| Voice message | max 100 MiB; duration stored max 24 h |
| Folder batch | max 250,000 entries, 200,000 directories, 1,000 batch items per sync |
| Name length | 120 chars display names; paths safely truncated/sanitized |
| Ring timeout | 10–300 s (default 60); clamps any configured value |
| GUI event queue | 1,500 events then `resync` snapshot |
| HTTP API JSON body | max 8 MiB (streaming uploads bypass this) |
| SHENC iterations | 100,000–50,000,000; default 2,000,000 (SHENC002) |
| Module command timeouts | dictation 900 s default; recorder capped at 900 s request |

</details>

---

<details>
<summary><b><a id="troubleshooting"></a>🛠️ 14. Troubleshooting</b> — common symptoms and fixes</summary>

- **Port busy / can't connect** — the app tries port+1..port+24 by default and prints the actual port; use `--strict-port` to fail instead. Check firewall allows the port (TCP). On a LAN use the printed `ip:port`; across the Internet use a tunnel/port-forward/VPN or an `https://` reverse-proxy base path. All peers need a reachable address; incoming NAT requires forwarding or relay.
- **Peer never comes online** — confirm the peer address format (bare `ip:port` tries TCP/TLS/ws/poll in order; `https://host:port` uses WSS/HTTPS poll), check both apps are running on the same version (`--version`), and read the target's "last error" in the GUI Connections card or `targets`.
- **Voice record / calls unavailable in browser** — browser media APIs (`getUserMedia`, `MediaRecorder`, `RTCPeerConnection`) require a secure context: open `http://127.0.0.1:<port>/g/<token>/` or `http://localhost:...` on the same machine, or `https://<host>:<port>/g/<token>/` (accept the self-signed certificate), or serve through your own HTTPS reverse proxy. On LAN plain `http://<ip>:...` browsers block microphone and camera by design. Grant permission when prompted.
- **Calls missing/disabled** — check `features`/`--setup-dictation`; calls need `audio_or_video_calls.py` loaded and available on this device, a browser GUI for media, and `SAFE_MESSENGER_CALL_AUDIO/VIDEO` not set to `0`. STUN/TURN is not required on a LAN; for NAT traversal behind different networks configure `SAFE_MESSENGER_ICE_SERVERS` or `ice_servers.json`. Don't add public STUN/TURN unless you accept that the server learns your public IP.
- **Dictation says unavailable** — install a local backend (e.g. `pip install faster-whisper`) or set `SAFE_MESSENGER_DICTATION_CMD`; run `python3 safe-mesenger.py --setup-dictation` to see searched dirs, backend, reason and setup hints. Voice messages still send/receive/play without dictation.
- **Mic / camera module unavailable** — install `arecord`/`ffmpeg` and plug in a capture device, or set `SAFE_MESSENGER_MIC_DEVICE` / `SAFE_MESSENGER_CAMERA_DEVICE`, or use the custom command template env vars (useful for testing or nonstandard devices). Missing modules never stop messaging/file sharing/voice sending of existing files (GUI recording uses the browser, not `mic.py`).
- **Module loaded as error** — run with `--verbose` or `--setup-dictation`; the reason (import error, exception in `available()`, etc.) is shown. Fix/remove the module; the app keeps running. `dictaion.py` requires `dictation.py` beside it.
- **File offer is waiting / nothing saved** — that is by design: files and folders require explicit double confirmation on the receiver (`accept` twice or GUI checkbox + Accept & save). Voice/text messages arrive automatically. Use `pending`/right panel to find waiting offers; `decline`/`cancel` to dismiss.
- **Transfer interrupted** — keep both apps running and reconnect before/after `--grace`; partials remain under `<home>/partials/<bid>/` and resume from the saved offsets when the peer returns. You can raise `--grace` or cancel the transfer manually. Completed files are SHA-256 verified; corrupted partials are never finalized.
- **SHENC wrong password / tampered** — files are left unchanged; verify the password and `--password-env`/`--password-stdin`. `encrypt.sh` requires an interactive terminal; safe-mesenger's CLI can run non-interactively. In-place encryption has no backup — back up important data first.
- **GUI URL/token lost** — restart the app and use the newly printed URL. The token is random per run. Never share the GUI token with peers; they need only your peer address. Use `--no-gui` to disable the web UI/API completely.
- **Python version / optional cryptography** — Python 3.6+ syntax is used throughout. Without `cryptography`, pure-Python primitives (X25519, Ed25519, ML-KEM-768, AES fallback replaced by sm-shake AEAD) are slower but fully compatible; installing `cryptography` enables hardware-accelerated AES-GCM and faster key operations. Run `--self-test` after changing the environment.
- **Windows / phone notes** — paths/names are sanitized for Windows reserved names and invalid chars; use `--home` and `--dir` in writable locations on Android/iOS; background execution may be restricted by the OS, so keep the app/terminal in foreground for transfers.

</details>

---

<details>
<summary><b><a id="verification"></a>✅ 15. Verification checklist (for developers)</b> — tests and invariants</summary>

```bash
python3 -m py_compile safe-mesenger.py dictation.py dictaion.py mic.py camera.py audio_or_video_calls.py
python3 safe-mesenger.py --version
python3 safe-mesenger.py --help
python3 safe-mesenger.py --self-test          # 8/8 checks
python3 safe-mesenger.py --setup-dictation
node --check <embedded GUI JS>                # GUI JavaScript syntax check
python3 .research/test_core.py                # core messaging/transfers/GUI/API
python3 .research/test_extra.py               # transports/resume/CLI/calls/modules/API
python3 .research/test_shenc.py               # encrypt.sh + SHENC interop (pty)
```

The app is deliberately conservative: every transfer is authenticated, verified with SHA-256, resumable, consent-gated, path-sandboxed and non-overwriting; every optional feature degrades gracefully when a companion module or browser capability is missing.

</details>

---

<div align="center"> 
<sub>Built for privacy-first communication — no server, no account, no cloud, no telemetry.</sub>
</div>
