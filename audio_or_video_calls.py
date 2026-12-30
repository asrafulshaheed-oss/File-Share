"""Audio/video call companion module for safe-mesenger.py.

Optional: safe-mesenger.py never requires this file, but call invitations are
gated on it.  Keeping calls in this optional module lets you disable calling
by removing the file, or configure ICE servers without editing the main app.

What this module does
---------------------
It enables end-to-end encrypted call signaling (invite/accept/decline/hangup
and SDP/ICE exchange) through safe-mesenger's encrypted session.  The actual
microphone/camera media is captured and rendered by the browser GUI using
WebRTC (DTLS-SRTP, peer-to-peer).  No third-party server is contacted unless
you explicitly configure STUN/TURN servers below.

Contract used by safe-mesenger.py
---------------------------------
    VERSION            str
    BACKEND            str
    available()        -> dict {available, status, backend, version, reason}
    status()           -> dict with details
    call_config()      -> dict {ice_servers, audio, video, ring_timeout, ...}
    on_event(ev, st)   -> optional hook called on call state changes

ICE configuration (optional; default is no servers = direct/LAN media)
-----------------------------------------------------------------------
* Environment: SAFE_MESSENGER_ICE_SERVERS='[{"urls": "stun:host:port"}]'
  (also accepts {"ice_servers": [...]} or a plain list of URL strings)
* Or a JSON file: SAFE_MESSENGER_ICE_FILE, or ice_servers.json next to this
  module.  Example:
      [
        {"urls": ["stun:stun.example.org:3478"]},
        {"urls": ["turn:turn.example.org:3478?transport=udp"],
         "username": "user", "credential": "secret"}
      ]
Do not add public STUN/TURN servers unless you accept that they learn your
public IP address; peers still exchange only encrypted media (DTLS-SRTP).

Other environment:
  SAFE_MESSENGER_RING_TIMEOUT  seconds a call rings before giving up (default 60)
  SAFE_MESSENGER_CALL_AUDIO    "0"/"false" to disable audio calls
  SAFE_MESSENGER_CALL_VIDEO    "0"/"false" to disable video calls
"""

import json
import os
import threading
import time
from collections import deque

VERSION = "1.0"
BACKEND = "webrtc-signaling"
_MAX_EVENTS = 64
_lock = threading.Lock()
_events = deque(maxlen=_MAX_EVENTS)
_last_error = ""


def _env_bool(name, default=True):
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off")


def _normalise_ice(data):
    """Validate/normalise ICE server entries for the browser's RTCPeerConnection."""
    global _last_error
    if isinstance(data, dict):
        data = data.get("ice_servers", data.get("iceServers"))
    if data is None:
        return []
    if not isinstance(data, list):
        _last_error = "ICE config must be a JSON list of server objects"
        return []
    out = []
    for item in data:
        if isinstance(item, str):
            s = item.strip()
            if s:
                out.append({"urls": s})
            continue
        if not isinstance(item, dict):
            _last_error = "ignoring non-object ICE server entry"
            continue
        urls = item.get("urls", item.get("url"))
        if isinstance(urls, str):
            urls = [urls]
        if not isinstance(urls, list) or not urls:
            continue
        clean_urls = []
        for u in urls:
            if isinstance(u, str) and (u.startswith("stun:") or u.startswith("stuns:")
                                       or u.startswith("turn:") or u.startswith("turns:")):
                clean_urls.append(u.strip())
        if not clean_urls:
            _last_error = "ignoring ICE server without stun:/turn: urls"
            continue
        entry = {"urls": clean_urls if len(clean_urls) > 1 else clean_urls[0]}
        if item.get("username") is not None:
            entry["username"] = str(item.get("username"))
        if item.get("credential") is not None:
            entry["credential"] = str(item.get("credential"))
        out.append(entry)
    return out


def _ice_file_path():
    raw = (os.environ.get("SAFE_MESSENGER_ICE_FILE") or "").strip()
    if raw:
        return os.path.abspath(os.path.expanduser(raw))
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "ice_servers.json")


def ice_servers():
    global _last_error
    raw = (os.environ.get("SAFE_MESSENGER_ICE_SERVERS") or "").strip()
    if raw:
        try:
            data = json.loads(raw)
        except Exception as e:
            _last_error = "SAFE_MESSENGER_ICE_SERVERS is not valid JSON: %s" % e
            return []
        return _normalise_ice(data)
    path = _ice_file_path()
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
        except Exception as e:
            _last_error = "ICE file %s could not be read: %s" % (path, e)
            return []
        return _normalise_ice(data)
    return []


def _ring_timeout():
    try:
        val = float(os.environ.get("SAFE_MESSENGER_RING_TIMEOUT", "60"))
    except Exception:
        val = 60.0
    return max(10.0, min(val, 300.0))


def call_config():
    """Configuration consumed by the app and the browser GUI."""
    servers = ice_servers()
    return {
        "ice_servers": servers,
        "audio": _env_bool("SAFE_MESSENGER_CALL_AUDIO", True),
        "video": _env_bool("SAFE_MESSENGER_CALL_VIDEO", True),
        "ring_timeout": _ring_timeout(),
        "media": "browser-webrtc",
        "signaling": "e2e",
        "version": VERSION,
    }


def available():
    return {
        "available": True,
        "status": "ready",
        "backend": BACKEND,
        "version": VERSION,
        "reason": "WebRTC call signaling ready (media is peer-to-peer in the browser GUI)",
    }


def status():
    cfg = call_config()
    info = available()
    info["ice_server_count"] = len(cfg["ice_servers"])
    info["ice_servers_configured"] = bool(cfg["ice_servers"])
    info["audio"] = cfg["audio"]
    info["video"] = cfg["video"]
    info["ring_timeout"] = cfg["ring_timeout"]
    info["last_error"] = _last_error
    return info


def on_event(event, state):
    """Lightweight, non-blocking audit hook (never raises)."""
    try:
        st = None
        if isinstance(state, dict):
            st = {k: state.get(k) for k in ("call_id", "peer", "direction", "state", "video", "reason")}
        with _lock:
            _events.append({"event": str(event or ""), "state": st, "ts": time.time()})
    except Exception:
        pass


def recent_events(limit=20):
    try:
        n = max(1, min(int(limit or 20), _MAX_EVENTS))
    except Exception:
        n = 20
    with _lock:
        return list(_events)[-n:]
