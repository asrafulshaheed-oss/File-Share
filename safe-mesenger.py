#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
safe-mesenger.py - private, end-to-end encrypted messenger + file/folder sharer
==============================================================================
One Python file. Zero required dependencies (optional `cryptography` speeds up
AES; pure-Python post-quantum crypto works everywhere). Cross-platform:
Windows, macOS, Linux, Android (Termux), iOS (a-Shell / Pythonista).

Run it:
    python safe-mesenger.py                 # starts GUI in your default browser
    python safe-mesenger.py --cli           # terminal only (no browser opened)
    python safe-mesenger.py --help          # all options and CLI commands

Highlights
----------
* End-to-end encryption with hybrid post-quantum key exchange:
  X25519 + ML-KEM-768 (FIPS 203), Ed25519 identities, AES-256-GCM (or a
  pure-stdlib SHAKE256+HMAC-SHA256 AEAD when `cryptography` is absent).
  No server, no accounts, no third party can read anything you send.
* Multiple devices/peers connected at the same time. One port auto-detects
  raw TCP, direct TLS, HTTP/HTTPS WebSocket, HTTP/HTTPS long-polling and
  serves the local browser GUI.
* Messages, voice messages (optional dictation), audio/video calls (WebRTC,
  signalled inside the encrypted channel), and resumable sharing of any type
  or size of files and folders (hidden files/folders, empty folders, nested
  trees included).
* File-sharing rules: nothing is saved without your explicit double-checked
  acceptance; existing files are never overwritten; paths can never escape
  the download folder. Text and voice messages do not need acceptance.
* Reconnects automatically. An interrupted transfer resumes where it stopped
  and is never abandoned before 5 minutes without a connection (adjustable
  with --grace), unless you cancel it. Every byte is authenticated and every
  completed file is verified with SHA-256.
* Premium WhatsApp/Messenger-style GUI served from the same Python file.

Optional companion modules (same folder or SAFE_MESSENGER_MODULES path):
    mic.py, camera.py, dictation.py (alias dictaion.py),
    audio_or_video_calls.py
If any of them is missing, safe-mesenger.py keeps running with all other
features available. See README2.md for the full guide.
"""

import argparse
import base64
import concurrent.futures
import errno
import getpass
import glob
import hashlib
import hmac
import http.client as http_client
import json
import mimetypes
import os
import platform
import queue
import random
import re
import select
import shutil
import socket
import sqlite3
import ssl
import stat
import struct
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
import webbrowser
import zipfile
import zlib
from collections import deque

try:
    import ipaddress
except Exception:  # pragma: no cover
    ipaddress = None

# Optional C-accelerated primitives (never required).
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CryptoAESGCM
    from cryptography.hazmat.primitives.ciphers import Cipher as _CryptoCipher, algorithms as _CryptoAlgorithms, modes as _CryptoModes
    from cryptography.hazmat.primitives.asymmetric import x25519 as _CryptoX25519
    from cryptography.hazmat.primitives.asymmetric import ed25519 as _CryptoEd25519
    from cryptography.hazmat.primitives import serialization as _CryptoSerialization
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
    _HAVE_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover
    _CryptoAESGCM = None
    _CryptoCipher = _CryptoAlgorithms = _CryptoModes = None
    _CryptoX25519 = _CryptoEd25519 = None
    _CryptoSerialization = None
    _CryptoInvalidSignature = Exception
    _HAVE_CRYPTOGRAPHY = False

try:
    threading.stack_size(512 * 1024)  # keep many lightweight threads on phones
except (ValueError, RuntimeError):
    pass

# ===========================================================================
# Constants & configuration
# ===========================================================================
APP_NAME = "SafeMessenger"
APP_VERSION = "1.0.0"
PROTO_VERSION = 1
PROTO_APP = "safe-mesenger"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__ if "__file__" in globals() else sys.argv[0]))

DEFAULT_PORT = 4444
DEFAULT_GRACE = 300.0            # seconds without a connection before giving up
DEFAULT_STREAMS = 3              # parallel file streams per peer
HASH_WORKERS = min(8, max(2, (os.cpu_count() or 2)))
CHUNK = 512 * 1024               # plaintext bytes per DATA frame
MAX_CHUNK = 1024 * 1024
RECV_SIZE = 1024 * 1024
SOCK_BUF = 4 * 1024 * 1024
MAX_PLAIN_FRAME = 24 * 1024 * 1024
MAX_HTTP_BODY = 8 * 1024 * 1024
MAX_TEXT = 100000
MAX_NAME = 120
MAX_ENTRIES = 250000
MAX_DIRS = 200000
MAX_BATCH = 1000
MAX_VOICE_BYTES = 100 * 1024 * 1024
MAX_HANDSHAKE_FRAME = 262144
GROUP_WAIT = 1.2                 # wait for the rest of a multi-item offer (s)
PROGRESS_EVERY = 0.25
EVENT_PROGRESS_EVERY = 0.35
DATA_QUEUE_MAX = 12 * 1024 * 1024
CTRL_QUEUE_MAX = 8000
PING_INTERVAL = 3.0
DEAD_AFTER = 14.0
POLL_PING_INTERVAL = 10.0
POLL_DEAD_AFTER = 45.0
POLL_WAIT = 15.0
POLL_BATCH = 2 * 1024 * 1024
POLL_GIVE_UP = 30.0
CONNECT_TIMEOUT = 8.0
HANDSHAKE_TIMEOUT = 15.0
HTTP_IDLE = 60.0
HTTP_SSE_PING = 12.0
RETRY_MIN = 1.0
RETRY_MAX = 12.0
WS_MAX_FRAME = 1024 * 1024
KEEPALIVE_IDLE, KEEPALIVE_INTVL, KEEPALIVE_CNT = 20, 5, 3
MAX_EVENT_QUEUE = 1500

APP_MAGIC = b"SMESGR1\n"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
F_CTRL, F_DATA, F_PING = 1, 2, 3
FRAME_HDR = struct.Struct(">QI")     # seq, ciphertext length
DATA_HDR = struct.Struct(">IQ")      # transfer id, byte offset
HDR = struct.Struct(">BI")           # legacy helper (type + length)

_AEAD_ORDER = ["aesgcm", "sm-shake"] if _HAVE_CRYPTOGRAPHY else ["sm-shake"]
ACCEPTED_AEAD = set(_AEAD_ORDER)

TUNNEL_HEADERS = {
    "User-Agent": "safe-mesenger/1",
    "X-Pinggy-No-Screen": "1",
    "ngrok-skip-browser-warning": "1",
    "Cache-Control": "no-cache",
}
POLL_MARK = "X-SafeMessenger"
POLL_VALUE = "1"

IS_WINDOWS = os.name == "nt"
IS_MAC = sys.platform == "darwin"
IS_IOS = sys.platform == "ios" or platform.machine().startswith(("iPhone", "iPad", "iPod"))

# Built-in self-signed certificate used ONLY to let two copies speak direct
# TLS on a LAN / for tunnel compatibility. It is not an identity: every
# connection is separately authenticated end-to-end by Ed25519 + hybrid KEM.
_TLS_CERT = """-----BEGIN CERTIFICATE-----
MIIDNzCCAh+gAwIBAgIUAeA6SNShoQx/dNNRe93vuufF4DMwDQYJKoZIhvcNAQEL
BQAwFjEUMBIGA1UEAwwLY21vbi1zZW5kZXIwIBcNMjYxMDIxMTk0OTM3WhgPMjEy
NjA5MjcxOTQ5MzdaMBYxFDASBgNVBAMMC2Ntb24tc2VuZGVyMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEApIxbuJpV9TJxfccLXMhnlu23XIuYKfK0l+xN
CbFip2yYpWJjoTUU2cYSE0mBy+cLK7J8KqvNLZMbubo2l9JojGH5HtltWCLcTghH
XAMeu5o5C7LmYiyCSiUR3m2/4YOIQUc2YWRw7rmRw8rYc21P4i1v4H91xUhObFqL
im9uJQvcZlnV8g816qBYMmZt7U+jl9/hdhV7AcJTg6EitD6d34WP4IzjFmIdqBre
h+MhOeUnq9OXhzrCJJbMJEPHFWNG/wJLTTZKEfUSiiEJP24s9EsaLf5+IitgX/ni
llwGEgxnAfjUl56TnHbBNYZ/w7qp8DIyScbE5obcaahCh3BmRwIDAQABo3sweTAd
BgNVHQ4EFgQUmtaLkXOnoyUUk4Xh4bgByxoiWqEwHwYDVR0jBBgwFoAUmtaLkXOn
oyUUk4Xh4bgByxoiWqEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAqQw
FgYDVR0RBA8wDYILY21vbi1zZW5kZXIwDQYJKoZIhvcNAQELBQADggEBAF/4peGm
YRR7LQ9qJCZW2SZHKF5QJsrhNEpnmwosJUKarEqC5tUyJFM/wMeve+JgWiaMrTle
tBrAR49b7FNbQtUBZJdqAWaTeTVjZvkssMUpENaSTpLt7G6YmRXJ3OzkjteCZcQx
lYluQSbjc8SQo06zUYARbTQliMh+6B3Tq+tgZJ19NRirEfotyoATLNFpoIpwhFuI
VZsD3SJHCbf2P7gVEN5u1CfpYDT2owQTQxs4ELyBiZar54piVqPaOZYT26lnlPkq
xjCEGQUSr/7xPy92uCsdBqakIHLPb4nfAbt53iCOmxq+moXa5zNhEcDmyZTXlP73
To5MF7KGcoHCp9M=
-----END CERTIFICATE-----"""
_TLS_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCkjFu4mlX1MnF9
xwtcyGeW7bdci5gp8rSX7E0JsWKnbJilYmOhNRTZxhITSYHL5wsrsnwqq80tkxu5
ujaX0miMYfke2W1YItxOCEdcAx67mjkLsuZiLIJKJRHebb/hg4hBRzZhZHDuuZHD
ythzbU/iLW/gf3XFSE5sWouKb24lC9xmWdXyDzXqoFgyZm3tT6OX3+F2FXsBwlOD
oSK0Pp3fhY/gjOMWYh2oGt6H4yE55Ser05eHOsIklswkQ8cVY0b/AktNNkoR9RKK
IQk/biz0Sxot/n4iK2Bf+eKWXAYSDGcB+NSXnpOcdsE1hn/DuqnwMjJJxsTmhtxp
qEKHcGZHAgMBAAECggEAALive5hhoW4+hSNRmhne1RCRvzwgHKmjFQ9vfwgMu1iE
is/ASWf8LBWW5V1rI5kNuXv82LW2yT5d3sCW61omzzFsGtsv2YpoQNypw24tZ6Z+
HYkD7ZDtuU7UTI9an1h+SRr7fWMoA5lDWa0Sqd7kJ2+05TJp3RrmDR+QgQ41WMA6
FZ1hdN+1QlZ1pJKpO8+8k4Jru2oEZUvG4Nc64nq4aBibVunbEPz1r7SZoXDAViT8
r0TnJP/aBAAEg/V7lO6fFpwBLsyG2SNqEkshaA9nrqAF/Pm+bugw8XezPMeznPds
3jZlB2VM1LkAcZIcQPATZFSAlQrmcBELKIYxni3tEQKBgQDlMDzei1fvGJNptzwF
NLI/N6WK98NzB356K6mNMHkr+inMMBZl9USRHioXZDgATQx+EAcDXaIGWOHA9Fft
Uszju5HWA5Y0ySkJy4uRvaOe1334xSKi5V6i8eLQPvvKS5dEyk271NturMbs+1qG
MYeqWKgY9WdU4kH++TwOh1+XxQKBgQC3zET+5WGgeASiIJyfigPNlfwNlR1WZjag
Xc9wWouid8Jt/c052mj51IZ0iq20BmVJwGYMOx9A+gHM12v2fqjIS2ADH7Zf1CU9
RiAg6jNSsF4bLINJusIuloArdDzWzKj0zgFNz4lT1uOnK2xHoolshTiBre3b2fcm
4dqN82eamwKBgQDD1xlcTROh0o08m3+lLydVD7bcbeTMaU3xFVg3toEETCrlOP4a
t5+UpYLwJAoab7xKCGYFwT/PTqnx2Jk9yTAdNU1j5AK5Ll9r6EtmCPdEpv0U01dK
fNcGQ809h2Res4MaHAiahUPQacE+BXaQDsjPjhxt310h0oj0WIKyI4lSxQKBgQCv
YbPUpnzp6pxBOG07ry7B1gSV0VwVPaOSkvGGfGARv8U/v5c9RTQ2cJ18R3hI+HFe
VsEJmsDP98AP/t9+bo4P0hzj3jbgaka+mVO/FLu0g6bIt0jv6c2xNttGm7wSG2h9
cLW90fNwlPTWZ5EDKg2IB/dLhvQZfXthFtK98S1DUQKBgEdkixQIFMvfQ/7JLgN8
4syHME+8xH5B3DEpDPU1cKPW/2n70D2dPWQG2pelUDyyGhb3x72lwx0OHBGsTdoR
tAChgZmt/zrSxC/Si9hS5DQSlH2k5zKieQ4X5AqzK1DwmziJShv50GD7TQ/KLWlS
zP3pNXne29C+KThc0CXc5mW0
-----END PRIVATE KEY-----"""

_WIN_RESERVED = set(["CON", "PRN", "AUX", "NUL"] + ["COM%d" % i for i in range(1, 10)]
                    + ["LPT%d" % i for i in range(1, 10)])
_BAD_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


# ===========================================================================
# Small helpers
# ===========================================================================
def say(text=""):
    """Thread-safe-ish console output (works for both CLI and logs)."""
    try:
        sys.stdout.write(str(text) + "\n")
        sys.stdout.flush()
    except Exception:
        pass


def human(n):
    n = float(max(0, n))
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1024.0 or unit == "PB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.2f %s" % (n, unit))
        n /= 1024.0
    return "%d B" % n


def fmt_eta(sec):
    try:
        if sec is None or sec < 0 or sec > 360000:
            return "--:--"
        sec = int(sec)
        h, rem = divmod(sec, 3600)
        m, s = divmod(rem, 60)
        return ("%d:%02d:%02d" % (h, m, s)) if h else ("%02d:%02d" % (m, s))
    except Exception:
        return "--:--"


def short(name, width=24):
    name = str(name)
    return name if len(name) <= width else name[:max(0, width - 3)] + "..."


class Meter(object):
    """Sliding-window rate meter."""
    def __init__(self):
        self.lock = threading.Lock()
        self.samples = deque()
        self.total = 0

    def add(self, value):
        with self.lock:
            now = time.monotonic()
            self.samples.append((now, value))
            self.total = value
            cutoff = now - 3.0
            while len(self.samples) > 2 and self.samples[0][0] < cutoff:
                self.samples.popleft()

    def rate(self):
        with self.lock:
            if not self.samples:
                return 0.0
            now = time.monotonic()
            cutoff = now - 3.0
            while len(self.samples) > 2 and self.samples[0][0] < cutoff:
                self.samples.popleft()
            if len(self.samples) < 2:
                return 0.0
            t0, v0 = self.samples[0]
            t1, v1 = self.samples[-1]
            dt = t1 - t0
            return max(0.0, (v1 - v0) / dt) if dt > 0.05 else 0.0

    def reset(self):
        with self.lock:
            self.samples.clear()


def safe_component(part):
    part = _BAD_CHARS.sub("_", str(part)).strip().rstrip(". ")
    if part in ("", ".", ".."):
        part = "_"
    if part.split(".")[0].upper() in _WIN_RESERVED:
        part = "_" + part
    if len(part) > 180:
        base, dot, ext = part.rpartition(".")
        if dot and len(ext) <= 16:
            part = base[:180 - len(ext) - 4] + "." + ext
        else:
            part = part[:180]
    return part


def safe_relpath(rel):
    """Convert a peer-provided relative path into a safe local relative path,
    or raise ValueError. Never allows absolute paths, drive letters, .. or NUL."""
    if not isinstance(rel, str):
        raise ValueError("bad path")
    if "\x00" in rel:
        raise ValueError("bad path")
    rel = rel.replace("\\", "/")
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        raise ValueError("absolute path not allowed")
    out = []
    for part in rel.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            raise ValueError("path traversal not allowed")
        out.append(safe_component(part))
    if not out:
        raise ValueError("empty path")
    if len("/".join(out)) > 1024:
        raise ValueError("path too long")
    return "/".join(out)


def lp(path):
    """Long-path helper for Windows without breaking POSIX paths."""
    if IS_WINDOWS and len(path) >= 240 and not path.startswith("\\\\?\\"):
        try:
            return "\\\\?\\" + os.path.abspath(path)
        except Exception:
            return path
    return path


def unique_path(folder, name):
    """Pick a non-existing path in folder; never overwrite anything."""
    name = safe_component(name)
    candidate = os.path.join(folder, name)
    if not os.path.exists(lp(candidate)):
        return candidate
    root, ext = os.path.splitext(name)
    if len(root) > 150:
        root = root[:150]
    i = 1
    while True:
        candidate = os.path.join(folder, "%s (%d)%s" % (root, i, ext))
        if not os.path.exists(lp(candidate)):
            return candidate
        i += 1


def disk_free(path):
    try:
        return shutil.disk_usage(path).free
    except Exception:
        return 1 << 60


def lan_ips():
    ips = []
    for target in ("8.8.8.8", "1.1.1.1"):
        s = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((target, 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
        except OSError:
            pass
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    return ips[:4]


def is_private_host(host):
    h = str(host).lower()
    if h in ("localhost",) or h.endswith(".local") or h.endswith(".lan") or h.endswith(".home.arpa"):
        return True
    if ipaddress is not None:
        try:
            ip = ipaddress.ip_address(h)
            return bool(ip.is_private or ip.is_loopback or ip.is_link_local)
        except Exception:
            return False
    return h.startswith("192.168.") or h.startswith("10.") or h.startswith("127.") or h.startswith("172.")


def clean_hostname():
    try:
        name = (socket.gethostname() or "").split(".")[0]
        name = re.sub(r"[^\w .-]", "", name).strip()[:40]
        return name or "device"
    except Exception:
        return "device"


def guess_mime(name):
    try:
        mime, _ = mimetypes.guess_type(name)
        return mime or "application/octet-stream"
    except Exception:
        return "application/octet-stream"


def b64e(data):
    return base64.b64encode(bytes(data)).decode("ascii")


def b64d(text, limit=None):
    if not isinstance(text, str):
        raise ValueError("bad base64")
    data = base64.b64decode(text.encode("ascii"), validate=True)
    if limit is not None and len(data) > limit:
        raise ValueError("field too large")
    return data


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def norm_spaces(text):
    return re.sub(r"\s+", " ", str(text)).strip()


# ===========================================================================
# Cryptography
# ===========================================================================
# --- HKDF -----------------------------------------------------------------
def hkdf_extract(salt, ikm, hashmod=hashlib.sha512):
    if not salt:
        salt = b"\x00" * hashmod().digest_size
    return hmac.new(salt, ikm, hashmod).digest()


def hkdf_expand(prk, info, length, hashmod=hashlib.sha512):
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashmod).digest()
        out += t
        counter += 1
    return bytes(out[:length])


# --- X25519 (RFC 7748) ------------------------------------------------------
_X_P = 2 ** 255 - 19
_X_A24 = 121665


def x25519_pure(scalar, u_bytes):
    if len(scalar) != 32 or len(u_bytes) != 32:
        raise ValueError("X25519 keys must be 32 bytes")
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    kk = int.from_bytes(k, "little")
    x1 = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    P = _X_P
    for t in range(254, -1, -1):
        kt = (kk >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        A = (x2 + z2) % P
        AA = (A * A) % P
        B = (x2 - z2) % P
        BB = (B * B) % P
        E = (AA - BB) % P
        C = (x3 + z3) % P
        D = (x3 - z3) % P
        DA = (D * A) % P
        CB = (C * B) % P
        x3 = pow(DA + CB, 2, P)
        z3 = (x1 * pow(DA - CB, 2, P)) % P
        x2 = (AA * BB) % P
        z2 = (E * (AA + _X_A24 * E)) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return ((x2 * pow(z2, P - 2, P)) % P).to_bytes(32, "little")


def x25519_public(priv):
    return x25519_pure(priv, (9).to_bytes(32, "little"))


def x25519_shared(priv, peer_pub):
    return x25519_pure(priv, peer_pub)


# --- Ed25519 (RFC 8032) -----------------------------------------------------
_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y):
    q = _ED_Q
    xx = ((y * y - 1) * pow((_ED_D * y * y + 1) % q, q - 2, q)) % q
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = (x * _ED_I) % q
    if (x * x - xx) % q != 0:
        raise ValueError("point not on curve")
    if x & 1:
        x = q - x
    return x


_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX % _ED_Q, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_Q)
_ED_ID = (0, 1, 1, 0)


def _ed_add(P, Q):
    q = _ED_Q
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = ((Y1 - X1) * (Y2 - X2)) % q
    B = ((Y1 + X1) * (Y2 + X2)) % q
    C = (T1 * 2 * _ED_D * T2) % q
    D = (Z1 * 2 * Z2) % q
    E = (B - A) % q
    F = (D - C) % q
    G = (D + C) % q
    H = (B + A) % q
    return ((E * F) % q, (G * H) % q, (F * G) % q, (E * H) % q)


def _ed_scalarmult(P, e):
    Q = _ED_ID
    R = P
    while e > 0:
        if e & 1:
            Q = _ed_add(Q, R)
        R = _ed_add(R, R)
        e >>= 1
    return Q


def _ed_encode(P):
    q = _ED_Q
    X, Y, Z, _T = P
    zi = pow(Z, q - 2, q)
    x = (X * zi) % q
    y = (Y * zi) % q
    out = bytearray(y.to_bytes(32, "little"))
    out[31] |= (x & 1) << 7
    return bytes(out)


def _ed_decode(s):
    q = _ED_Q
    if len(s) != 32:
        raise ValueError("bad point")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= q:
        raise ValueError("bad point")
    sign = (s[31] >> 7) & 1
    x = _ed_xrecover(y)
    if (x & 1) != sign:
        x = q - x
    if x == 0 and sign:
        raise ValueError("bad point")
    return (x, y, 1, (x * y) % q)


def _ed_clamp_scalar(h):
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def ed25519_public_pure(seed):
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _ed_clamp_scalar(h)
    return _ed_encode(_ed_scalarmult(_ED_B, a))


def ed25519_sign_pure(seed, msg):
    h = hashlib.sha512(seed).digest()
    a = _ed_clamp_scalar(h)
    prefix = h[32:]
    pub = _ed_encode(_ed_scalarmult(_ED_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    R = _ed_encode(_ed_scalarmult(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _ED_L
    S = (r + k * a) % _ED_L
    return R + S.to_bytes(32, "little")


def ed25519_verify_pure(pub, msg, sig):
    try:
        if len(pub) != 32 or len(sig) != 64:
            return False
        S = int.from_bytes(sig[32:], "little")
        if S >= _ED_L:
            return False
        A = _ed_decode(pub)
        R = _ed_decode(sig[:32])
        k = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _ED_L
        lhs = _ed_scalarmult(_ED_B, S)
        rhs = _ed_add(R, _ed_scalarmult(A, k))
        # projective equality
        X1, Y1, Z1, _ = lhs
        X2, Y2, Z2, _ = rhs
        q = _ED_Q
        if (Z1 * Z2) % q == 0:
            return False
        return (X1 * Z2 - X2 * Z1) % q == 0 and (Y1 * Z2 - Y2 * Z1) % q == 0
    except Exception:
        return False


# Optional C acceleration wrappers (pure-Python fallbacks stay fully tested)
def x25519_keypair(priv=None):
    priv = priv or os.urandom(32)
    return priv, x25519_public(priv)


def x25519_shared_fast(priv, peer_pub):
    if _HAVE_CRYPTOGRAPHY and _CryptoX25519 is not None:
        try:
            k = _CryptoX25519.X25519PrivateKey.from_private_bytes(priv)
            p = _CryptoX25519.X25519PublicKey.from_public_bytes(peer_pub)
            return k.exchange(p)
        except Exception:
            pass
    return x25519_shared(priv, peer_pub)


def ed25519_public(seed):
    if _HAVE_CRYPTOGRAPHY and _CryptoEd25519 is not None:
        try:
            k = _CryptoEd25519.Ed25519PrivateKey.from_private_bytes(seed)
            return k.public_key().public_bytes(_CryptoSerialization.Encoding.Raw,
                                               _CryptoSerialization.PublicFormat.Raw)
        except Exception:
            pass
    return ed25519_public_pure(seed)


def ed25519_sign(seed, msg):
    if _HAVE_CRYPTOGRAPHY and _CryptoEd25519 is not None:
        try:
            k = _CryptoEd25519.Ed25519PrivateKey.from_private_bytes(seed)
            return k.sign(msg)
        except Exception:
            pass
    return ed25519_sign_pure(seed, msg)


def ed25519_verify(pub, msg, sig):
    if _HAVE_CRYPTOGRAPHY and _CryptoEd25519 is not None:
        try:
            k = _CryptoEd25519.Ed25519PublicKey.from_public_bytes(pub)
            k.verify(sig, msg)
            return True
        except _CryptoInvalidSignature:
            return False
        except Exception:
            pass
    return ed25519_verify_pure(pub, msg, sig)


# --- AEAD -------------------------------------------------------------------
def _xor_buf(a, b):
    n = len(a)
    if n == 0:
        return b""
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(n, "little")


class AEAD(object):
    """Authenticated encryption with 12-byte nonce and arbitrary AAD.

    * aesgcm    : AES-256-GCM via `cryptography` (hardware accelerated).
    * sm-shake  : pure-stdlib encrypt-then-MAC construction:
                  frame_key = HMAC-SHA256(key, label||nonce)
                  keystream = SHAKE256(label||frame_key||nonce)
                  tag       = HMAC-SHA256(frame_key, label||nonce||aad||ciphertext)
    Both use a fresh, never-repeated nonce per key (sequence-based).
    """

    def __init__(self, kind, key):
        if kind not in ("aesgcm", "sm-shake"):
            raise ValueError("unknown AEAD")
        if len(key) != 32:
            raise ValueError("AEAD key must be 32 bytes")
        self.kind = kind
        self.key = bytes(key)
        self._gcm = None
        if kind == "aesgcm":
            if not _HAVE_CRYPTOGRAPHY:
                raise ValueError("aesgcm unavailable")
            self._gcm = _CryptoAESGCM(self.key)

    def encrypt(self, nonce, plaintext, aad=b""):
        if len(nonce) != 12:
            raise ValueError("nonce must be 12 bytes")
        plaintext = bytes(plaintext)
        aad = bytes(aad)
        if self.kind == "aesgcm":
            return self._gcm.encrypt(nonce, plaintext, aad)
        fk = hmac.new(self.key, b"SM-AEAD-1-key" + nonce, hashlib.sha256).digest()
        ks = hashlib.shake_256(b"SM-AEAD-1-stream" + fk + nonce).digest(len(plaintext))
        ct = _xor_buf(plaintext, ks)
        tag = hmac.new(fk, b"SM-AEAD-1-tag" + nonce + aad + ct, hashlib.sha256).digest()
        return ct + tag

    def decrypt(self, nonce, ciphertext, aad=b""):
        if len(nonce) != 12:
            raise ValueError("nonce must be 12 bytes")
        ciphertext = bytes(ciphertext)
        aad = bytes(aad)
        if self.kind == "aesgcm":
            try:
                return self._gcm.decrypt(nonce, ciphertext, aad)
            except Exception as e:
                if e.__class__.__name__ == "InvalidTag" or "tag" in str(e).lower():
                    raise ValueError("authentication failed") from e
                raise
        if len(ciphertext) < 32:
            raise ValueError("bad ciphertext")
        ct, tag = ciphertext[:-32], ciphertext[-32:]
        fk = hmac.new(self.key, b"SM-AEAD-1-key" + nonce, hashlib.sha256).digest()
        want = hmac.new(fk, b"SM-AEAD-1-tag" + nonce + aad + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(want, tag):
            raise ValueError("authentication failed")
        ks = hashlib.shake_256(b"SM-AEAD-1-stream" + fk + nonce).digest(len(ct))
        return _xor_buf(ct, ks)


def choose_aead(peer_list):
    peer = set(peer_list or [])
    for kind in _AEAD_ORDER:
        if kind in peer:
            return kind
    raise ValueError("no common AEAD")


# --- Local storage encryption (encrypt message rows at rest) ----------------
def _store_key_from_identity(ed_seed):
    return hkdf_expand(hkdf_extract(b"SM-STORE-SALT-v1", ed_seed, hashlib.sha256),
                       b"SM-STORE-KEY-v1", 32, hashlib.sha256)


def encrypt_blob(key, data, aad=b"SM-STORE-1"):
    kind = _AEAD_ORDER[0]
    nonce = os.urandom(12)
    ct = AEAD(kind, key).encrypt(nonce, data, aad)
    code = b"G" if kind == "aesgcm" else b"S"
    return code + nonce + ct


def decrypt_blob(key, blob, aad=b"SM-STORE-1"):
    blob = bytes(blob)
    if len(blob) < 13:
        raise ValueError("bad blob")
    code, nonce, ct = blob[:1], blob[1:13], blob[13:]
    if code == b"G":
        return AEAD("aesgcm", key).decrypt(nonce, ct, aad)
    if code == b"S":
        return AEAD("sm-shake", key).decrypt(nonce, ct, aad)
    raise ValueError("bad blob")


# --- Pure-Python AES-256-CBC (for SHENC offline encryption compatibility) ----
_AES_SBOX = bytes([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
])
_AES_INV_SBOX = bytearray(256)
for _i, _v in enumerate(_AES_SBOX):
    _AES_INV_SBOX[_v] = _i
_AES_INV_SBOX = bytes(_AES_INV_SBOX)
_AES_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _aes_xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11b
    return a & 0xff


def _aes_gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _aes_xtime(a)
        b >>= 1
    return r


def _aes256_key_schedule(key):
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    nk = 8
    nr = 14
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [_AES_SBOX[b] for b in temp]
            temp[0] ^= _AES_RCON[i // nk]
        elif i % nk == 4:
            temp = [_AES_SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return w


def _aes_add_round_key(s, w, rnd):
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= w[4 * rnd + c][r]


def _aes256_encrypt_block(block, w):
    s = list(block)
    _aes_add_round_key(s, w, 0)
    for rnd in range(1, 15):
        for i in range(16):
            s[i] = _AES_SBOX[s[i]]
        # ShiftRows (column-major layout)
        s = [s[0], s[5], s[10], s[15],
             s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7],
             s[12], s[1], s[6], s[11]]
        if rnd != 14:
            ns = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                t = a0 ^ a1 ^ a2 ^ a3
                ns[4 * c + 0] = a0 ^ t ^ _aes_xtime(a0 ^ a1)
                ns[4 * c + 1] = a1 ^ t ^ _aes_xtime(a1 ^ a2)
                ns[4 * c + 2] = a2 ^ t ^ _aes_xtime(a2 ^ a3)
                ns[4 * c + 3] = a3 ^ t ^ _aes_xtime(a3 ^ a0)
            s = ns
        _aes_add_round_key(s, w, rnd)
    return bytes(s)


def _aes256_decrypt_block(block, w):
    s = list(block)
    _aes_add_round_key(s, w, 14)
    for rnd in range(13, -1, -1):
        # InvShiftRows
        s = [s[0], s[13], s[10], s[7],
             s[4], s[1], s[14], s[11],
             s[8], s[5], s[2], s[15],
             s[12], s[9], s[6], s[3]]
        for i in range(16):
            s[i] = _AES_INV_SBOX[s[i]]
        _aes_add_round_key(s, w, rnd)
        if rnd != 0:
            ns = [0] * 16
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                ns[4 * c + 0] = _aes_gmul(a0, 14) ^ _aes_gmul(a1, 11) ^ _aes_gmul(a2, 13) ^ _aes_gmul(a3, 9)
                ns[4 * c + 1] = _aes_gmul(a0, 9) ^ _aes_gmul(a1, 14) ^ _aes_gmul(a2, 11) ^ _aes_gmul(a3, 13)
                ns[4 * c + 2] = _aes_gmul(a0, 13) ^ _aes_gmul(a1, 9) ^ _aes_gmul(a2, 14) ^ _aes_gmul(a3, 11)
                ns[4 * c + 3] = _aes_gmul(a0, 11) ^ _aes_gmul(a1, 13) ^ _aes_gmul(a2, 9) ^ _aes_gmul(a3, 14)
            s = ns
    return bytes(s)


def aes256_cbc_encrypt_pure(key, iv, data):
    if len(iv) != 16:
        raise ValueError("bad IV")
    w = _aes256_key_schedule(key)
    pad = 16 - (len(data) % 16)
    data = data + bytes([pad]) * pad
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        c = _aes256_encrypt_block(blk, w)
        out += c
        prev = c
    return bytes(out)


def aes256_cbc_decrypt_pure(key, iv, data):
    if len(iv) != 16 or len(data) % 16 != 0 or not data:
        raise ValueError("bad ciphertext")
    w = _aes256_key_schedule(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        d = _aes256_decrypt_block(blk, w)
        out += bytes(a ^ b for a, b in zip(d, prev))
        prev = blk
    pad = out[-1]
    if pad < 1 or pad > 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad padding")
    return bytes(out[:-pad])


def aes256_cbc_encrypt(key, iv, data):
    if _HAVE_CRYPTOGRAPHY and _CryptoCipher is not None:
        try:
            pad = 16 - (len(data) % 16)
            padded = bytes(data) + bytes([pad]) * pad
            c = _CryptoCipher(_CryptoAlgorithms.AES(key), _CryptoModes.CBC(iv)).encryptor()
            return c.update(padded) + c.finalize()
        except Exception:
            pass
    return aes256_cbc_encrypt_pure(key, iv, data)


def aes256_cbc_decrypt(key, iv, data):
    if _HAVE_CRYPTOGRAPHY and _CryptoCipher is not None:
        try:
            c = _CryptoCipher(_CryptoAlgorithms.AES(key), _CryptoModes.CBC(iv)).decryptor()
            padded = c.update(data) + c.finalize()
            if not padded:
                raise ValueError("bad padding")
            pad = padded[-1]
            if pad < 1 or pad > 16 or padded[-pad:] != bytes([pad]) * pad:
                raise ValueError("bad padding")
            return padded[:-pad]
        except ValueError:
            raise
        except Exception:
            pass
    return aes256_cbc_decrypt_pure(key, iv, data)


# --- SHENC v2 compatible offline encryption (matches encrypt.sh) ------------
_SHENC_MAGIC = {
    b"SHENC001": ("sha256", 1, 1000),
    b"SHENC002": ("sha512", 2, 2048),
    b"SHENC003": ("sha256", 2, 2048),
}
_SHENC_MIN = 65 + 16 + 16 + 64


class ShencError(Exception):
    pass


class ShencBadPassword(ShencError):
    pass


class ShencCorrupt(ShencError):
    pass


def _shenc_ctx(password, salt_hex, iterations, prf, ver):
    if not (100000 <= iterations <= 50000000):
        raise ShencCorrupt("invalid KDF iteration count")
    try:
        salt = bytes.fromhex(salt_hex)
    except Exception:
        raise ShencCorrupt("invalid salt")
    if len(salt) != 8:
        raise ShencCorrupt("invalid salt")
    dk = hashlib.pbkdf2_hmac(prf, password.encode("utf-8"), salt, iterations, 48)
    k1 = dk[:32]
    if ver == 1:
        enc = hmac.new(k1, b"shenc-enc-v1", hashlib.sha256).hexdigest().encode("ascii")
        mac = hmac.new(k1, b"shenc-mac-v1", hashlib.sha256).digest()
        chk = hmac.new(k1, b"shenc-check-v1", hashlib.sha256).hexdigest()[:32]
    else:
        enc = hmac.new(k1, b"shenc2-enc-v1", hashlib.sha256).hexdigest().encode("ascii")
        mac = hmac.new(k1, b"shenc2-mac-v1", hashlib.sha256).digest()
        chk = hmac.new(k1, b"shenc2-check-v1", hashlib.sha256).hexdigest()[:32]
    return enc, mac, chk


def _shenc_parse_header(raw):
    if len(raw) < 64:
        raise ShencCorrupt("bad header")
    magic = raw[:8]
    if magic not in _SHENC_MAGIC:
        raise ShencError("not an encrypted file")
    prf, ver, file_iter = _SHENC_MAGIC[magic]
    try:
        iter_hex = raw[8:16].decode("ascii")
        salt_hex = raw[16:32].decode("ascii")
        chk = raw[32:64].decode("ascii")
    except Exception:
        raise ShencCorrupt("bad header")
    if not re.match(r"^[0-9a-f]{8}$", iter_hex) or not re.match(r"^[0-9a-f]{16}$", salt_hex) or not re.match(r"^[0-9a-f]{32}$", chk):
        raise ShencCorrupt("bad header")
    iterations = int(iter_hex, 16)
    if not (100000 <= iterations <= 50000000):
        raise ShencCorrupt("bad header")
    return magic, prf, ver, file_iter, iterations, salt_hex, chk


def shenc_encrypt_bytes(data, password, iterations=2000000):
    """Encrypt bytes in the SHENC002 (encrypt.sh 2.0) format."""
    magic = b"SHENC002" if iterations == 2000000 else b"SHENC003"
    prf = "sha512" if magic == b"SHENC002" else "sha256"
    ver = 2
    salt_hex = os.urandom(8).hex()
    enc_pass, mac_key, chk = _shenc_ctx(password, salt_hex, iterations, prf, ver)
    hdr = (magic.decode() + ("%08x" % iterations) + salt_hex + chk).encode("ascii") + b"\n"
    file_salt = os.urandom(8)
    dk = hashlib.pbkdf2_hmac(prf, enc_pass, file_salt, 2048, 48)
    key, iv = dk[:32], dk[32:48]
    body = b"Salted__" + file_salt + aes256_cbc_encrypt(key, iv, bytes(data))
    tag = hmac.new(mac_key, hdr + body, hashlib.sha256).hexdigest().encode("ascii")
    return hdr + body + tag


def shenc_decrypt_bytes(blob, password):
    blob = bytes(blob)
    if len(blob) < _SHENC_MIN:
        raise ShencCorrupt("file is too short")
    header = blob[:65]
    if len(header) != 65 or header[64:65] != b"\n":
        raise ShencCorrupt("bad header")
    magic, prf, ver, file_iter, iterations, salt_hex, chk = _shenc_parse_header(header[:64])
    enc_pass, mac_key, my_chk = _shenc_ctx(password, salt_hex, iterations, prf, ver)
    if chk != my_chk:
        raise ShencBadPassword("wrong password")
    body = blob[65:-64]
    tag = blob[-64:]
    want = hmac.new(mac_key, header[:64] + b"\n" + body, hashlib.sha256).hexdigest().encode("ascii")
    if not hmac.compare_digest(want, tag):
        raise ShencCorrupt("integrity check failed (file is damaged or was modified)")
    if len(body) < 24 or body[:8] != b"Salted__":
        raise ShencCorrupt("bad ciphertext body")
    file_salt = body[8:16]
    ct = body[16:]
    dk = hashlib.pbkdf2_hmac(prf, enc_pass, file_salt, file_iter, 48)
    key, iv = dk[:32], dk[32:48]
    try:
        return aes256_cbc_decrypt(key, iv, ct)
    except Exception:
        raise ShencCorrupt("decryption failed")


def is_shenc_file(path):
    try:
        with open(lp(path), "rb") as f:
            head = f.read(8)
        return head in _SHENC_MAGIC
    except Exception:
        return False


# ---------------------------------------------------------------------------
# ML-KEM-768 (FIPS 203) - pure Python, adapted from kyber-py
# Copyright (c) 2025 Giacomo Pope - MIT License (with Apache-2.0 notices)
# https://github.com/GiacomoPope/kyber-py  (vendored/compacted for a
# dependency-free, post-quantum hybrid key exchange).
# ---------------------------------------------------------------------------
_k_sha3_256 = hashlib.sha3_256
_k_sha3_512 = hashlib.sha3_512
_k_shake_128 = hashlib.shake_128
_k_shake_256 = hashlib.shake_256


def _k_bit_count(x):
    try:
        return x.bit_count()
    except AttributeError:
        return bin(x).count("1")


def _k_select_bytes(a, b, cond):
    out = bytearray(len(a))
    cw = -int(bool(cond)) % 256
    for i in range(len(a)):
        out[i] = a[i] ^ (cw & (a[i] ^ b[i]))
    return bytes(out)


class _KGenericPolynomialRing:
    """
    Initialise the polynomial ring:

        R = GF(q) / (X^n + 1)
    """

    def __init__(self, q, n):
        self.q = q
        self.n = n
        self.element = _KGenericPolynomial

    def zero(self):
        """
        Return the zero element of the polynomial ring
        """
        return self([0])

    def gen(self):
        """
        Return the generator `x` of the polynomial ring
        """
        return self([0, 1])

    def random_element(self):
        """
        Compute a random element of the polynomial ring with coefficients in the
        canonical range: ``[0, q-1]``
        """
        coefficients = [random.randint(0, self.q - 1) for _ in range(self.n)]
        return self(coefficients)

    def __call__(self, coefficients):
        if isinstance(coefficients, int):
            return self.element(self, [coefficients])
        if not isinstance(coefficients, list):
            raise TypeError(f'Polynomials should be constructed from a list of integers, of length at most d = {self.n}')
        return self.element(self, coefficients)

    def __repr__(self):
        return f'Univariate _KPolynomial Ring in x over Finite Field of size {self.q} with modulus x^{self.n} + 1'

class _KGenericPolynomial:

    def __init__(self, parent, coefficients):
        self.parent = parent
        self.coeffs = self._parse_coefficients(coefficients)

    def is_zero(self):
        """
        Return if polynomial is zero: f = 0
        """
        return all((c == 0 for c in self.coeffs))

    def is_constant(self):
        """
        Return if polynomial is constant: f = c
        """
        return all((c == 0 for c in self.coeffs[1:]))

    def _parse_coefficients(self, coefficients):
        """
        Helper function which right pads with zeros
        to allow polynomial construction as
        f = R([1,1,1])
        """
        l = len(coefficients)
        if l > self.parent.n:
            raise ValueError(f'Coefficients describe polynomial of degree greater than maximum degree {self.parent.n}')
        elif l < self.parent.n:
            coefficients = coefficients + [0 for _ in range(self.parent.n - l)]
        return coefficients

    def reduce_coefficients(self):
        """
        Reduce all coefficients modulo q
        """
        self.coeffs = [c % self.parent.q for c in self.coeffs]
        return self

    def _add_mod_q(self, x, y):
        """
        add two coefficients modulo q
        """
        return (x + y) % self.parent.q

    def _sub_mod_q(self, x, y):
        """
        sub two coefficients modulo q
        """
        return (x - y) % self.parent.q

    def _schoolbook_multiplication(self, other):
        """
        Naive implementation of polynomial multiplication
        suitible for all R_q = F_1[X]/(X^n + 1)
        """
        n = self.parent.n
        a = self.coeffs
        b = other.coeffs
        new_coeffs = [0 for _ in range(n)]
        for i in range(n):
            for j in range(0, n - i):
                new_coeffs[i + j] += a[i] * b[j]
        for j in range(1, n):
            for i in range(n - j, n):
                new_coeffs[i + j - n] -= a[i] * b[j]
        return [c % self.parent.q for c in new_coeffs]

    def __neg__(self):
        """
        Returns -f, by negating all coefficients
        """
        neg_coeffs = [-x % self.parent.q for x in self.coeffs]
        return self.parent(neg_coeffs)

    def _add_(self, other):
        if isinstance(other, type(self)):
            new_coeffs = [self._add_mod_q(x, y) for x, y in zip(self.coeffs, other.coeffs)]
        elif isinstance(other, int):
            new_coeffs = self.coeffs.copy()
            new_coeffs[0] = self._add_mod_q(new_coeffs[0], other)
        else:
            raise NotImplementedError('Polynomials can only be added to each other')
        return new_coeffs

    def __add__(self, other):
        new_coeffs = self._add_(other)
        return self.parent(new_coeffs)

    def __radd__(self, other):
        return self.__add__(other)

    def __iadd__(self, other):
        self = self + other
        return self

    def _sub_(self, other):
        if isinstance(other, type(self)):
            new_coeffs = [self._sub_mod_q(x, y) for x, y in zip(self.coeffs, other.coeffs)]
        elif isinstance(other, int):
            new_coeffs = self.coeffs.copy()
            new_coeffs[0] = self._sub_mod_q(new_coeffs[0], other)
        else:
            raise NotImplementedError('Polynomials can only be subtracted from each other')
        return new_coeffs

    def __sub__(self, other):
        new_coeffs = self._sub_(other)
        return self.parent(new_coeffs)

    def __rsub__(self, other):
        return -self.__sub__(other)

    def __isub__(self, other):
        self = self - other
        return self

    def __mul__(self, other):
        if isinstance(other, type(self)):
            new_coeffs = self._schoolbook_multiplication(other)
        elif isinstance(other, int):
            new_coeffs = [c * other % self.parent.q for c in self.coeffs]
        else:
            raise NotImplementedError('Polynomials can only be multiplied by each other, or scaled by integers')
        return self.parent(new_coeffs)

    def __rmul__(self, other):
        return self.__mul__(other)

    def __imul__(self, other):
        self = self * other
        return self

    def __pow__(self, n):
        if not isinstance(n, int):
            raise TypeError('Exponentiation of a polynomial must be done using an integer.')
        if n < 0:
            raise ValueError('Negative powers are not supported for elements of a _KPolynomial Ring')
        f = self
        g = self.parent(1)
        while n > 0:
            if n % 2 == 1:
                g = g * f
            f = f * f
            n = n // 2
        return g

    def __eq__(self, other):
        if isinstance(other, type(self)):
            return self.coeffs == other.coeffs
        elif isinstance(other, int):
            if self.is_constant() and other % self.parent.q == self.coeffs[0]:
                return True
        return False

    def __getitem__(self, idx):
        return self.coeffs[idx]

    def __repr__(self):
        if self.is_zero():
            return '0'
        info = []
        for i, c in enumerate(self.coeffs):
            if c != 0:
                if i == 0:
                    info.append(f'{c}')
                elif i == 1:
                    if c == 1:
                        info.append('x')
                    else:
                        info.append(f'{c}*x')
                elif c == 1:
                    info.append(f'x^{i}')
                else:
                    info.append(f'{c}*x^{i}')
        return ' + '.join(info)

    def __str__(self):
        return self.__repr__()

class _KPolynomialRing(_KGenericPolynomialRing):
    """
    Initialise the polynomial ring:

        R = GF(3329) / (X^256 + 1)
    """

    def __init__(self):
        self.q = 3329
        self.n = 256
        self.element = _KPolynomial
        self.element_ntt = _KPolynomialNTT
        root_of_unity = 17
        self.ntt_zetas = [pow(root_of_unity, self._br(i, 7), 3329) for i in range(128)]
        self.ntt_f = pow(128, -1, 3329)

    @staticmethod
    def _br(i, k):
        """
        bit reversal of an unsigned k-bit integer
        """
        bin_i = bin(i & 2 ** k - 1)[2:].zfill(k)
        return int(bin_i[::-1], 2)

    def ntt_sample(self, input_bytes):
        """
        Algorithm 1 (Parse)
        https://pq-crystals.org/kyber/data/kyber-specification-round3-20210804.pdf

        Algorithm 6 (Sample NTT)

        Parse: B^* -> R
        """
        i, j = (0, 0)
        coefficients = [0 for _ in range(self.n)]
        while j < self.n:
            d1 = input_bytes[i] + 256 * (input_bytes[i + 1] % 16)
            d2 = input_bytes[i + 1] // 16 + 16 * input_bytes[i + 2]
            if d1 < 3329:
                coefficients[j] = d1
                j = j + 1
            if d2 < 3329 and j < self.n:
                coefficients[j] = d2
                j = j + 1
            i = i + 3
        return self(coefficients, is_ntt=True)

    def cbd(self, input_bytes, eta, is_ntt=False):
        """
        Algorithm 2 (Centered Binomial Distribution)
        https://pq-crystals.org/kyber/data/kyber-specification-round3-20210804.pdf

        Algorithm 6 (Sample Poly CBD)

        Expects a byte array of length (eta * deg / 4)
        For Kyber, this is 64 eta.
        """
        assert 64 * eta == len(input_bytes)
        coefficients = [0 for _ in range(256)]
        b_int = int.from_bytes(input_bytes, 'little')
        mask = (1 << eta) - 1
        mask2 = (1 << 2 * eta) - 1
        for i in range(256):
            x = b_int & mask2
            a = _k_bit_count(x & mask)
            b = _k_bit_count(x >> eta & mask)
            b_int >>= 2 * eta
            coefficients[i] = (a - b) % 3329
        return self(coefficients, is_ntt=is_ntt)

    def decode(self, input_bytes, d, is_ntt=False):
        """
        Decode (Algorithm 3)

        decode: B^32l -> R_q
        """
        if 256 * d != len(input_bytes) * 8:
            raise ValueError(f'input bytes must be a multiple of (polynomial degree) / 8, {256 * d!r}, {len(input_bytes) * 8!r}')
        if d == 12:
            m = 3329
        else:
            m = 1 << d
        coeffs = [0 for _ in range(256)]
        b_int = int.from_bytes(input_bytes, 'little')
        mask = (1 << d) - 1
        for i in range(256):
            coeffs[i] = (b_int & mask) % m
            b_int >>= d
        return self(coeffs, is_ntt=is_ntt)

    def __call__(self, coefficients, is_ntt=False):
        if not is_ntt:
            element = self.element
        else:
            element = self.element_ntt
        if isinstance(coefficients, int):
            return element(self, [coefficients])
        if not isinstance(coefficients, list):
            raise TypeError(f'Polynomials should be constructed from a list of integers, of length at most n = {256}')
        return element(self, coefficients)

class _KPolynomial(_KGenericPolynomial):

    def __init__(self, parent, coefficients):
        self.parent = parent
        self.coeffs = self._parse_coefficients(coefficients)

    def encode(self, d):
        """
        Encode (Inverse of Algorithm 3)
        """
        t = 0
        for i in range(255):
            t |= self.coeffs[256 - i - 1]
            t <<= d
        t |= self.coeffs[0]
        return t.to_bytes(32 * d, 'little')

    def _compress_ele(self, x, d):
        """
        Compute round((2^d / q) * x) % 2^d
        """
        t = 1 << d
        y = (t * x + 1664) // 3329
        return y % t

    def _decompress_ele(self, x, d):
        """
        Compute round((q / 2^d) * x)
        """
        t = 1 << d - 1
        y = 3329 * x + t >> d
        return y

    def compress(self, d):
        """
        Compress the polynomial by compressing each coefficient

        NOTE: This is lossy compression
        """
        self.coeffs = [self._compress_ele(c, d) for c in self.coeffs]
        return self

    def decompress(self, d):
        """
        Decompress the polynomial by decompressing each coefficient

        NOTE: This as compression is lossy, we have
        x' = decompress(compress(x)), which x' != x, but is
        close in magnitude.
        """
        self.coeffs = [self._decompress_ele(c, d) for c in self.coeffs]
        return self

    def to_ntt(self):
        """
        Convert a polynomial to number-theoretic transform (NTT) form.
        The input is in standard order, the output is in bit-reversed order.
        """
        k, l = (1, 128)
        coeffs = self.coeffs
        zetas = self.parent.ntt_zetas
        while l >= 2:
            start = 0
            while start < 256:
                zeta = zetas[k]
                k = k + 1
                j = start
                for j in range(start, start + l):
                    t = zeta * coeffs[j + l]
                    coeffs[j + l] = coeffs[j] - t
                    coeffs[j] = coeffs[j] + t
                start = l + (j + 1)
            l = l >> 1
        for j in range(256):
            coeffs[j] = coeffs[j] % 3329
        return self.parent(coeffs, is_ntt=True)

    def from_ntt(self):
        """
        Not supported, raises a ``TypeError``
        """
        raise TypeError(f'_KPolynomial not in the NTT domain: {type(self)!r}')

class _KPolynomialNTT(_KPolynomial):

    def __init__(self, parent, coefficients):
        self.parent = parent
        self.coeffs = self._parse_coefficients(coefficients)

    def to_ntt(self):
        """
        Not supported, raises a ``TypeError``
        """
        raise TypeError(f'_KPolynomial is already in the NTT domain: {type(self)!r}')

    def from_ntt(self):
        """
        Convert a polynomial from number-theoretic transform (NTT) form in place
        The input is in bit-reversed order, the output is in standard order.
        """
        l, l_upper = (2, 128)
        k = l_upper - 1
        coeffs = self.coeffs
        zetas = self.parent.ntt_zetas
        while l <= 128:
            start = 0
            while start < 256:
                zeta = zetas[k]
                k = k - 1
                j = start
                for j in range(start, start + l):
                    t = coeffs[j]
                    coeffs[j] = t + coeffs[j + l]
                    coeffs[j + l] = coeffs[j + l] - t
                    coeffs[j + l] = zeta * coeffs[j + l]
                start = j + l + 1
            l = l << 1
        f = self.parent.ntt_f
        for j in range(256):
            coeffs[j] = coeffs[j] * f % 3329
        return self.parent(coeffs, is_ntt=False)

    @staticmethod
    def _ntt_base_multiplication(a0, a1, b0, b1, zeta):
        """
        Base case for ntt multiplication
        """
        r0 = (a0 * b0 + zeta * a1 * b1) % 3329
        r1 = (a1 * b0 + a0 * b1) % 3329
        return (r0, r1)

    def _ntt_coefficient_multiplication(self, f_coeffs, g_coeffs):
        """
        Given the coefficients of two polynomials compute the coefficients of
        their product
        """
        new_coeffs = []
        zetas = self.parent.ntt_zetas
        for i in range(64):
            r0, r1 = self._ntt_base_multiplication(f_coeffs[4 * i + 0], f_coeffs[4 * i + 1], g_coeffs[4 * i + 0], g_coeffs[4 * i + 1], zetas[64 + i])
            r2, r3 = self._ntt_base_multiplication(f_coeffs[4 * i + 2], f_coeffs[4 * i + 3], g_coeffs[4 * i + 2], g_coeffs[4 * i + 3], -zetas[64 + i])
            new_coeffs += [r0, r1, r2, r3]
        return new_coeffs

    def _ntt_multiplication(self, other):
        """
        Number Theoretic Transform multiplication.
        """
        new_coeffs = self._ntt_coefficient_multiplication(self.coeffs, other.coeffs)
        return new_coeffs

    def __add__(self, other):
        new_coeffs = self._add_(other)
        return self.parent(new_coeffs, is_ntt=True)

    def __sub__(self, other):
        new_coeffs = self._sub_(other)
        return self.parent(new_coeffs, is_ntt=True)

    def __mul__(self, other):
        if isinstance(other, type(self)):
            new_coeffs = self._ntt_multiplication(other)
        elif isinstance(other, int):
            new_coeffs = [c * other % 3329 for c in self.coeffs]
        else:
            raise NotImplementedError(f'Polynomials can only be multiplied by each other, or scaled by integers, {type(other)!r}, {type(self)!r}')
        return self.parent(new_coeffs, is_ntt=True)

class _KGenericMatrix:

    def __init__(self, parent, matrix_data, transpose=False):
        self.parent = parent
        self._data = matrix_data
        self._transpose = transpose
        if not self._check_dimensions():
            raise ValueError('Inconsistent row lengths in matrix')

    def dim(self):
        """
        Return the dimensions of the matrix with m rows
        and n columns

        :return: the dimension of the matrix ``(m, n)``
        :rtype: tuple(int, int)
        """
        if not self._transpose:
            return (len(self._data), len(self._data[0]))
        else:
            return (len(self._data[0]), len(self._data))

    def _check_dimensions(self):
        """
        Ensure that the matrix is rectangular
        """
        return len(set(map(len, self._data))) == 1

    def transpose(self):
        """
        Return a matrix with the rows and columns of swapped
        """
        return self.parent(self._data, not self._transpose)

    def transpose_self(self):
        """
        Swap the rows and columns of the matrix in place
        """
        self._transpose = not self._transpose
        return
    T = property(transpose)

    def reduce_coefficients(self):
        """
        Reduce every element in the polynomial
        using the modulus of the _KPolynomialRing
        """
        for row in self._data:
            for ele in row:
                ele.reduce_coefficients()
        return self

    def __getitem__(self, idx):
        """
        matrix[i, j] returns the element on row i, column j
        """
        assert isinstance(idx, tuple) and len(idx) == 2, "Can't access individual rows"
        if not self._transpose:
            return self._data[idx[0]][idx[1]]
        else:
            return self._data[idx[1]][idx[0]]

    def __eq__(self, other):
        if self.dim() != other.dim():
            return False
        m, n = self.dim()
        return all([self[i, j] == other[i, j] for i in range(m) for j in range(n)])

    def __neg__(self):
        """
        Returns -self, by negating all elements
        """
        m, n = self.dim()
        return self.parent([[-self[i, j] for j in range(n)] for i in range(m)], self._transpose)

    def __add__(self, other):
        if not isinstance(other, type(self)):
            raise TypeError('Can only add matrices to other matrices')
        if self.parent != other.parent:
            raise TypeError('Matrices must have the same base ring')
        if self.dim() != other.dim():
            raise ValueError('Matrices are not of the same dimensions')
        m, n = self.dim()
        return self.parent([[self[i, j] + other[i, j] for j in range(n)] for i in range(m)], False)

    def __iadd__(self, other):
        self = self + other
        return self

    def __sub__(self, other):
        if not isinstance(other, type(self)):
            raise TypeError('Can only add matrices to other matrices')
        if self.parent != other.parent:
            raise TypeError('Matrices must have the same base ring')
        if self.dim() != other.dim():
            raise ValueError('Matrices are not of the same dimensions')
        m, n = self.dim()
        return self.parent([[self[i, j] - other[i, j] for j in range(n)] for i in range(m)], False)

    def __isub__(self, other):
        self = self - other
        return self

    def __matmul__(self, other):
        """
        Denoted A @ B
        """
        if not isinstance(other, type(self)):
            raise TypeError('Can only multiply matrcies with other matrices')
        if self.parent != other.parent:
            raise TypeError('Matrices must have the same base ring')
        m, n = self.dim()
        n_, l = other.dim()
        if not n == n_:
            raise ValueError('Matrices are of incompatible dimensions')
        return self.parent([[sum((self[i, k] * other[k, j] for k in range(n))) for j in range(l)] for i in range(m)])

    def dot(self, other):
        """
        Compute the inner product of two vectors
        """
        if not isinstance(other, type(self)):
            raise TypeError('Can only perform dot product with other matrices')
        res = self.T @ other
        assert res.dim() == (1, 1)
        return res[0, 0]

    def __repr__(self):
        m, n = self.dim()
        if m == 1:
            return str(self._data[0])
        max_col_width = [max((len(str(self[i, j])) for i in range(m))) for j in range(n)]
        info = ']\n['.join([', '.join([f'{str(self[i, j]):>{max_col_width[j]}}' for j in range(n)]) for i in range(m)])
        return f'[{info}]'

class _KGenericModule:

    def __init__(self, ring):
        """
        Initialise a module over the ring ``ring``.
        """
        self.ring = ring
        self.matrix = _KGenericMatrix

    def random_element(self, m, n):
        """
        Generate a random element of the module of dimension m x n

        :param int m: the number of rows in the matrix
        :param int m: the number of columns in tge matrix
        :return: an element of the module with dimension `m times n`
        """
        elements = [[self.ring.random_element() for _ in range(n)] for _ in range(m)]
        return self(elements)

    def __repr__(self):
        return f'_KModule over the commutative ring: {self.ring}'

    def __str__(self):
        return f'_KModule over the commutative ring: {self.ring}'

    def __call__(self, matrix_elements, transpose=False):
        if not isinstance(matrix_elements, list):
            raise TypeError('elements of a module are matrices, built from elements of the base ring')
        if isinstance(matrix_elements[0], list):
            for element_list in matrix_elements:
                if not all((isinstance(aij, self.ring.element) for aij in element_list)):
                    raise TypeError(f'All elements of the matrix must be elements of the ring: {self.ring}')
            return self.matrix(self, matrix_elements, transpose=transpose)
        elif isinstance(matrix_elements[0], self.ring.element):
            if not all((isinstance(aij, self.ring.element) for aij in matrix_elements)):
                raise TypeError(f'All elements of the matrix must be elements of the ring: {self.ring}')
            return self.matrix(self, [matrix_elements], transpose=transpose)
        else:
            raise TypeError('elements of a module are matrices, built from elements of the base ring')

    def vector(self, elements):
        """
        Construct a vector given a list of elements of the module's ring

        :param list: a list of elements of the ring
        :return: a vector of the module
        """
        return self.matrix(self, [elements], transpose=True)

class _KMatrix(_KGenericMatrix):

    def __init__(self, parent, matrix_data, transpose=False):
        super().__init__(parent, matrix_data, transpose=transpose)

    def encode(self, d):
        """
        Encode every element of a matrix into bytes and concatenate
        """
        output = b''
        for row in self._data:
            for ele in row:
                output += ele.encode(d)
        return output

    def compress(self, d):
        """
        Compress every element of the matrix to have at most ``d`` bits
        """
        for row in self._data:
            for ele in row:
                ele.compress(d)
        return self

    def decompress(self, d):
        """
        Perform (lossy) decompression of the polynomial assuming it has been
        compressed to have at most ``d`` bits.
        """
        for row in self._data:
            for ele in row:
                ele.decompress(d)
        return self

    def to_ntt(self):
        """
        Convert every element of the matrix into NTT form
        """
        data = [[x.to_ntt() for x in row] for row in self._data]
        return self.parent(data, transpose=self._transpose)

    def from_ntt(self):
        """
        Convert every element of the matrix from NTT form
        """
        data = [[x.from_ntt() for x in row] for row in self._data]
        return self.parent(data, transpose=self._transpose)

class _KVector(_KMatrix):

    def __init__(self, parent, vector_elements):
        super().__init__(parent, [vector_elements], transpose=True)

class _KModule(_KGenericModule):

    def __init__(self):
        self.ring = _KPolynomialRing()
        self.matrix = _KMatrix

    def __call__(self, matrix_elements, transpose=False):
        """
        NOTE: this is simply a wrapper function of _KGenericModule to ensure
        correct typecasting
        """
        mat = super().__call__(matrix_elements, transpose)
        return mat

    def vector(self, elements):
        """
        NOTE: this is simply a wrapper function of _KGenericModule to ensure
        correct typecasting
        """
        vec = super().vector(elements)
        return vec

    def decode_vector(self, input_bytes, k, d, is_ntt=False):
        """
        Decode bytes into a a vector of polynomial elements.

        Each element is assumed to be encoded as a polynomial with ``d``-bit
        coefficients (hence a polynomial is encoded into ``256 * d`` bits).

        A vector of length ``k`` then has ``256 * d * k`` bits.
        """
        if self.ring.n * d * k != len(input_bytes) * 8:
            raise ValueError('Byte length is the wrong length for given k, d values')
        n = 32 * d
        elements = [self.ring.decode(input_bytes[i:i + n], d, is_ntt=is_ntt) for i in range(0, len(input_bytes), n)]
        return self.vector(elements)

"""
Implementation of ML-KEM following FIPS 203
https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
"""

class _KML_KEM:

    def __init__(self, params):
        """
        Initialise the ML-KEM with specified lattice parameters.

        :param dict params: the lattice parameters
        """
        self.k = params['k']
        self.eta_1 = params['eta_1']
        self.eta_2 = params['eta_2']
        self.du = params['du']
        self.dv = params['dv']
        self.M = _KModule()
        self.R = self.M.ring
        self.oid = params['oid'] if 'oid' in params else None
        self.random_bytes = os.urandom

    def _ek_size(self):
        """
        Return the size of the encapsulation key for the selected paramters.

        :rtype: int
        """
        return 384 * self.k + 32

    def _dk_size(self):
        """
        Return the size of the decapsulation key for the selected parameters.

        :rtype: int
        """
        return 768 * self.k + 96

    @staticmethod
    def _xof(b, i, j):
        """
        eXtendable-Output Function (XOF) described in 4.9 of FIPS 203 (page 19)

        NOTE:
          We use hashlib's ``_k_shake_128`` implementation, which does not support
          an easy XOF interface, so we take the "easy" option and request a
          fixed number of 840 bytes (5 invocations of Keccak), rather than
          creating a byte stream.

          If your code crashes because of too few bytes, you can get dinner at:
          Casa de Chá da Boa Nova
          https://cryptojedi.org/papers/terminate-20230516.pdf
        """
        input_bytes = b + i + j
        if len(input_bytes) != 34:
            raise ValueError('Input bytes should be one 32 byte array and 2 single bytes.')
        return _k_shake_128(input_bytes).digest(840)

    @staticmethod
    def _prf(eta, s, b):
        """
        Pseudorandom function described in 4.3 of FIPS 203 (page 18)
        """
        input_bytes = s + b
        if len(input_bytes) != 33:
            raise ValueError('Input bytes should be one 32 byte array and one single byte.')
        return _k_shake_256(input_bytes).digest(eta * 64)

    @staticmethod
    def _H(s):
        """
        Hash function described in 4.4 of FIPS 203 (page 18)
        """
        return _k_sha3_256(s).digest()

    @staticmethod
    def _J(s):
        """
        Hash function described in 4.4 of FIPS 203 (page 18)
        """
        return _k_shake_256(s).digest(32)

    @staticmethod
    def _G(s):
        """
        Hash function described in 4.5 of FIPS 203 (page 18)
        """
        h = _k_sha3_512(s).digest()
        return (h[:32], h[32:])

    def _generate_matrix_from_seed(self, rho, transpose=False):
        """
        Helper function which generates a element of size
        k x k from a seed `rho`.

        When `transpose` is set to True, the matrix A is
        built as the transpose.
        """
        A_data = [[self.R.zero() for _ in range(self.k)] for _ in range(self.k)]
        for i in range(self.k):
            for j in range(self.k):
                xof_bytes = self._xof(rho, bytes([j]), bytes([i]))
                A_data[i][j] = self.R.ntt_sample(xof_bytes)
        A_hat = self.M(A_data, transpose=transpose)
        return A_hat

    def _generate_error_vector(self, sigma, eta, N):
        """
        Helper function which generates a element in the
        module from the Centered Binomial Distribution.
        """
        elements = [self.R.zero() for _ in range(self.k)]
        for i in range(self.k):
            prf_output = self._prf(eta, sigma, bytes([N]))
            elements[i] = self.R.cbd(prf_output, eta)
            N += 1
        v = self.M.vector(elements)
        return (v, N)

    def _generate_polynomial(self, sigma, eta, N):
        """
        Helper function which generates a element in the
        polynomial ring from the Centered Binomial Distribution.
        """
        prf_output = self._prf(eta, sigma, bytes([N]))
        p = self.R.cbd(prf_output, eta)
        return (p, N + 1)

    def _k_pke_keygen(self, d):
        """
        Use randomness to generate an encryption key and a corresponding
        decryption key following Algorithm 13 (FIPS 203)

        :return: Tuple with encryption key and decryption key.
        :rtype: tuple(bytes, bytes)
        """
        rho, sigma = self._G(d + bytes([self.k]))
        A_hat = self._generate_matrix_from_seed(rho)
        N = 0
        s, N = self._generate_error_vector(sigma, self.eta_1, N)
        e, N = self._generate_error_vector(sigma, self.eta_1, N)
        s_hat = s.to_ntt()
        e_hat = e.to_ntt()
        t_hat = A_hat @ s_hat + e_hat
        ek_pke = t_hat.encode(12) + rho
        dk_pke = s_hat.encode(12)
        return (ek_pke, dk_pke)

    def _k_pke_encrypt(self, ek_pke, m, r):
        """
        Uses the encryption key to encrypt a plaintext message using the
        randomness r following Algorithm 14 (FIPS 203)

        As well as performing the usual pke encryption, the FIPS document
        requires two additional checks.

        1. Type Check: The ek_pke is of the expected length
        2. Modulus Check: That t_hat has been canonically encoded

        These are performed in this function and a ``ValueError`` is raised if
        either fails.
        """
        if len(ek_pke) != self._ek_size():
            raise ValueError(f'Type check failed, ek_pke has the wrong length, expected {self._ek_size()} bytes and received {len(ek_pke)}')
        t_hat_bytes, rho = (ek_pke[:-32], ek_pke[-32:])
        t_hat = self.M.decode_vector(t_hat_bytes, self.k, 12, is_ntt=True)
        if t_hat.encode(12) != t_hat_bytes:
            raise ValueError('Modulus check failed, t_hat does not encode correctly')
        A_hat_T = self._generate_matrix_from_seed(rho, transpose=True)
        N = 0
        y, N = self._generate_error_vector(r, self.eta_1, N)
        e1, N = self._generate_error_vector(r, self.eta_2, N)
        e2, N = self._generate_polynomial(r, self.eta_2, N)
        y_hat = y.to_ntt()
        u = (A_hat_T @ y_hat).from_ntt() + e1
        mu = self.R.decode(m, 1).decompress(1)
        v = t_hat.dot(y_hat).from_ntt() + e2 + mu
        c1 = u.compress(self.du).encode(self.du)
        c2 = v.compress(self.dv).encode(self.dv)
        return c1 + c2

    def _k_pke_decrypt(self, dk_pke, c):
        """
        Uses the decryption key to decrypt a ciphertext following
        Algorithm 15 (FIPS 203)
        """
        n = self.k * self.du * 32
        c1, c2 = (c[:n], c[n:])
        u = self.M.decode_vector(c1, self.k, self.du).decompress(self.du)
        v = self.R.decode(c2, self.dv).decompress(self.dv)
        s_hat = self.M.decode_vector(dk_pke, self.k, 12, is_ntt=True)
        u_hat = u.to_ntt()
        w = v - s_hat.dot(u_hat).from_ntt()
        m = w.compress(1).encode(1)
        return m

    def _keygen_internal(self, d, z):
        """
        Use randomness to generate an encapsulation key and a corresponding
        decapsulation key following Algorithm 16 (FIPS 203)

        :return: Tuple with encapsulation key and decapsulation key.
        :rtype: tuple(bytes, bytes)
        """
        ek_pke, dk_pke = self._k_pke_keygen(d)
        ek = ek_pke
        dk = dk_pke + ek + self._H(ek) + z
        return (ek, dk)

    def keygen(self):
        """
        Generate an encapsulation key and corresponding decapsulation key
        following Algorithm 19 (FIPS 203)

        ``ek`` is encoded as bytes of length 384*k + 32
        ``dk`` is encoded as bytes of length 768*k + 96

        Part of stable API.

        :return: Tuple with encapsulation key and decapsulation key.
        :rtype: tuple(bytes, bytes)
        """
        d = self.random_bytes(32)
        z = self.random_bytes(32)
        ek, dk = self._keygen_internal(d, z)
        return (ek, dk)

    def key_derive(self, seed):
        """
        Derive an encapsulation key and corresponding decapsulation key
        following the approach from Section 7.1 (FIPS 203)
        with storage of the ``seed`` value for later expansion.

        ``seed`` is a byte-encoded concatenation of the ``d`` and ``z``
        values.

        :return: Tuple with encapsulation key and decapsulation key.
        :rtype: tuple(bytes, bytes)
        """
        if len(seed) != 64:
            raise ValueError('The seed must be 64 bytes long')
        d = seed[:32]
        z = seed[32:]
        ek, dk = self._keygen_internal(d, z)
        return (ek, dk)

    def _encaps_internal(self, ek, m):
        """
        Uses the encapsulation key and randomness to generate a key and an
        associated ciphertext following Algorithm 17 (FIPS 203)

        :param bytes ek: byte-encoded encapsulation key
        :return: a random key and an encapsulation of it
        :rtype: tuple(bytes, bytes)
        """
        K, r = self._G(m + self._H(ek))
        try:
            c = self._k_pke_encrypt(ek, m, r)
        except ValueError as e:
            raise ValueError(f'Validation of encapsulation key failed: {e!r}')
        return (K, c)

    def encaps(self, ek):
        """
        Uses the encapsulation key to generate a shared secret key and an
        associated ciphertext following Algorithm 20 (FIPS 203)

        ``K`` is the shared secret key of length 32 bytes
        ``c`` is the ciphertext of length 32(du*k + dv)

        Part of stable API.

        :param bytes ek: byte-encoded encapsulation key
        :return: a random key (``K``) and an encapsulation of it (``c``)
        :rtype: tuple(bytes, bytes)
        """
        m = self.random_bytes(32)
        K, c = self._encaps_internal(ek, m)
        return (K, c)

    def _decaps_internal(self, dk, c):
        """
        Uses the decapsulation key to produce a shared secret key from a
        ciphertext following Algorithm 18 (FIPS 203)

        :param bytes c: ciphertext with an encapsulated key
        :param bytes dk: decapsulation key
        :return: decapsulated key
        :rtype: bytes
        """
        if len(c) != 32 * (self.du * self.k + self.dv):
            raise ValueError(f'ciphertext type check failed. Expected {32 * (self.du * self.k + self.dv)} bytes and obtained {len(c)}')
        if len(dk) != self._dk_size():
            raise ValueError(f'decapsulation type check failed. Expected {self._dk_size()} bytes and obtained {len(dk)}')
        dk_pke = dk[0:384 * self.k]
        ek_pke = dk[384 * self.k:768 * self.k + 32]
        h = dk[768 * self.k + 32:768 * self.k + 64]
        z = dk[768 * self.k + 64:]
        if self._H(ek_pke) != h:
            raise ValueError('hash check failed')
        m_prime = self._k_pke_decrypt(dk_pke, c)
        K_prime, r_prime = self._G(m_prime + h)
        K_bar = self._J(z + c)
        c_prime = self._k_pke_encrypt(ek_pke, m_prime, r_prime)
        return _k_select_bytes(K_bar, K_prime, c == c_prime)

    def decaps(self, dk, c):
        """
        Uses the decapsulation key to produce a shared secret key from a
        ciphertext following Algorithm 21 (FIPS 203).

        ``K`` is the shared secret key of length 32 bytes

        Part of stable API.

        :param bytes dk: decapsulation key
        :param bytes c: ciphertext with an encapsulated key
        :return: shared secret key (``K``)
        :rtype: bytes
        """
        try:
            K_prime = self._decaps_internal(dk, c)
        except ValueError as e:
            raise ValueError(f'Validation of decapsulation key or ciphertext failed: {e!r}')
        return K_prime

_KML_KEM_768 = _KML_KEM({"k": 3, "eta_1": 2, "eta_2": 2, "du": 10, "dv": 4})


# ===========================================================================
# Transport layer (framed streams over TCP, TLS, WebSocket, HTTP long-poll)
# ===========================================================================
class TransportError(Exception):
    pass


class ConnectionClosed(TransportError):
    pass


class ConnTimeout(TransportError):
    pass


class HandshakeError(TransportError):
    pass


def _mono_deadline(timeout):
    return None if timeout is None else (time.monotonic() + max(0.0, timeout))


def _remaining(deadline):
    if deadline is None:
        return None
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise ConnTimeout("timed out")
    return rem


def _tune_socket(sock):
    """Best-effort low-latency + large-buffer tuning (no-op where unsupported)."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass
    for opt in (getattr(socket, "SO_SNDBUF", None), getattr(socket, "SO_RCVBUF", None)):
        if opt is None:
            continue
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, SOCK_BUF)
        except Exception:
            pass
    return sock


class SockConn(object):
    """Byte stream over a socket (plain or TLS)."""

    kind = "tcp"

    def __init__(self, sock, initial=b"", timeout=None, kind=None):
        self.sock = sock
        self.buf = bytearray(initial)
        self.timeout = timeout
        self.closed = False
        self._close_lock = threading.Lock()
        self._send_lock = threading.Lock()
        if kind:
            self.kind = kind
        _tune_socket(self.sock)
        try:
            self.sock.settimeout(timeout)
        except Exception:
            pass

    def peername(self):
        try:
            return self.sock.getpeername()
        except Exception:
            return None

    def settimeout(self, t):
        self.timeout = t
        try:
            self.sock.settimeout(t)
        except Exception:
            pass

    def close(self):
        with self._close_lock:
            if self.closed:
                return
            self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass

    def _fail(self, exc):
        self.closed = True
        try:
            self.sock.close()
        except Exception:
            pass
        raise ConnectionClosed(str(exc) or exc.__class__.__name__)

    def sendall(self, data):
        if self.closed:
            raise ConnectionClosed("connection closed")
        view = memoryview(data)
        with self._send_lock:
            try:
                if view:
                    # socket.sendall accepts memoryview; keep timeouts intact
                    self.sock.sendall(view)
            except socket.timeout:
                raise ConnTimeout("send timed out")
            except (OSError, ValueError, ssl.SSLError) as e:
                self._fail(e)

    def _sock_recv(self, n, timeout=None):
        """Read at most n bytes straight from the socket (never from self.buf)."""
        if self.closed:
            raise ConnectionClosed("connection closed")
        eff = self.timeout if timeout is None else timeout
        try:
            if eff is None:
                self.sock.settimeout(None)
            else:
                self.sock.settimeout(max(0.001, eff))
            data = self.sock.recv(max(1, min(n, RECV_SIZE)))
        except socket.timeout:
            raise ConnTimeout("receive timed out")
        except (OSError, ValueError, ssl.SSLError) as e:
            self._fail(e)
        if not data:
            self.closed = True
            raise ConnectionClosed("peer closed connection")
        return data

    def recv_some(self, n, timeout=None):
        if self.buf:
            take = min(n, len(self.buf))
            out = bytes(self.buf[:take])
            del self.buf[:take]
            return out
        return self._sock_recv(n, timeout)

    def ensure_buffered(self, n, timeout=None):
        deadline = _mono_deadline(self.timeout if timeout is None else timeout)
        while len(self.buf) < n:
            chunk = self._sock_recv(n - len(self.buf), _remaining(deadline))
            self.buf += chunk

    def peek(self, n, timeout=None):
        self.ensure_buffered(n, timeout)
        return bytes(self.buf[:n])

    def recv_exact(self, n, timeout=None):
        self.ensure_buffered(n, timeout)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out


class WSConn(object):
    """WebSocket byte stream (binary frames) over SockConn."""

    def __init__(self, sock_conn, is_client=False):
        self.sock = sock_conn
        self.is_client = is_client
        inner_kind = getattr(sock_conn, "kind", "")
        self.kind = "wss" if inner_kind in ("wss", "tls", "https") else "ws"
        self.inbuf = bytearray()
        self.timeout = None
        self.closed = False
        self._send_lock = threading.Lock()
        self._close_lock = threading.Lock()

    def peername(self):
        return self.sock.peername()

    def settimeout(self, t):
        self.timeout = t
        self.sock.settimeout(t)

    def close(self):
        if self.closed:
            return
        self.closed = True
        if not self.sock.closed:
            try:
                self._raw_frame(0x8, b"")
            except Exception:
                pass
        self.sock.close()

    def _fail(self, exc):
        self.closed = True
        try:
            self.sock.close()
        except Exception:
            pass
        raise ConnectionClosed(str(exc) or exc.__class__.__name__)

    def _raw_frame(self, opcode, payload, mask=None, lock_held=False):
        payload = bytes(payload)
        if mask is None:
            mask = self.is_client
        hdr = bytearray()
        hdr.append(0x80 | (opcode & 0x0f))
        ln = len(payload)
        mbit = 0x80 if mask else 0
        if ln < 126:
            hdr.append(mbit | ln)
        elif ln < 65536:
            hdr.append(mbit | 126)
            hdr += struct.pack(">H", ln)
        else:
            hdr.append(mbit | 127)
            hdr += struct.pack(">Q", ln)
        if mask:
            key = os.urandom(4)
            hdr += key
            if ln:
                payload = _xor_buf(payload, (key * ((ln // 4) + 1))[:ln])
        frame = bytes(hdr) + payload
        if lock_held:
            self.sock.sendall(frame)
        else:
            with self._send_lock:
                self.sock.sendall(frame)

    def sendall(self, data):
        if self.closed:
            raise ConnectionClosed("connection closed")
        data = bytes(data)
        with self._send_lock:
            step = 4 * 1024 * 1024
            for i in range(0, max(1, len(data)), step):
                self._raw_frame(0x2, data[i:i + step], lock_held=True)

    def _read_one_frame(self, deadline):
        hdr = self.sock.recv_exact(2, _remaining(deadline))
        b0, b1 = hdr[0], hdr[1]
        opcode = b0 & 0x0f
        masked = bool(b1 & 0x80)
        ln = b1 & 0x7f
        if ln == 126:
            ln = struct.unpack(">H", self.sock.recv_exact(2, _remaining(deadline)))[0]
        elif ln == 127:
            ln = struct.unpack(">Q", self.sock.recv_exact(8, _remaining(deadline)))[0]
        if ln > 64 * 1024 * 1024:
            self._fail("websocket frame too large")
        key = self.sock.recv_exact(4, _remaining(deadline)) if masked else None
        payload = self.sock.recv_exact(ln, _remaining(deadline)) if ln else b""
        if masked and ln:
            payload = _xor_buf(payload, (key * ((ln // 4) + 1))[:ln])
        if opcode == 0x8:  # close
            self.closed = True
            self.sock.close()
            raise ConnectionClosed("websocket closed by peer")
        if opcode == 0x9:  # ping -> pong
            try:
                with self._send_lock:
                    self._raw_frame(0xA, payload, lock_held=True)
            except Exception:
                pass
            return False
        if opcode == 0xA:  # pong
            return False
        if opcode in (0x0, 0x1, 0x2):
            self.inbuf += payload
            return True
        return False

    def recv_some(self, n, timeout=None):
        if self.inbuf:
            take = min(n, len(self.inbuf))
            out = bytes(self.inbuf[:take])
            del self.inbuf[:take]
            return out
        if self.closed:
            raise ConnectionClosed("connection closed")
        eff = self.timeout if timeout is None else timeout
        deadline = _mono_deadline(eff)
        try:
            while not self.inbuf:
                if not self._read_one_frame(deadline):
                    continue
            take = min(n, len(self.inbuf))
            out = bytes(self.inbuf[:take])
            del self.inbuf[:take]
            return out
        except ConnectionClosed:
            raise
        except ConnTimeout:
            raise
        except TransportError:
            raise
        except Exception as e:
            self._fail(e)

    def recv_exact(self, n, timeout=None):
        deadline = _mono_deadline(self.timeout if timeout is None else timeout)
        out = bytearray()
        while len(out) < n:
            if self.inbuf:
                take = min(n - len(out), len(self.inbuf))
                out += self.inbuf[:take]
                del self.inbuf[:take]
                continue
            if self.closed:
                raise ConnectionClosed("connection closed")
            try:
                while not self.inbuf:
                    self._read_one_frame(deadline)
            except ConnectionClosed:
                raise
            except (ConnTimeout, TransportError):
                raise
            except Exception as e:
                self._fail(e)
        return bytes(out)


class PollServerConn(object):
    """Server side of an HTTP long-poll connection."""

    def __init__(self, listener, pid, on_close=None, kind="poll"):
        self.listener = listener
        self.pid = pid
        self.on_close = on_close
        self.kind = kind
        self.cond = threading.Condition()
        self.inbox = bytearray()
        self.outbox = bytearray()
        self.closed = False
        self.timeout = None
        self._close_notified = False

    def peername(self):
        return ("poll", self.pid[:8])

    def settimeout(self, t):
        self.timeout = t

    def push_in(self, data):
        with self.cond:
            if self.closed:
                return False
            self.inbox += data
            self.cond.notify_all()
            return True

    def get_chunk(self, wait):
        """Called by HTTP GET handler. Returns (status, data)."""
        with self.cond:
            if not self.outbox and not self.closed:
                self.cond.wait(max(0.01, wait))
            if self.outbox:
                take = min(len(self.outbox), 4 * 1024 * 1024)
                data = bytes(self.outbox[:take])
                del self.outbox[:take]
                return "data", data
            if self.closed:
                return "closed", b""
            return "timeout", b""

    def has_closed(self):
        with self.cond:
            return self.closed

    def sendall(self, data):
        with self.cond:
            if self.closed:
                raise ConnectionClosed("poll connection closed")
            self.outbox += data
            self.cond.notify_all()

    def recv_some(self, n, timeout=None):
        eff = self.timeout if timeout is None else timeout
        deadline = _mono_deadline(eff)
        with self.cond:
            while not self.inbox:
                if self.closed:
                    raise ConnectionClosed("poll connection closed")
                if deadline is None:
                    self.cond.wait(0.5)
                else:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise ConnTimeout("poll receive timed out")
                    self.cond.wait(min(rem, 0.5))
            take = min(n, len(self.inbox))
            out = bytes(self.inbox[:take])
            del self.inbox[:take]
            return out

    def recv_exact(self, n, timeout=None):
        deadline = _mono_deadline(self.timeout if timeout is None else timeout)
        out = bytearray()
        while len(out) < n:
            with self.cond:
                while len(self.inbox) < (n - len(out)):
                    if self.closed:
                        if self.inbox:
                            break
                        raise ConnectionClosed("poll connection closed")
                    if deadline is None:
                        self.cond.wait(0.5)
                    else:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            raise ConnTimeout("poll receive timed out")
                        self.cond.wait(min(rem, 0.5))
                need = n - len(out)
                take = min(need, len(self.inbox))
                out += self.inbox[:take]
                del self.inbox[:take]
                if self.closed and len(out) < n:
                    raise ConnectionClosed("poll connection closed")
        return bytes(out)

    def close(self):
        with self.cond:
            if self.closed:
                return
            self.closed = True
            self.inbox.clear()
            self.outbox.clear()
            self.cond.notify_all()
            notify = not self._close_notified
            self._close_notified = True
        if notify and self.on_close:
            try:
                self.on_close(self)
            except Exception:
                pass


class PollClientConn(object):
    """Client side of the HTTP long-poll transport."""

    def __init__(self, scheme, host, port, basepath, headers=None, label=""):
        self.scheme = scheme
        self.kind = "polltls" if scheme in ("https", "polltls", "polls") else "poll"
        self.host = host
        self.port = port
        self.basepath = (basepath or "").rstrip("/")
        self.headers = dict(headers or {})
        self.label = label
        self.pid = os.urandom(16).hex()
        self.cond = threading.Condition()
        self.outbox = bytearray()
        self.inbox = bytearray()
        self.closed = False
        self.timeout = None
        self.started = False
        self._channels = []
        self._channels_lock = threading.Lock()
        self._fail_reason = ""
        self._created = threading.Event()

    def peername(self):
        return ("poll", "%s:%s" % (self.host, self.port))

    def settimeout(self, t):
        self.timeout = t

    def start(self):
        if self.started:
            return
        self.started = True
        threading.Thread(target=self._sender_loop, name="poll-send", daemon=True).start()
        threading.Thread(target=self._receiver_loop, name="poll-recv", daemon=True).start()

    def _new_channel(self):
        ch = _HTTPChannel(self.scheme, self.host, self.port)
        with self._channels_lock:
            self._channels.append(ch)
        return ch

    def _close_channels(self):
        with self._channels_lock:
            chans = list(self._channels)
            self._channels = []
        for ch in chans:
            try:
                ch.close()
            except Exception:
                pass

    def _fail(self, reason):
        with self.cond:
            if self.closed:
                return
            self.closed = True
            self._fail_reason = str(reason)
            self.inbox.clear()
            self.outbox.clear()
            self.cond.notify_all()
        self._created.set()
        self._close_channels()

    def close(self):
        with self.cond:
            already = self.closed
            self.closed = True
            self.cond.notify_all()
        self._close_channels()
        if not already and self.started:
            pid = self.pid
            scheme, host, port, base = self.scheme, self.host, self.port, self.basepath
            headers = dict(self.headers)
            def _bye():
                try:
                    ch = _HTTPChannel(scheme, host, port)
                    try:
                        ch.request("POST", base + "/sm/p/close?pid=" + pid, b"", headers, timeout=5)
                    finally:
                        ch.close()
                except Exception:
                    pass
            threading.Thread(target=_bye, daemon=True).start()

    def sendall(self, data):
        with self.cond:
            if self.closed:
                raise ConnectionClosed(self._fail_reason or "poll connection closed")
            self.outbox += data
            self.cond.notify_all()

    def recv_some(self, n, timeout=None):
        eff = self.timeout if timeout is None else timeout
        deadline = _mono_deadline(eff)
        with self.cond:
            while not self.inbox:
                if self.closed:
                    raise ConnectionClosed(self._fail_reason or "poll connection closed")
                if deadline is None:
                    self.cond.wait(0.5)
                else:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise ConnTimeout("poll receive timed out")
                    self.cond.wait(min(rem, 0.5))
            take = min(n, len(self.inbox))
            out = bytes(self.inbox[:take])
            del self.inbox[:take]
            return out

    def recv_exact(self, n, timeout=None):
        deadline = _mono_deadline(self.timeout if timeout is None else timeout)
        out = bytearray()
        while len(out) < n:
            with self.cond:
                while not self.inbox and not self.closed:
                    if deadline is None:
                        self.cond.wait(0.5)
                    else:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            raise ConnTimeout("poll receive timed out")
                        self.cond.wait(min(rem, 0.5))
                if not self.inbox and self.closed:
                    raise ConnectionClosed(self._fail_reason or "poll connection closed")
                take = min(n - len(out), len(self.inbox))
                out += self.inbox[:take]
                del self.inbox[:take]
        return bytes(out)

    def _sender_loop(self):
        ch = None
        path = self.basepath + "/sm/p/put?pid=" + self.pid
        try:
            ch = self._new_channel()
            while True:
                with self.cond:
                    while not self.outbox and not self.closed:
                        self.cond.wait(0.5)
                    if self.closed:
                        break
                    take = min(len(self.outbox), POLL_BATCH)
                    chunk = bytes(self.outbox[:take])
                    del self.outbox[:take]
                hdrs = dict(self.headers)
                hdrs["Content-Type"] = "application/octet-stream"
                hdrs["X-SafeMessenger"] = POLL_VALUE
                try:
                    status, _, _ = ch.request("POST", path, chunk, hdrs, timeout=CONNECT_TIMEOUT + 30)
                except Exception as e:
                    self._fail("poll send failed: %s" % e)
                    break
                if status not in (200, 204):
                    self._fail("poll send rejected: HTTP %s" % status)
                    break
                self._created.set()
        finally:
            self._created.set()
            if ch:
                ch.close()

    def _receiver_loop(self):
        ch = None
        path = self.basepath + "/sm/p/get?pid=" + self.pid
        try:
            self._created.wait(10.0)
            ch = self._new_channel()
            while True:
                with self.cond:
                    if self.closed:
                        break
                hdrs = dict(self.headers)
                hdrs["X-SafeMessenger"] = POLL_VALUE
                try:
                    status, _, body = ch.request("GET", path, None, hdrs, timeout=POLL_WAIT + 20)
                except Exception as e:
                    self._fail("poll receive failed: %s" % e)
                    break
                if status == 200:
                    if body:
                        with self.cond:
                            if self.closed:
                                break
                            self.inbox += body
                            self.cond.notify_all()
                elif status == 204:
                    continue
                elif status in (404, 410):
                    self._fail("poll session ended")
                    break
                else:
                    self._fail("poll receive rejected: HTTP %s" % status)
                    break
        finally:
            if ch:
                ch.close()


class _HTTPChannel(object):
    """Minimal persistent HTTP(S) client channel."""

    def __init__(self, scheme, host, port, timeout=CONNECT_TIMEOUT + 10):
        self.scheme = "https" if scheme in ("https", "wss", "polltls", "polls") else "http"
        self.host = host
        self.port = int(port)
        self.timeout = timeout
        self.conn = None
        self.lock = threading.Lock()

    def _connect(self):
        if self.scheme == "https":
            ctx = _insecure_tls_context()
            c = http_client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ctx)
        else:
            c = http_client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        c.connect()
        return c

    def request(self, method, path, body=None, headers=None, timeout=None):
        with self.lock:
            if timeout is not None:
                self.timeout = max(1.0, float(timeout))
            try:
                if self.conn is None:
                    self.conn = self._connect()
                conn = self.conn
                conn.timeout = self.timeout
                if conn.sock is not None:
                    conn.sock.settimeout(self.timeout)
                conn.request(method, path, body=body, headers=headers or {})
                resp = conn.getresponse()
                data = resp.read()
                status = resp.status
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                if resp.will_close or hdrs.get("connection", "").lower() == "close":
                    self.close()
                return status, hdrs, data
            except Exception:
                self.close()
                raise

    def close(self):
        try:
            if self.conn is not None:
                if self.conn.sock is not None:
                    try:
                        self.conn.sock.close()
                    except Exception:
                        pass
                self.conn.close()
        except Exception:
            pass
        self.conn = None


_CLIENT_INSECURE_CTX = None
_CLIENT_INSECURE_LOCK = threading.Lock()


def _insecure_tls_context():
    """Transport TLS here is opportunistic (self-signed certs on LAN); all
    real authentication is the end-to-end Ed25519 + hybrid KEM handshake."""
    global _CLIENT_INSECURE_CTX
    with _CLIENT_INSECURE_LOCK:
        if _CLIENT_INSECURE_CTX is None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            except Exception:
                pass
            _CLIENT_INSECURE_CTX = ctx
        return _CLIENT_INSECURE_CTX


def _client_tcp_connect(host, port, timeout=CONNECT_TIMEOUT):
    last = None
    for af, st, pr, cn, sa in socket.getaddrinfo(host, int(port), 0, socket.SOCK_STREAM):
        s = None
        try:
            s = socket.socket(af, st, pr)
            s.settimeout(timeout)
            _tune_socket(s)
            s.connect(sa)
            return s
        except Exception as e:
            last = e
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
    raise last or OSError("could not connect")


def _client_tls_connect(host, port, timeout=CONNECT_TIMEOUT):
    raw = _client_tcp_connect(host, port, timeout)
    try:
        raw.settimeout(timeout)
        tls = _insecure_tls_context().wrap_socket(raw, server_hostname=host)
        return tls
    except Exception:
        try:
            raw.close()
        except Exception:
            pass
        raise


def _ws_connect(host, port, use_tls, basepath, headers, timeout):
    raw = _client_tls_connect(host, port, timeout) if use_tls else _client_tcp_connect(host, port, timeout)
    conn = SockConn(raw, timeout=timeout, kind="wss" if use_tls else "ws")
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        base = (basepath or "").rstrip("/")
        default_port = 443 if use_tls else 80
        host_hdr = host if int(port) == default_port else "%s:%s" % (host, port)
        lines = [
            "GET %s/sm/ws HTTP/1.1" % base,
            "Host: %s" % host_hdr,
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: %s" % key,
            "Sec-WebSocket-Version: 13",
            "User-Agent: safe-mesenger/1",
            "Cache-Control: no-cache",
        ]
        for k, v in (headers or {}).items():
            if k.lower() not in ("host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version"):
                lines.append("%s: %s" % (k, v))
        conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        # Read response head byte-by-byte so no frame bytes are swallowed.
        head = b""
        deadline = _mono_deadline(timeout)
        while b"\r\n\r\n" not in head:
            if len(head) > 32768:
                raise TransportError("ws handshake response too large")
            head += conn.recv_exact(1, _remaining(deadline))
        head_text = head.decode("latin-1")
        status_line = head_text.split("\r\n", 1)[0]
        if " 101 " not in (status_line + " "):
            raise TransportError("ws upgrade refused: %s" % status_line)
        expect = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        if expect not in head_text:
            raise TransportError("bad websocket accept")
        conn.settimeout(None)
        ws = WSConn(conn, is_client=True)
        return ws
    except Exception:
        conn.close()
        raise


def _http_poll_connect(scheme, host, port, basepath, headers, timeout):
    conn = PollClientConn(scheme, host, port, basepath, headers)
    conn.start()
    return conn


def _connect_candidate(cand, timeout=CONNECT_TIMEOUT):
    kind = cand["kind"]
    host, port = cand["host"], int(cand["port"])
    if kind == "tcp":
        sock = _client_tcp_connect(host, port, timeout)
        return SockConn(sock, timeout=timeout, kind="tcp")
    if kind == "tls":
        tls = _client_tls_connect(host, port, timeout)
        return SockConn(tls, timeout=timeout, kind="tls")
    if kind in ("ws", "wss"):
        return _ws_connect(host, port, kind == "wss", cand.get("base", ""), TUNNEL_HEADERS, timeout)
    if kind in ("poll", "polltls"):
        scheme = "https" if kind == "polltls" else "http"
        return _http_poll_connect(scheme, host, port, cand.get("base", ""), TUNNEL_HEADERS, timeout)
    raise TransportError("unknown transport kind %r" % kind)


def parse_target_candidates(target):
    """Turn a user supplied peer address into an ordered candidate list.

    Accepted forms:
        host:port / host              -> tcp, tls, ws, poll (and :80/:443 variants)
        tcp://host:port, tls://host:port
        http://host[:port][/base]     -> ws, poll
        https://host[:port][/base]    -> wss, polltls
        ws://, wss://, poll://, polls://
    """
    t = str(target).strip()
    if not t:
        raise ValueError("empty target")
    cands = []
    if "://" in t:
        u = urllib.parse.urlsplit(t)
        scheme = (u.scheme or "").lower()
        host = u.hostname
        if not host:
            raise ValueError("target has no host")
        try:
            port = u.port
        except ValueError:
            raise ValueError("bad port")
        base = (u.path or "").rstrip("/")
        if scheme in ("tcp", "tls"):
            cands.append({"kind": scheme, "host": host, "port": port or DEFAULT_PORT, "base": "", "target": t})
        elif scheme in ("http", "ws"):
            p = port or 80
            cands.append({"kind": "ws", "host": host, "port": p, "base": base, "target": t})
            cands.append({"kind": "poll", "host": host, "port": p, "base": base, "target": t})
        elif scheme in ("https", "wss"):
            p = port or 443
            cands.append({"kind": "wss", "host": host, "port": p, "base": base, "target": t})
            cands.append({"kind": "polltls", "host": host, "port": p, "base": base, "target": t})
        elif scheme == "poll":
            cands.append({"kind": "poll", "host": host, "port": port or 80, "base": base, "target": t})
        elif scheme in ("polls", "polltls"):
            cands.append({"kind": "polltls", "host": host, "port": port or 443, "base": base, "target": t})
        else:
            raise ValueError("unsupported scheme %r" % scheme)
        return cands
    # bare host[:port], including [ipv6]:port
    host = None
    port = None
    if t.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", t)
        if not m:
            raise ValueError("bad IPv6 target")
        host = m.group(1)
        port = int(m.group(2)) if m.group(2) else None
    elif t.count(":") == 1:
        h, p = t.rsplit(":", 1)
        if p.isdigit():
            host, port = h, int(p)
        else:
            host = t
    elif t.count(":") > 1:
        host = t  # bare IPv6
    else:
        host = t
    if port is None:
        port = DEFAULT_PORT
        for p in (port, 443, 80):
            cands.append({"kind": "tcp", "host": host, "port": p, "base": "", "target": t})
            cands.append({"kind": "tls", "host": host, "port": p, "base": "", "target": t})
            cands.append({"kind": "ws", "host": host, "port": p, "base": "", "target": t})
            cands.append({"kind": "poll", "host": host, "port": p, "base": "", "target": t})
        return cands
    for kind in ("tcp", "tls", "ws", "poll", "wss", "polltls"):
        cands.append({"kind": kind, "host": host, "port": port, "base": "", "target": t})
    return cands


_HTTP_REASONS = {
    101: "Switching Protocols", 200: "OK", 204: "No Content", 206: "Partial Content",
    400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
    405: "Method Not Allowed", 408: "Request Timeout", 409: "Conflict", 411: "Length Required",
    413: "Payload Too Large", 416: "Range Not Satisfiable", 429: "Too Many Requests",
    500: "Internal Server Error", 501: "Not Implemented", 503: "Service Unavailable",
}


class HTTPRequest(object):
    def __init__(self, conn, method, target, version, headers):
        self.conn = conn
        self.method = method
        self.target = target
        u = urllib.parse.urlsplit(target)
        self.path = u.path or "/"
        self.query = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        self.version = version
        self.headers = headers
        self._body_read = False
        self.responded = False
        self.close_after = False
        self.upgraded = False
        self.hijacked = False

    def q(self, name, default=""):
        vals = self.query.get(name)
        return vals[0] if vals else default

    def header(self, name, default=""):
        return self.headers.get(name.lower(), default)

    def wants_keepalive(self):
        if self.version.upper() == "HTTP/1.0":
            return self.header("connection").lower() == "keep-alive"
        return self.header("connection").lower() != "close"

    def content_length(self):
        raw = self.header("content-length", "").strip()
        if not raw:
            return 0
        try:
            n = int(raw)
        except ValueError:
            raise TransportError("bad Content-Length")
        if n < 0:
            raise TransportError("bad Content-Length")
        return n

    def read_body(self, limit=MAX_HTTP_BODY):
        if self._body_read:
            return b""
        self._body_read = True
        if self.header("transfer-encoding").lower() == "chunked":
            raise TransportError("chunked request bodies are not supported")
        n = self.content_length()
        if n > limit:
            raise TransportError("request body too large")
        if n == 0:
            return b""
        return self.conn.recv_exact(n)

    def json(self):
        raw = self.read_body()
        if not raw:
            return {}
        obj = json.loads(raw.decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError("JSON object expected")
        return obj

    def discard_body(self):
        if self._body_read:
            return
        self._body_read = True
        n = self.content_length()
        left = n
        while left > 0:
            chunk = self.conn.recv_exact(min(left, 262144))
            left -= len(chunk)

    def respond(self, status, body=b"", ctype="application/json; charset=utf-8", headers=None, keep=None):
        if self.responded:
            return
        self.responded = True
        if isinstance(body, str):
            body = body.encode("utf-8")
        if keep is None:
            keep = self.wants_keepalive()
        if not keep:
            self.close_after = True
        lines = ["HTTP/1.1 %d %s" % (status, _HTTP_REASONS.get(status, "OK"))]
        if ctype and status not in (204, 304):
            lines.append("Content-Type: %s" % ctype)
        if status not in (204, 304):
            lines.append("Content-Length: %d" % len(body))
        elif status == 204:
            pass
        lines.append("Connection: %s" % ("keep-alive" if keep else "close"))
        for k, v in (headers or {}).items():
            lines.append("%s: %s" % (k, v))
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        payload = head + (body if (self.method != "HEAD" and status not in (204, 304)) else b"")
        self.conn.sendall(payload)

    def respond_json(self, obj, status=200, headers=None):
        self.respond(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                     "application/json; charset=utf-8", headers)

    def start_stream(self, status, ctype, headers=None):
        """Write response headers for SSE / streaming and return nothing."""
        if self.responded:
            return
        self.responded = True
        self.hijacked = True
        self.close_after = True
        lines = ["HTTP/1.1 %d %s" % (status, _HTTP_REASONS.get(status, "OK")),
                 "Content-Type: %s" % ctype,
                 "Cache-Control: no-cache",
                 "Connection: close"]
        for k, v in (headers or {}).items():
            lines.append("%s: %s" % (k, v))
        self.conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))


def read_http_request(conn, timeout=HTTP_IDLE):
    eff = timeout
    line = bytearray()
    while not line.endswith(b"\r\n"):
        if len(line) > 8192:
            raise TransportError("request line too long")
        line += conn.recv_exact(1, eff)
        eff = timeout
    try:
        text = bytes(line[:-2]).decode("latin-1")
    except Exception:
        raise TransportError("bad request line")
    parts = text.split(" ")
    if len(parts) < 2:
        raise TransportError("bad request line")
    method, target = parts[0].upper(), parts[1]
    version = parts[2] if len(parts) > 2 else "HTTP/1.0"
    headers = {}
    total = len(line)
    while True:
        h = bytearray()
        while not h.endswith(b"\r\n"):
            total += 1
            if total > 65536:
                raise TransportError("headers too large")
            h += conn.recv_exact(1, eff)
        if bytes(h) == b"\r\n":
            break
        k, sep, v = bytes(h[:-2]).partition(b":")
        if sep:
            headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
    return HTTPRequest(conn, method, target, version, headers)


class Listener(object):
    """One port that auto-detects raw TCP, TLS, HTTP(S) WebSocket, HTTP(S)
    long-poll and serves the browser GUI."""

    def __init__(self, app, port, host="0.0.0.0", strict_port=False):
        self.app = app
        self.requested_port = int(port)
        self.port = None
        self.sock = None
        self.tls_ctx = None
        self.running = False
        self.polls = {}
        self.polls_lock = threading.Lock()
        self._accept_thread = None
        self._conn_threads = []

    def start(self, cert_path, key_path):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        except Exception:
            pass
        ctx.load_cert_chain(cert_path, key_path)
        self.tls_ctx = ctx
        s = None
        last_err = None
        max_tries = 1 if self.app.args.strict_port else 25
        for port in range(self.requested_port, self.requested_port + max_tries):
            s = self._bind(port)
            if s is not None:
                try:
                    self.port = s.getsockname()[1]
                except Exception:
                    self.port = port
                break
            last_err = sys.exc_info()[1]
        if s is None:
            raise OSError("could not bind port near %d: %s" % (self.requested_port, last_err))
        self.sock = s
        self.running = True
        self._accept_thread = threading.Thread(target=self._accept_loop, name="accept", daemon=True)
        self._accept_thread.start()

    def _bind(self, port):
        candidates = []
        if socket.has_ipv6:
            candidates.append((socket.AF_INET6, "::"))
        candidates.append((socket.AF_INET, "0.0.0.0"))
        for af, addr in candidates:
            s = None
            try:
                s = socket.socket(af, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if af == socket.AF_INET6:
                    try:
                        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                    except Exception:
                        pass
                s.bind((addr, port))
                s.listen(128)
                s.settimeout(0.5)
                return s
            except OSError:
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
        return None

    def stop(self):
        self.running = False
        try:
            if self.sock is not None:
                self.sock.close()
        except Exception:
            pass
        with self.polls_lock:
            conns = list(self.polls.values())
            self.polls.clear()
        for c in conns:
            try:
                c.close()
            except Exception:
                pass

    def _accept_loop(self):
        while self.running:
            try:
                client, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self.running:
                    time.sleep(0.05)
                continue
            except Exception:
                continue
            t = threading.Thread(target=self._handle_conn, args=(client, addr), daemon=True)
            t.start()

    def _drop_poll(self, pid):
        with self.polls_lock:
            self.polls.pop(pid, None)

    def _handle_conn(self, sock, addr):
        try:
            try:
                sock.settimeout(10)
                _tune_socket(sock)
                first = sock.recv(1, socket.MSG_PEEK)
            except Exception:
                try:
                    sock.close()
                except Exception:
                    pass
                return
            if not first:
                sock.close()
                return
            if first == b"\x16":
                try:
                    tls = self.tls_ctx.wrap_socket(sock, server_side=True)
                except Exception:
                    try:
                        sock.close()
                    except Exception:
                        pass
                    return
                conn = SockConn(tls, kind="tls")
            else:
                conn = SockConn(sock, kind="tcp")
            try:
                head = conn.peek(8, timeout=10)
            except Exception:
                conn.close()
                return
            if head == APP_MAGIC:
                conn.settimeout(None)
                self.app.handle_app_conn(conn, incoming=True)
                return
            if any(head.startswith(m) for m in (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ")):
                self._http_loop(conn)
                return
            conn.close()
        except Exception as e:
            if self.app.args.verbose:
                self.app.log("listener conn error: %s" % e)

    def _http_loop(self, conn):
        first = True
        keep_open = False
        try:
            while self.running and not conn.closed:
                try:
                    req = read_http_request(conn, timeout=(HTTP_IDLE if not first else 15.0))
                except ConnTimeout:
                    break
                except ConnectionClosed:
                    break
                except TransportError:
                    try:
                        req2 = None
                        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    except Exception:
                        pass
                    break
                first = False
                action = "continue"
                try:
                    action = self._http_handle(req)
                except ConnectionClosed:
                    break
                except ConnTimeout:
                    action = "close"
                except Exception as e:
                    if self.app.args.verbose:
                        self.app.log("http handler error: %s" % e)
                    try:
                        if not req.responded:
                            if not req._body_read:
                                try:
                                    req.discard_body()
                                except Exception:
                                    action = "close"
                            req.respond_json({"error": "internal error"}, 500)
                    except Exception:
                        pass
                    action = "continue" if not req.close_after else "close"
                if action == "upgraded":
                    # Ownership of the socket passed to the WebSocket connection.
                    keep_open = True
                    break
                if action in ("close", "hijacked") or req.hijacked or req.close_after or conn.closed:
                    break
        finally:
            if not keep_open:
                conn.close()

    def _http_handle(self, req):
        path = req.path
        if path == "/sm/ws" and req.method == "GET":
            key = req.header("sec-websocket-key")
            if not key:
                req.respond_json({"error": "missing websocket key"}, 400)
                return "close"
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            head = ("HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Accept: %s\r\n\r\n" % accept)
            req.conn.sendall(head.encode("latin-1"))
            req.responded = True
            req.upgraded = True
            ws_conn = req.conn
            ws_conn.settimeout(None)
            ws = WSConn(ws_conn, is_client=False)
            threading.Thread(target=self.app.handle_app_conn, args=(ws,), kwargs={"incoming": True}, daemon=True).start()
            return "upgraded"

        if path == "/sm/p/put" and req.method == "POST":
            pid = req.q("pid")
            if not re.match(r"^[0-9a-f]{16,64}$", pid):
                req.respond_json({"error": "bad poll id"}, 400)
                return "close" if req.close_after else "continue"
            with self.polls_lock:
                pc = self.polls.get(pid)
                created = False
                if pc is None or pc.has_closed():
                    pc = PollServerConn(self, pid, on_close=lambda c: self._drop_poll(c.pid),
                                        kind="polltls" if getattr(req.conn, "kind", "") == "tls" else "poll")
                    self.polls[pid] = pc
                    created = True
            if created:
                threading.Thread(target=self.app.handle_app_conn, args=(pc,), kwargs={"incoming": True}, daemon=True).start()
            n = req.content_length()
            if n > 8 * 1024 * 1024:
                req.respond_json({"error": "poll chunk too large"}, 413)
                req.close_after = True
                return "close"
            req._body_read = True
            body = req.conn.recv_exact(n) if n else b""
            if not pc.push_in(body):
                req.respond_json({"error": "poll session closed"}, 410)
                return "continue" if not req.close_after else "close"
            req.respond(204, b"", None)
            return "continue" if not req.close_after else "close"

        if path == "/sm/p/get" and req.method == "GET":
            pid = req.q("pid")
            with self.polls_lock:
                pc = self.polls.get(pid)
            if pc is None:
                req.respond_json({"error": "no such poll session"}, 404)
                return "continue" if not req.close_after else "close"
            status, data = pc.get_chunk(POLL_WAIT)
            if status == "data":
                req.respond(200, data, "application/octet-stream", {POLL_MARK: POLL_VALUE})
            elif status == "closed":
                req.respond_json({"error": "closed"}, 410)
            else:
                req.respond(204, b"", None)
            return "continue" if not req.close_after else "close"

        if path == "/sm/p/close" and req.method == "POST":
            pid = req.q("pid")
            req.discard_body()
            with self.polls_lock:
                pc = self.polls.get(pid)
            if pc is not None:
                pc.close()
            req.respond(204, b"", None)
            return "continue" if not req.close_after else "close"

        if path == "/sm/health":
            req.respond_json({"app": PROTO_APP, "version": APP_VERSION, "ok": True})
            return "continue" if not req.close_after else "close"

        # Everything else belongs to the GUI / web API layer.
        return self.app.http_dispatch(req)


# ===========================================================================
# Identity, at-rest encrypted SQLite store
# ===========================================================================
class Identity(object):
    def __init__(self, home, name=None):
        self.home = home
        self.path = os.path.join(home, "identity.json")
        data = None
        try:
            if os.path.exists(self.path):
                with open(self.path, "r", encoding="utf-8") as f:
                    data = json.load(f)
        except Exception as e:
            raise RuntimeError("cannot read identity file %s: %s" % (self.path, e))
        created = False
        if not data:
            created = True
            data = {
                "v": 1,
                "ed_seed": b64e(os.urandom(32)),
                "x_priv": b64e(os.urandom(32)),
                "kem_seed": b64e(os.urandom(64)),
                "name": (name or clean_hostname())[:MAX_NAME] or "device",
                "instance_id": os.urandom(16).hex(),
                "created": time.time(),
            }
        self.ed_seed = b64d(data["ed_seed"], 64)
        if len(self.ed_seed) != 32:
            raise RuntimeError("identity ed_seed must be 32 bytes")
        self.x_priv = b64d(data["x_priv"], 64)
        if len(self.x_priv) != 32:
            raise RuntimeError("identity x_priv must be 32 bytes")
        self.kem_seed = b64d(data["kem_seed"], 128)
        if len(self.kem_seed) != 64:
            raise RuntimeError("identity kem_seed must be 64 bytes")
        self.name = str(data.get("name") or clean_hostname())[:MAX_NAME] or "device"
        if name:
            self.name = str(name)[:MAX_NAME] or self.name
        self.instance_id = str(data.get("instance_id") or os.urandom(16).hex())
        if created:
            data["instance_id"] = self.instance_id
            data["name"] = self.name
            self._save_data(data)
        elif name and name != data.get("name"):
            data["name"] = self.name
            self._save_data(data)
        self.id_pub = ed25519_public(self.ed_seed)
        self.x_pub = x25519_public(self.x_priv)
        self.kem_ek, self.kem_dk = _KML_KEM_768.key_derive(self.kem_seed)
        self.bundle = self.id_pub + self.x_pub + self.kem_ek
        self.fp = hashlib.sha256(b"SM-ID-v1" + self.bundle).hexdigest()[:32]
        self._data = data

    def _save_data(self, data):
        os.makedirs(self.home, mode=0o700, exist_ok=True)
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except Exception:
            pass

    def set_name(self, name):
        name = str(name).strip()[:MAX_NAME]
        if not name:
            raise ValueError("name cannot be empty")
        self.name = name
        self._data["name"] = name
        self._save_data(self._data)

    def public(self):
        return {
            "fp": self.fp,
            "name": self.name,
            "id": b64e(self.id_pub),
            "x": b64e(self.x_pub),
            "kem_sha256": hashlib.sha256(self.kem_ek).hexdigest()[:16],
            "instance_id": self.instance_id,
        }


def compute_safety_number(bundle_a, bundle_b):
    """Symmetric safety number for two identity bundles (id_pub+x_pub+kem_ek)."""
    def enc(b):
        return canonical_json({"id": b64e(b[:32]), "x": b64e(b[32:64]), "kem": b64e(b[64:])})
    parts = sorted([enc(bundle_a), enc(bundle_b)])
    digest = hashlib.sha512(b"SM-SAFETY-NUMBER-v1" + parts[0] + b"\n" + parts[1]).digest()
    groups = []
    for i in range(12):
        groups.append("%05d" % (int.from_bytes(digest[i * 4:i * 4 + 4], "big") % 100000))
    return " ".join(groups[:6]) + "\n" + " ".join(groups[6:]), digest.hex()


class Store(object):
    """SQLite persistence. Message payloads and transfer metadata are encrypted
    at rest with a key derived from the identity's Ed25519 seed."""

    def __init__(self, home, identity):
        self.home = home
        self.db_path = os.path.join(home, "state.db")
        self.key = _store_key_from_identity(identity.ed_seed)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA busy_timeout=5000")
        except Exception:
            pass
        with self.lock:
            self.conn.executescript("""
                CREATE TABLE IF NOT EXISTS settings(
                    key TEXT PRIMARY KEY, value TEXT);
                CREATE TABLE IF NOT EXISTS peers(
                    fp TEXT PRIMARY KEY, id_pub BLOB, x_pub BLOB, kem_pub BLOB,
                    name TEXT, verified INTEGER DEFAULT 0, blocked INTEGER DEFAULT 0,
                    alert TEXT DEFAULT '', first_seen REAL, last_seen REAL,
                    safety TEXT, instance_id TEXT DEFAULT '');
                CREATE TABLE IF NOT EXISTS addresses(
                    target TEXT PRIMARY KEY, fp TEXT, enabled INTEGER DEFAULT 1,
                    auto INTEGER DEFAULT 0, last_ok REAL, fail_count INTEGER DEFAULT 0);
                CREATE TABLE IF NOT EXISTS messages(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    msg_id TEXT UNIQUE NOT NULL, fp TEXT, direction TEXT,
                    kind TEXT, status TEXT, ts REAL, payload BLOB);
                CREATE INDEX IF NOT EXISTS idx_messages_fp ON messages(fp, ts);
                CREATE TABLE IF NOT EXISTS local_files(
                    id TEXT PRIMARY KEY, path TEXT, name TEXT, size INTEGER,
                    mime TEXT, ts REAL);
                CREATE TABLE IF NOT EXISTS transfers(
                    bid TEXT PRIMARY KEY, fp TEXT, direction TEXT, status TEXT,
                    meta BLOB, created REAL, updated REAL);
            """)
            self.conn.commit()
        try:
            os.chmod(self.db_path, 0o600)
        except Exception:
            pass

    def close(self):
        with self.lock:
            try:
                self.conn.commit()
                self.conn.close()
            except Exception:
                pass

    # --- settings ----------------------------------------------------------
    def settings_get(self, key, default=None):
        with self.lock:
            row = self.conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except Exception:
            return default

    def settings_set(self, key, value):
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",
                              (key, json.dumps(value, ensure_ascii=False)))
            self.conn.commit()

    # --- addresses ---------------------------------------------------------
    def upsert_address(self, target, fp=None, enabled=True, auto=False, touch_ok=False):
        with self.lock:
            row = self.conn.execute("SELECT * FROM addresses WHERE target=?", (target,)).fetchone()
            if row is None:
                self.conn.execute(
                    "INSERT INTO addresses(target, fp, enabled, auto, last_ok, fail_count) VALUES(?,?,?,?,?,0)",
                    (target, fp, 1 if enabled else 0, 1 if auto else 0, time.time() if touch_ok else 0))
            else:
                new_fp = fp if fp is not None else row["fp"]
                self.conn.execute(
                    "UPDATE addresses SET fp=?, enabled=?, auto=?, last_ok=?, fail_count=? WHERE target=?",
                    (new_fp, 1 if enabled else 0, 1 if auto else 0,
                     time.time() if touch_ok else row["last_ok"], row["fail_count"], target))
            self.conn.commit()

    def list_addresses(self, fp=None, enabled_only=False):
        with self.lock:
            q = "SELECT * FROM addresses"
            args = []
            conds = []
            if fp is not None:
                conds.append("fp=?")
                args.append(fp)
            if enabled_only:
                conds.append("enabled=1")
            if conds:
                q += " WHERE " + " AND ".join(conds)
            q += " ORDER BY auto ASC, target ASC"
            rows = self.conn.execute(q, args).fetchall()
        return [dict(r) for r in rows]

    def set_address_enabled(self, target, enabled):
        with self.lock:
            self.conn.execute("UPDATE addresses SET enabled=? WHERE target=?", (1 if enabled else 0, target))
            self.conn.commit()

    def remove_address(self, target):
        with self.lock:
            self.conn.execute("DELETE FROM addresses WHERE target=?", (target,))
            self.conn.commit()

    def address_ok(self, target, fp):
        with self.lock:
            self.conn.execute(
                "UPDATE addresses SET fp=?, last_ok=?, fail_count=0 WHERE target=?",
                (fp, time.time(), target))
            self.conn.commit()

    def address_fail(self, target):
        with self.lock:
            self.conn.execute("UPDATE addresses SET fail_count=fail_count+1 WHERE target=?", (target,))
            self.conn.commit()

    # --- peers -------------------------------------------------------------
    def _peer_row(self, row):
        if row is None:
            return None
        d = dict(row)
        d["bundle"] = bytes(d["id_pub"]) + bytes(d["x_pub"]) + bytes(d["kem_pub"])
        d["verified"] = bool(d["verified"])
        d["blocked"] = bool(d["blocked"])
        return d

    def get_peer(self, fp):
        with self.lock:
            row = self.conn.execute("SELECT * FROM peers WHERE fp=?", (fp,)).fetchone()
        return self._peer_row(row)

    def list_peers(self):
        with self.lock:
            rows = self.conn.execute("SELECT * FROM peers ORDER BY last_seen DESC").fetchall()
        return [self._peer_row(r) for r in rows]

    def find_peer_by_name(self, name):
        name_l = str(name).strip().lower()
        peers = self.list_peers()
        exact = [p for p in peers if (p["name"] or "").lower() == name_l or p["fp"].lower() == name_l]
        if exact:
            return exact[0]
        pref = [p for p in peers if p["fp"].lower().startswith(name_l) or (p["name"] or "").lower().startswith(name_l)]
        if len(pref) == 1:
            return pref[0]
        if len(pref) > 1:
            raise ValueError("ambiguous peer %r (matches %d)" % (name, len(pref)))
        return None

    def trust_peer_identity(self, bundle, name, instance_id):
        """TOFU: returns (ok, peer_dict, reason). Rejects identity changes."""
        fp = hashlib.sha256(b"SM-ID-v1" + bundle).hexdigest()[:32]
        existing = self.get_peer(fp)
        if existing:
            old_bundle = existing["bundle"]
            if old_bundle != bundle:
                return False, None, "identity key mismatch"
            with self.lock:
                self.conn.execute(
                    "UPDATE peers SET name=?, last_seen=?, instance_id=? WHERE fp=?",
                    ((name or existing["name"])[:MAX_NAME], time.time(), instance_id or "", fp))
                self.conn.commit()
            existing["name"] = (name or existing["name"])[:MAX_NAME]
            existing["last_seen"] = time.time()
            return True, existing, ""
        now = time.time()
        with self.lock:
            self.conn.execute(
                "INSERT INTO peers(fp,id_pub,x_pub,kem_pub,name,verified,blocked,alert,first_seen,last_seen,safety,instance_id) "
                "VALUES(?,?,?,?,?,0,0,'',?,?,'',?)",
                (fp, bundle[:32], bundle[32:64], bundle[64:], (name or "unknown")[:MAX_NAME], now, now,
                 instance_id or ""))
            self.conn.commit()
        return True, self.get_peer(fp), ""

    def set_peer_verified(self, fp, verified):
        with self.lock:
            self.conn.execute("UPDATE peers SET verified=? WHERE fp=?", (1 if verified else 0, fp))
            self.conn.commit()

    def set_peer_blocked(self, fp, blocked):
        with self.lock:
            self.conn.execute("UPDATE peers SET blocked=? WHERE fp=?", (1 if blocked else 0, fp))
            self.conn.commit()

    def set_peer_alert(self, fp, alert):
        with self.lock:
            self.conn.execute("UPDATE peers SET alert=? WHERE fp=?", (alert or "", fp))
            self.conn.commit()

    def touch_peer(self, fp):
        with self.lock:
            self.conn.execute("UPDATE peers SET last_seen=? WHERE fp=?", (time.time(), fp))
            self.conn.commit()

    # --- messages ----------------------------------------------------------
    def _enc_msg(self, msg):
        payload = {k: v for k, v in msg.items() if k not in ("status", "seq", "fp", "direction", "kind", "ts", "id")}
        raw = canonical_json(payload)
        blob = encrypt_blob(self.key, raw, b"SM-MSG-1" + msg["id"].encode("ascii"))
        return blob

    def _dec_msg(self, row):
        try:
            raw = decrypt_blob(self.key, bytes(row["payload"]), b"SM-MSG-1" + row["msg_id"].encode("ascii"))
            extra = json.loads(raw.decode("utf-8"))
        except Exception:
            extra = {"error": "decrypt failed"}
        msg = {"id": row["msg_id"], "peer": row["fp"], "dir": row["direction"],
               "kind": row["kind"], "status": row["status"], "ts": row["ts"]}
        msg.update(extra)
        return msg

    def add_message(self, msg):
        """Insert a message dict (id, peer, dir, kind, status, ts, ...). If the
        id already exists it is left untouched (idempotent for retransmits)."""
        with self.lock:
            existing = self.conn.execute("SELECT * FROM messages WHERE msg_id=?", (msg["id"],)).fetchone()
            if existing:
                return self._dec_msg(existing)
            blob = self._enc_msg(msg)
            self.conn.execute(
                "INSERT INTO messages(msg_id,fp,direction,kind,status,ts,payload) VALUES(?,?,?,?,?,?,?)",
                (msg["id"], msg["peer"], msg["dir"], msg["kind"], msg.get("status", ""), float(msg["ts"]), blob))
            self.conn.commit()
            row = self.conn.execute("SELECT * FROM messages WHERE msg_id=?", (msg["id"],)).fetchone()
        return self._dec_msg(row)

    def update_message(self, msg_id, status=None, fields=None, peer=None):
        with self.lock:
            row = self.conn.execute("SELECT * FROM messages WHERE msg_id=?", (msg_id,)).fetchone()
            if not row:
                return None
            msg = self._dec_msg(row)
            if status is not None:
                msg["status"] = status
            if fields:
                msg.update(fields)
            new_status = msg.get("status", row["status"])
            blob = self._enc_msg(msg)
            self.conn.execute("UPDATE messages SET status=?, payload=? WHERE msg_id=?",
                              (new_status, blob, msg_id))
            self.conn.commit()
        return msg

    def get_message(self, msg_id):
        with self.lock:
            row = self.conn.execute("SELECT * FROM messages WHERE msg_id=?", (msg_id,)).fetchone()
        return self._dec_msg(row) if row else None

    def list_messages(self, fp, limit=200, before_ts=None):
        with self.lock:
            if before_ts is not None:
                rows = self.conn.execute(
                    "SELECT * FROM messages WHERE fp=? AND ts<? ORDER BY ts DESC, seq DESC LIMIT ?",
                    (fp, float(before_ts), int(limit))).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM messages WHERE fp=? ORDER BY ts DESC, seq DESC LIMIT ?",
                    (fp, int(limit))).fetchall()
        return [self._dec_msg(r) for r in reversed(rows)]

    def all_messages(self, fp=None):
        with self.lock:
            if fp:
                rows = self.conn.execute("SELECT * FROM messages WHERE fp=? ORDER BY ts ASC, seq ASC", (fp,)).fetchall()
            else:
                rows = self.conn.execute("SELECT * FROM messages ORDER BY ts ASC, seq ASC").fetchall()
        return [self._dec_msg(r) for r in rows]

    def latest_message(self, fp):
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM messages WHERE fp=? ORDER BY ts DESC, seq DESC LIMIT 1", (fp,)).fetchone()
        return self._dec_msg(row) if row else None

    def unread_count(self, fp):
        with self.lock:
            row = self.conn.execute(
                "SELECT COUNT(*) AS n FROM messages WHERE fp=? AND direction='in' AND status!='read'",
                (fp,)).fetchone()
        return int(row["n"]) if row else 0

    def unread_ids(self, fp):
        with self.lock:
            rows = self.conn.execute(
                "SELECT msg_id FROM messages WHERE fp=? AND direction='in' AND status!='read'",
                (fp,)).fetchall()
        return [r["msg_id"] for r in rows]

    def mark_read_incoming(self, fp):
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM messages WHERE fp=? AND direction='in' AND status!='read'", (fp,)).fetchall()
            msgs = [self._dec_msg(r) for r in rows]
            for m in msgs:
                self.update_message(m["id"], status="read")
            return msgs

    def queued_outgoing(self, fp=None):
        with self.lock:
            if fp:
                rows = self.conn.execute(
                    "SELECT * FROM messages WHERE fp=? AND direction='out' AND status IN ('queued','sending') ORDER BY ts ASC",
                    (fp,)).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT * FROM messages WHERE direction='out' AND status IN ('queued','sending') ORDER BY ts ASC").fetchall()
        return [self._dec_msg(r) for r in rows]

    def recover_stale(self):
        with self.lock:
            rows = self.conn.execute(
                "SELECT * FROM messages WHERE direction='out' AND status='sending'").fetchall()
            for r in rows:
                m = self._dec_msg(r)
                self.update_message(m["id"], status="queued")
            self.conn.commit()

    # --- local files -------------------------------------------------------
    def register_local_file(self, path, name=None, mime=None, size=None, fid=None):
        path = os.path.abspath(path)
        try:
            size = os.path.getsize(path) if size is None else int(size)
        except Exception:
            size = 0
        fid = fid or os.urandom(12).hex()
        name = name or os.path.basename(path)
        mime = mime or guess_mime(name)
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO local_files(id,path,name,size,mime,ts) VALUES(?,?,?,?,?,?)",
                              (fid, path, name, int(size), mime, time.time()))
            self.conn.commit()
        return {"id": fid, "path": path, "name": name, "size": int(size), "mime": mime}

    def get_local_file(self, fid):
        with self.lock:
            row = self.conn.execute("SELECT * FROM local_files WHERE id=?", (str(fid),)).fetchone()
        return dict(row) if row else None

    # --- transfers ---------------------------------------------------------
    def save_transfer(self, meta):
        bid = meta["bid"]
        blob = encrypt_blob(self.key, canonical_json(meta), b"SM-XFER-1" + bid.encode("ascii"))
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO transfers(bid,fp,direction,status,meta,created,updated) VALUES(?,?,?,?,?,?,?)",
                (bid, meta.get("fp", ""), meta.get("dir", ""), meta.get("status", ""), blob,
                 float(meta.get("created", time.time())), time.time()))
            self.conn.commit()

    def load_transfer(self, bid):
        with self.lock:
            row = self.conn.execute("SELECT * FROM transfers WHERE bid=?", (bid,)).fetchone()
        if not row:
            return None
        try:
            raw = decrypt_blob(self.key, bytes(row["meta"]), b"SM-XFER-1" + bid.encode("ascii"))
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def delete_transfer(self, bid):
        with self.lock:
            self.conn.execute("DELETE FROM transfers WHERE bid=?", (bid,))
            self.conn.commit()

    def list_transfers(self, fp=None, active_only=False):
        with self.lock:
            if fp:
                rows = self.conn.execute("SELECT bid FROM transfers WHERE fp=? ORDER BY created ASC", (fp,)).fetchall()
            else:
                rows = self.conn.execute("SELECT bid FROM transfers ORDER BY created ASC").fetchall()
        out = []
        for r in rows:
            m = self.load_transfer(r["bid"])
            if not m:
                continue
            if active_only and m.get("status") in ("done", "declined", "cancelled", "failed"):
                continue
            out.append(m)
        return out


# ===========================================================================
# Encrypted handshake (X25519 + ML-KEM-768 hybrid, Ed25519 authentication)
# ===========================================================================
def _hs_send(conn, kind, payload):
    conn.sendall(kind + struct.pack(">I", len(payload)) + payload)


def _hs_recv(conn, expect_kind=None, max_len=MAX_HANDSHAKE_FRAME):
    hdr = conn.recv_exact(5)
    kind = hdr[:1]
    ln = struct.unpack(">I", hdr[1:])[0]
    if ln > max_len:
        raise HandshakeError("handshake frame too large")
    payload = conn.recv_exact(ln) if ln else b""
    if expect_kind is not None and kind != expect_kind:
        raise HandshakeError("unexpected handshake frame")
    return kind, payload


def _make_hello(identity, role):
    eph_x_priv = os.urandom(32)
    eph_x_pub = x25519_public(eph_x_priv)
    eph_kem_ek, eph_kem_dk = _KML_KEM_768.keygen()
    nonce = os.urandom(16)
    hello = {
        "t": "hello", "v": PROTO_VERSION, "app": PROTO_APP, "role": role,
        "id": b64e(identity.id_pub), "x": b64e(identity.x_pub), "kem": b64e(identity.kem_ek),
        "ex": b64e(eph_x_pub), "ek": b64e(eph_kem_ek), "n": b64e(nonce),
        "name": identity.name[:MAX_NAME], "inst": identity.instance_id,
        "caps": list(_AEAD_ORDER),
    }
    state = {"eph_x_priv": eph_x_priv, "eph_kem_ek": eph_kem_ek, "eph_kem_dk": eph_kem_dk}
    return hello, state


def _parse_hello(raw, expect_role):
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        raise HandshakeError("bad hello JSON")
    if not isinstance(obj, dict) or obj.get("t") != "hello":
        raise HandshakeError("bad hello")
    if obj.get("app") != PROTO_APP or obj.get("v") != PROTO_VERSION:
        raise HandshakeError("incompatible peer protocol")
    if obj.get("role") != expect_role:
        raise HandshakeError("unexpected peer role")
    try:
        id_pub = b64d(obj["id"], 64)
        x_pub = b64d(obj["x"], 64)
        kem_pub = b64d(obj["kem"], 2048)
        ex = b64d(obj["ex"], 64)
        ek = b64d(obj["ek"], 2048)
        nonce = b64d(obj["n"], 32)
    except Exception:
        raise HandshakeError("bad hello keys")
    if len(id_pub) != 32 or len(x_pub) != 32 or len(kem_pub) != 1184 or len(ex) != 32 or len(ek) != 1184 or len(nonce) != 16:
        raise HandshakeError("bad hello key sizes")
    caps = obj.get("caps")
    if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
        raise HandshakeError("bad capabilities")
    inst = str(obj.get("inst") or "")
    if not (4 <= len(inst) <= 128):
        raise HandshakeError("bad instance id")
    name = str(obj.get("name") or "")[:MAX_NAME]
    return {"raw": raw, "obj": obj, "id_pub": id_pub, "x_pub": x_pub, "kem_pub": kem_pub,
            "ex": ex, "ek": ek, "nonce": nonce, "caps": set(caps), "inst": inst, "name": name,
            "role": expect_role}


def _derive_handshake(init_bytes, resp_bytes, x_shared, kem_shared, ct, role, common_kind):
    if len(x_shared) != 32 or x_shared == b"\x00" * 32:
        raise HandshakeError("invalid X25519 shared secret")
    if len(kem_shared) != 32:
        raise HandshakeError("invalid ML-KEM shared secret")
    h = hashlib.sha512()
    h.update(b"SM-HANDSHAKE-v1")
    h.update(struct.pack(">II", len(init_bytes), len(resp_bytes)))
    h.update(init_bytes)
    h.update(resp_bytes)
    h.update(struct.pack(">I", len(ct)))
    h.update(ct)
    transcript = h.digest()
    th = bytes(transcript)
    salt = hashlib.sha512(b"SM-SALT-v1" + transcript).digest()
    ikm = x_shared + kem_shared + th
    prk = hkdf_extract(salt, ikm, hashlib.sha512)
    k_i2r = hkdf_expand(prk, b"SM-K-I2R-v1" + th, 32, hashlib.sha512)
    k_r2i = hkdf_expand(prk, b"SM-K-R2I-v1" + th, 32, hashlib.sha512)
    tx_key, rx_key = (k_i2r, k_r2i) if role == "init" else (k_r2i, k_i2r)
    return {"kind": common_kind, "tx_key": tx_key, "rx_key": rx_key, "th": th}


def _auth_sign_input(th, base_fields):
    return b"SM-AUTH-v1" + th + canonical_json(base_fields)


def _build_auth(identity, th, listen_port):
    base = {
        "t": "auth", "name": identity.name, "id": b64e(identity.id_pub),
        "x": b64e(identity.x_pub), "kem": b64e(identity.kem_ek),
        "inst": identity.instance_id, "port": int(listen_port or 0),
        "ts": int(time.time() * 1000),
    }
    sig = ed25519_sign(identity.ed_seed, _auth_sign_input(th, base))
    out = dict(base)
    out["sig"] = b64e(sig)
    return out


def _verify_auth(auth, peer_hello, th):
    if not isinstance(auth, dict) or auth.get("t") != "auth":
        raise HandshakeError("bad auth frame")
    try:
        id_pub = b64d(auth["id"], 64)
        x_pub = b64d(auth["x"], 64)
        kem_pub = b64d(auth["kem"], 2048)
        sig = b64d(auth["sig"], 128)
    except Exception:
        raise HandshakeError("bad auth fields")
    if id_pub != peer_hello["id_pub"] or x_pub != peer_hello["x_pub"] or kem_pub != peer_hello["kem_pub"]:
        raise HandshakeError("auth identity does not match handshake")
    if str(auth.get("inst") or "") != peer_hello["inst"]:
        raise HandshakeError("auth instance mismatch")
    if len(sig) != 64:
        raise HandshakeError("bad signature size")
    base = {k: auth.get(k) for k in ("t", "name", "id", "x", "kem", "inst", "port", "ts")}
    if not ed25519_verify(id_pub, _auth_sign_input(th, base), sig):
        raise HandshakeError("identity signature verification failed")
    try:
        port = int(auth.get("port") or 0)
    except Exception:
        port = 0
    return {
        "fp": hashlib.sha256(b"SM-ID-v1" + id_pub + x_pub + kem_pub).hexdigest()[:32],
        "id_pub": id_pub, "x_pub": x_pub, "kem_pub": kem_pub,
        "name": str(auth.get("name") or peer_hello["name"])[:MAX_NAME],
        "instance_id": str(auth.get("inst")), "port": port,
        "ts": auth.get("ts"),
    }


def _aead_overhead(kind):
    return 16 if kind == "aesgcm" else 32


def _make_frame(aead, seq, plaintext):
    ctlen = len(plaintext) + _aead_overhead(aead.kind)
    hdr = FRAME_HDR.pack(seq, ctlen)
    nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
    ct = aead.encrypt(nonce, plaintext, hdr)
    return hdr + ct


def handshake_perform(conn, identity, incoming, listen_port, timeout=CONNECT_TIMEOUT):
    """Both sides: send/verify magic, hybrid key exchange, exchange signed auth
    frames. Returns (session_ctx, peer_auth, peer_hello)."""
    role = "resp" if incoming else "init"
    expect = "init" if incoming else "resp"
    conn.settimeout(timeout)
    try:
        if incoming:
            magic = conn.recv_exact(len(APP_MAGIC))
            if magic != APP_MAGIC:
                raise HandshakeError("bad protocol magic")
        else:
            conn.sendall(APP_MAGIC)
        my_hello, st = _make_hello(identity, role)
        my_bytes = canonical_json(my_hello)
        if not incoming:
            _hs_send(conn, b"H", my_bytes)
            _, peer_bytes = _hs_recv(conn, b"H")
            peer = _parse_hello(peer_bytes, "resp")
            if not (peer["caps"] & set(_AEAD_ORDER)):
                raise HandshakeError("no common AEAD")
            kind = choose_aead(peer["caps"])
            x_shared = x25519_shared_fast(st["eph_x_priv"], peer["ex"])
            kem_shared, ct = _KML_KEM_768.encaps(peer["ek"])
            _hs_send(conn, b"K", ct)
            init_bytes, resp_bytes = my_bytes, peer_bytes
            peer_role = "resp"
        else:
            _, peer_bytes = _hs_recv(conn, b"H")
            peer = _parse_hello(peer_bytes, "init")
            if not (peer["caps"] & set(_AEAD_ORDER)):
                raise HandshakeError("no common AEAD")
            kind = choose_aead(peer["caps"])
            _hs_send(conn, b"H", my_bytes)
            _, ct = _hs_recv(conn, b"K")
            if len(ct) != 1088:
                raise HandshakeError("bad ML-KEM ciphertext size")
            x_shared = x25519_shared_fast(st["eph_x_priv"], peer["ex"])
            try:
                kem_shared = _KML_KEM_768.decaps(st["eph_kem_dk"], ct)
            except Exception:
                raise HandshakeError("ML-KEM decapsulation failed")
            peer_bytes = peer_bytes
            init_bytes, resp_bytes = peer_bytes, my_bytes
            peer = peer
            peer_role = "init"
        ctx = _derive_handshake(init_bytes, resp_bytes, x_shared, kem_shared, ct, role, kind)
        conn.settimeout(HANDSHAKE_TIMEOUT)
        tx_aead = AEAD(kind, ctx["tx_key"])
        rx_aead = AEAD(kind, ctx["rx_key"])
        auth = _build_auth(identity, ctx["th"], listen_port)
        plain = bytes([F_CTRL]) + canonical_json(auth)
        conn.sendall(_make_frame(tx_aead, 0, plain))
        hdr = conn.recv_exact(FRAME_HDR.size)
        seq, ctlen = FRAME_HDR.unpack(hdr)
        if seq != 0 or ctlen < _aead_overhead(kind) or ctlen > MAX_HANDSHAKE_FRAME + 1024:
            raise HandshakeError("bad auth frame header")
        body = conn.recv_exact(ctlen)
        nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", 0)
        try:
            auth_plain = rx_aead.decrypt(nonce, body, hdr)
        except Exception:
            raise HandshakeError("auth frame authentication failed")
        if not auth_plain or auth_plain[0] != F_CTRL:
            raise HandshakeError("bad auth frame type")
        try:
            peer_auth_obj = json.loads(auth_plain[1:].decode("utf-8"))
        except Exception:
            raise HandshakeError("bad auth JSON")
        info = _verify_auth(peer_auth_obj, peer, ctx["th"])
        info["name"] = peer["name"] if peer["name"] else info["name"]
        info["bundle"] = info["id_pub"] + info["x_pub"] + info["kem_pub"]
        ctx["th"] = ctx["th"]
        return ctx, info, peer
    except ConnTimeout:
        raise HandshakeError("handshake timed out")
    except ConnectionClosed as e:
        raise HandshakeError("connection closed during handshake: %s" % e)


# ===========================================================================
# Session: encrypted, sequenced, authenticated frames
# ===========================================================================
class Session(object):
    def __init__(self, app, conn, peer_fp, ctx, initiator, address=""):
        self.app = app
        self.conn = conn
        self.peer_fp = peer_fp
        self.initiator = bool(initiator)
        self.address = address or ""
        self.transport = getattr(conn, "kind", "tcp")
        self.aead_kind = ctx["kind"]
        self.aead_tx = AEAD(ctx["kind"], ctx["tx_key"])
        self.aead_rx = AEAD(ctx["kind"], ctx["rx_key"])
        self.tx_seq = 1
        self.rx_seq = 1
        self.cond = threading.Condition()
        self.q_ctrl = deque()
        self.q_data = deque()
        self.data_bytes = 0
        self.closed = False
        self.close_reason = ""
        self.close_event = threading.Event()
        self.connected_at = time.time()
        self.last_recv = time.monotonic()
        self.last_send = time.monotonic()
        self.bytes_tx = 0
        self.bytes_rx = 0
        self.threads = []
        self.conn.settimeout(None)
        self._start_threads()

    def info(self):
        return {
            "peer": self.peer_fp, "transport": self.transport, "initiator": self.initiator,
            "address": self.address, "aead": self.aead_kind,
            "connected_at": self.connected_at, "bytes_tx": self.bytes_tx, "bytes_rx": self.bytes_rx,
            "closed": self.closed,
        }

    def _start_threads(self):
        for name, target in (("sess-writer", self._writer_loop), ("sess-reader", self._reader_loop),
                             ("sess-watch", self._watchdog_loop)):
            t = threading.Thread(target=target, name=name, daemon=True)
            self.threads.append(t)
            t.start()

    def send_ctrl(self, obj):
        plain = bytes([F_CTRL]) + canonical_json(obj)
        with self.cond:
            if self.closed:
                raise ConnectionClosed(self.close_reason or "session closed")
            if len(self.q_ctrl) >= CTRL_QUEUE_MAX:
                raise TransportError("control queue full")
            self.q_ctrl.append(plain)
            self.cond.notify_all()

    def send_data(self, tid, offset, chunk):
        plain = bytes([F_DATA]) + DATA_HDR.pack(int(tid) & 0xffffffff, int(offset)) + chunk
        with self.cond:
            while self.data_bytes >= DATA_QUEUE_MAX and not self.closed:
                self.cond.wait(0.25)
            if self.closed:
                raise ConnectionClosed(self.close_reason or "session closed")
            self.q_data.append((len(plain), plain))
            self.data_bytes += len(plain)
            self.cond.notify_all()

    def _next_plaintext(self):
        with self.cond:
            while not self.closed and not self.q_ctrl and not self.q_data:
                wait_for = PING_INTERVAL - (time.monotonic() - self.last_send)
                if wait_for <= 0:
                    return bytes([F_PING])
                self.cond.wait(min(wait_for, 0.5))
            if self.closed:
                return None
            if self.q_ctrl:
                return self.q_ctrl.popleft()
            n, plain = self.q_data.popleft()
            self.data_bytes -= n
            self.cond.notify_all()
            return plain

    def _writer_loop(self):
        try:
            while True:
                plain = self._next_plaintext()
                if plain is None:
                    return
                seq = self.tx_seq
                self.tx_seq += 1
                frame = _make_frame(self.aead_tx, seq, plain)
                self.conn.sendall(frame)
                self.last_send = time.monotonic()
                self.bytes_tx += len(frame)
        except Exception as e:
            self.close("send failed: %s" % (str(e) or e.__class__.__name__))

    def _reader_loop(self):
        overhead = _aead_overhead(self.aead_kind)
        try:
            while not self.closed:
                hdr = self.conn.recv_exact(FRAME_HDR.size)
                seq, ctlen = FRAME_HDR.unpack(hdr)
                if seq != self.rx_seq:
                    raise TransportError("frame sequence mismatch")
                if ctlen < overhead or ctlen > MAX_PLAIN_FRAME + overhead:
                    raise TransportError("frame too large/small")
                body = self.conn.recv_exact(ctlen)
                nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
                try:
                    plain = self.aead_rx.decrypt(nonce, body, hdr)
                except Exception:
                    raise TransportError("frame authentication failed")
                self.rx_seq += 1
                self.last_recv = time.monotonic()
                self.bytes_rx += len(hdr) + len(body)
                if not plain:
                    raise TransportError("empty frame")
                ftype = plain[0]
                payload = plain[1:]
                if ftype == F_CTRL:
                    try:
                        obj = json.loads(payload.decode("utf-8"))
                    except Exception:
                        raise TransportError("bad control JSON")
                    if not isinstance(obj, dict):
                        raise TransportError("bad control object")
                    self.app.on_ctrl(self, obj)
                elif ftype == F_DATA:
                    if len(payload) < DATA_HDR.size:
                        raise TransportError("short data frame")
                    tid, offset = DATA_HDR.unpack(payload[:DATA_HDR.size])
                    self.app.on_data(self, tid, offset, payload[DATA_HDR.size:])
                elif ftype == F_PING:
                    continue
                else:
                    raise TransportError("unknown frame type")
        except ConnectionClosed as e:
            self.close("connection closed" if not str(e) else str(e))
        except Exception as e:
            self.close("receive failed: %s" % (str(e) or e.__class__.__name__))

    def _watchdog_loop(self):
        while not self.closed:
            time.sleep(0.5)
            if self.closed:
                return
            if time.monotonic() - self.last_recv > DEAD_AFTER:
                self.close("peer stopped responding")
                return

    def close(self, reason="closed"):
        with self.cond:
            if self.closed:
                return
            self.closed = True
            self.close_reason = reason or "closed"
            self.q_ctrl.clear()
            self.q_data.clear()
            self.data_bytes = 0
            self.cond.notify_all()
        self.close_event.set()
        try:
            self.conn.close()
        except Exception:
            pass
        try:
            self.app.on_session_closed(self, self.close_reason)
        except Exception:
            pass


# ===========================================================================
# File / folder / voice transfer engine + application core
# ===========================================================================
def _sha256_file(path, bufsize=1024 * 1024):
    h = hashlib.sha256()
    with open(lp(path), "rb") as f:
        while True:
            chunk = f.read(bufsize)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _is_within(path, root):
    try:
        path = os.path.abspath(path)
        root = os.path.abspath(root)
        return os.path.commonpath([path, root]) == root
    except Exception:
        return False


def _safe_join(root, rel):
    rel = safe_relpath(rel)
    dest = os.path.abspath(os.path.join(root, *rel.split("/")))
    if not _is_within(dest, root):
        raise ValueError("path escapes destination root")
    return dest


def _ensure_parent(path):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(lp(parent), exist_ok=True)


def _move_file(src, dst):
    _ensure_parent(dst)
    try:
        os.replace(lp(src), lp(dst))
        return
    except OSError as e:
        if getattr(e, "errno", None) not in (errno.EXDEV, errno.EPERM, errno.EACCES):
            if os.path.exists(lp(dst)):
                raise
    tmp = dst + ".smtmp-" + os.urandom(4).hex()
    try:
        with open(lp(src), "rb") as fi, open(lp(tmp), "wb") as fo:
            shutil.copyfileobj(fi, fo, 1024 * 1024)
            fo.flush()
            try:
                os.fsync(fo.fileno())
            except Exception:
                pass
        os.replace(lp(tmp), lp(dst))
    finally:
        try:
            if os.path.exists(lp(src)):
                os.remove(lp(src))
        except Exception:
            pass
        try:
            if os.path.exists(lp(tmp)):
                os.remove(lp(tmp))
        except Exception:
            pass


def _new_tid(used):
    while True:
        tid = int.from_bytes(os.urandom(4), "big")
        if tid and tid not in used:
            used.add(tid)
            return tid


class SelfTarget(Exception):
    pass


class DuplicateSession(Exception):
    def __init__(self, fp):
        Exception.__init__(self, "duplicate session")
        self.fp = fp


class AuthRejected(Exception):
    def __init__(self, reason, permanent=False):
        Exception.__init__(self, reason)
        self.reason = reason
        self.permanent = permanent


def validate_offer(obj):
    """Validate an incoming offer control message. Returns a clean copy or
    raises ValueError."""
    if not isinstance(obj, dict):
        raise ValueError("offer must be an object")
    bid = str(obj.get("bid") or "")
    if not re.match(r"^[0-9a-f]{8,64}$", bid):
        raise ValueError("bad batch id")
    kind = obj.get("kind")
    if kind not in ("file", "folder", "voice"):
        raise ValueError("bad batch kind")
    name = str(obj.get("name") or "")[:300]
    if not name:
        raise ValueError("missing batch name")
    note = str(obj.get("note") or "")[:1000]
    raw_entries = obj.get("entries")
    if not isinstance(raw_entries, list) or (not raw_entries and kind not in ("folder",)):
        raise ValueError("offer has no entries")
    if len(raw_entries) > MAX_ENTRIES:
        raise ValueError("too many entries")
    entries = []
    seen_tid = set()
    seen_rel = set()
    files = 0
    dirs = 0
    total = 0
    for it in raw_entries:
        if not isinstance(it, dict):
            raise ValueError("bad entry")
        try:
            tid = int(it.get("tid"))
        except Exception:
            raise ValueError("bad entry id")
        if tid <= 0 or tid > 0xffffffff or tid in seen_tid:
            raise ValueError("bad/duplicate entry id")
        seen_tid.add(tid)
        typ = it.get("type")
        if typ not in ("file", "dir"):
            raise ValueError("bad entry type")
        rel = safe_relpath(it.get("rel"))
        if kind != "file":
            if rel in seen_rel:
                raise ValueError("duplicate path %r" % rel)
            seen_rel.add(rel)
        if typ == "file":
            try:
                size = int(it.get("size"))
            except Exception:
                raise ValueError("bad file size")
            if size < 0 or size > (1 << 62):
                raise ValueError("bad file size")
            files += 1
            total += size
        else:
            size = 0
            dirs += 1
            if dirs > MAX_DIRS:
                raise ValueError("too many folders")
        try:
            mtime = float(it.get("mtime") or 0)
        except Exception:
            mtime = 0.0
        if mtime <= 0 or mtime > 4102444800:
            mtime = time.time()
        entries.append({"tid": tid, "rel": rel, "type": typ, "size": size, "mtime": mtime,
                        "status": "pending", "done": 0})
    if files == 0 and kind != "folder":
        raise ValueError("offer contains no files")
    if kind == "voice":
        if len(entries) != 1 or entries[0]["type"] != "file":
            raise ValueError("voice messages carry exactly one file")
        if entries[0]["size"] > MAX_VOICE_BYTES:
            raise ValueError("voice message too large")
        if entries[0]["size"] == 0:
            raise ValueError("empty voice message")
    try:
        duration = float(obj.get("duration") or 0)
    except Exception:
        duration = 0.0
    duration = max(0.0, min(duration, 86400.0))
    mime = str(obj.get("mime") or "")[:120]
    return {"bid": bid, "kind": kind, "name": name, "note": note, "entries": entries,
            "total_size": total, "files": files, "dirs": dirs, "duration": duration, "mime": mime}


class OutgoingBatch(object):
    """Streams the un-finished files of one accepted outgoing batch."""

    def __init__(self, app, meta, session, offsets=None):
        self.app = app
        self.meta = meta
        self.bid = meta["bid"]
        self.session = session
        self.lock = threading.RLock()
        self.cond = threading.Condition(self.lock)
        self.entries = {e["tid"]: e for e in meta["entries"] if e["type"] == "file"}
        self.offsets = dict(offsets or {})
        self.queue = deque()
        self.gen = {}
        self.stop_flag = False
        self.finished = False
        self.meter = Meter()
        self.active = 0
        for tid, e in self.entries.items():
            self.gen[tid] = 0
            if e.get("status") == "done":
                continue
            start = int(self.offsets.get(tid, 0) or 0)
            if start < 0 or start > e.get("size", 0):
                start = 0
            self.queue.append((tid, start, 0))

    def start(self):
        n = max(1, min(int(self.app.args.jobs or DEFAULT_STREAMS), max(1, len(self.entries))))
        for i in range(n):
            t = threading.Thread(target=self._worker, name="out-%s-%d" % (self.bid[:4], i), daemon=True)
            t.start()

    def stop(self):
        with self.lock:
            self.stop_flag = True
            self.queue.clear()
            self.cond.notify_all()

    def requeue(self, tid, offset=0):
        with self.lock:
            if self.stop_flag or self.finished or tid not in self.entries:
                return
            g = self.gen.get(tid, 0) + 1
            self.gen[tid] = g
            e = self.entries[tid]
            e["status"] = "pending"
            e["done"] = int(offset)
            self.queue.append((tid, int(offset), g))
            self.meta["done_bytes"] = self._progress_sum()
            self.cond.notify_all()

    def _progress_sum(self):
        total = 0
        for tid, e in self.entries.items():
            if e.get("status") == "done":
                total += e.get("size", 0)
            else:
                total += max(int(e.get("done", 0) or 0), int(e.get("sent", 0) or 0))
        return min(total, self.meta.get("total_size", total))

    def _worker(self):
        while True:
            with self.lock:
                while not self.queue and not self.stop_flag and not self.finished:
                    self.cond.wait(0.5)
                if self.stop_flag or self.finished:
                    return
                tid, from_off, g = self.queue.popleft()
                if g != self.gen.get(tid, 0):
                    continue
                e = self.entries.get(tid)
                if e is None or e.get("status") == "done":
                    continue
                self.active += 1
            try:
                self._send_file(e, tid, from_off, g)
            except ConnectionClosed:
                with self.lock:
                    self.queue.clear()
                    self.stop_flag = True
                    self.cond.notify_all()
                return
            except Exception as ex:
                self.app._fail_outgoing_batch(self.bid, "send failed: %s" % ex)
                return
            finally:
                with self.lock:
                    self.active = max(0, self.active - 1)

    def _send_file(self, e, tid, from_off, g):
        path = e.get("src")
        if not path or not os.path.isfile(lp(path)):
            raise IOError("source file is missing")
        try:
            actual = os.path.getsize(lp(path))
        except OSError as ex:
            raise IOError("cannot stat source: %s" % ex)
        if actual != e.get("size"):
            raise IOError("source file changed size")
        sha = e.get("sha256")
        if not sha:
            sha = _sha256_file(path)
            with self.lock:
                if self.gen.get(tid, 0) != g:
                    return
                e["sha256"] = sha
        with self.lock:
            if self.gen.get(tid, 0) != g:
                return
            e["status"] = "sending"
        self.session.send_ctrl({"t": "file_begin", "bid": self.bid, "tid": tid, "sha256": sha,
                                "size": e["size"], "mtime": e.get("mtime", 0), "offset": int(from_off)})
        offset = int(from_off)
        with open(lp(path), "rb") as f:
            if offset:
                f.seek(offset)
            while offset < e["size"]:
                with self.lock:
                    if self.stop_flag or self.finished or self.gen.get(tid, 0) != g or self.session.closed:
                        return
                chunk = f.read(min(CHUNK, e["size"] - offset))
                if not chunk:
                    raise IOError("unexpected end of source file")
                self.session.send_data(tid, offset, chunk)
                offset += len(chunk)
                self.meter.add(len(chunk))
                with self.lock:
                    e["sent"] = offset
                    self.meta["done_bytes"] = self._progress_sum()
                self.app._publish_transfer(self.meta)
                self.app._save_transfer(self.meta)


class IncomingBatch(object):
    """Receives, verifies and commits files of one accepted incoming batch."""

    def __init__(self, app, meta):
        self.app = app
        self.meta = meta
        self.bid = meta["bid"]
        self.lock = threading.RLock()
        self.dir = os.path.join(app.partials_dir, self.bid)
        os.makedirs(lp(self.dir), exist_ok=True)
        if meta.get("kind") == "folder":
            if not meta.get("final_root_rel"):
                root = unique_path(app.download_dir, safe_component(meta.get("name") or "Folder"))
                os.makedirs(lp(root), exist_ok=True)
                meta["final_root_rel"] = os.path.basename(root)
            self.root_dir = os.path.join(app.download_dir, meta["final_root_rel"])
            os.makedirs(lp(self.root_dir), exist_ok=True)
        else:
            self.root_dir = app.voice_dir if meta.get("kind") == "voice" else app.download_dir
        self.by_tid = {}
        for e in meta["entries"]:
            if e["type"] == "file":
                self.by_tid[e["tid"]] = e
                if e.get("status") != "done":
                    e["status"] = "pending"
                e.setdefault("done", 0)
        if meta.get("kind") == "folder":
            for e in meta["entries"]:
                if e["type"] == "dir":
                    try:
                        d = _safe_join(self.root_dir, e["rel"])
                        os.makedirs(lp(d), exist_ok=True)
                    except Exception:
                        pass
        self.files = {}
        self.meter = Meter()
        self.finished = False
        self.failed = False
        self.verify_pending = 0
        self._last_prog = 0.0
        self._last_pub = 0.0
        self._last_need = 0.0

    def partial_path(self, tid):
        return os.path.join(self.dir, "%d.part" % int(tid))

    def _sum_done(self):
        total = 0
        for e in self.by_tid.values():
            if e.get("status") == "done":
                total += e.get("size", 0)
            else:
                total += min(int(e.get("done", 0) or 0), e.get("size", 0))
        return min(total, self.meta.get("total_size", total))

    def _send_ctrl(self, obj):
        sess = self.app.sessions.get(self.meta["fp"])
        if sess and not sess.closed:
            try:
                sess.send_ctrl(obj)
                return True
            except Exception:
                pass
        return False

    def receive_data(self, tid, offset, chunk):
        with self.lock:
            if self.finished or self.failed:
                return
            e = self.by_tid.get(tid)
            if e is None:
                return
            if e.get("status") in ("done", "verifying", "failed"):
                return
            st = self.files.get(tid)
            if st is None:
                path = self.partial_path(tid)
                if offset == 0:
                    fh = open(lp(path), "wb")
                    pos = 0
                elif os.path.exists(lp(path)):
                    fh = open(lp(path), "r+b")
                    fh.seek(0, 2)
                    pos = fh.tell()
                else:
                    fh = open(lp(path), "w+b")
                    pos = 0
                if pos > e["size"] or (pos > offset and offset == 0):
                    fh.seek(0)
                    fh.truncate(0)
                    pos = 0
                st = {"fh": fh, "pos": pos}
                self.files[tid] = st
            pos = st["pos"]
            if offset > pos:
                now = time.monotonic()
                if now - self._last_need > 0.5:
                    self._last_need = now
                    self._send_ctrl({"t": "need", "bid": self.bid, "tid": tid, "offset": pos})
                return
            if offset < pos:
                skip = pos - offset
                if skip >= len(chunk):
                    return
                chunk = chunk[skip:]
                offset = pos
            newpos = pos + len(chunk)
            if newpos > e["size"]:
                st["fh"].close()
                del self.files[tid]
                self.app._fail_incoming_batch(self, "received more data than announced")
                return
            try:
                st["fh"].seek(pos)
                st["fh"].write(chunk)
            except OSError as ex:
                self.app._fail_incoming_batch(self, "disk write failed: %s" % ex)
                return
            st["pos"] = newpos
            e["done"] = newpos
            self.meter.add(newpos - pos)
            self.meta["done_bytes"] = self._sum_done()
            now = time.monotonic()
            if newpos == e["size"]:
                try:
                    st["fh"].close()
                except Exception:
                    pass
                del self.files[tid]
                e["status"] = "verifying"
                self.verify_pending += 1
                self._last_prog = 0.0
                self._send_prog(tid, newpos, force=True)
                self.app._save_transfer(self.meta, force=True)
                self.app._publish_transfer(self.meta, force=True)
                self.app.verify_pool.submit(self._verify_and_finalize, e)
            else:
                if now - self._last_prog >= PROGRESS_EVERY:
                    self._last_prog = now
                    self._send_prog(tid, newpos)
                if now - self._last_pub >= EVENT_PROGRESS_EVERY:
                    self._last_pub = now
                    self.app._publish_transfer(self.meta)
                self.app._save_transfer(self.meta)

    def _send_prog(self, tid, done, force=False):
        self._send_ctrl({"t": "prog", "bid": self.bid, "tid": tid, "done": int(done)})

    def _destination_for(self, e):
        kind = self.meta.get("kind")
        if kind == "folder":
            dest = _safe_join(self.root_dir, e["rel"])
            if os.path.exists(lp(dest)):
                dest = unique_path(os.path.dirname(dest), os.path.basename(dest))
            return dest
        if kind == "voice":
            nm = self.meta.get("name") or e["rel"]
            return unique_path(self.app.voice_dir, safe_component(os.path.basename(nm)))
        return unique_path(self.app.download_dir, safe_component(os.path.basename(e["rel"])))

    def _verify_and_finalize(self, e):
        tid = e["tid"]
        try:
            part = self.partial_path(tid)
            if os.path.getsize(lp(part)) != e["size"]:
                self._restart_entry(tid, "size mismatch")
                return
            sha = _sha256_file(part)
            with self.lock:
                if self.finished or self.failed or e.get("status") != "verifying":
                    return
                expected = e.get("sha256") or ""
            if not expected or sha != expected:
                self._restart_entry(tid, "checksum mismatch")
                return
            dest = self._destination_for(e)
            _ensure_parent(dest)
            _move_file(part, dest)
            try:
                mt = float(e.get("mtime") or time.time())
                os.utime(lp(dest), (mt, mt))
            except Exception:
                pass
            local = self.app.store.register_local_file(dest, name=os.path.basename(dest), size=e["size"])
            with self.lock:
                if self.finished or self.failed:
                    return
                e["status"] = "done"
                e["done"] = e["size"]
                e["sha256_actual"] = sha
                e["file_id"] = local["id"]
                e["saved_to"] = os.path.relpath(dest, self.app.download_dir)
                e["final_name"] = os.path.basename(dest)
                self.verify_pending = max(0, self.verify_pending - 1)
                self.meta["done_bytes"] = self._sum_done()
                all_done = all((x["type"] == "dir" or x.get("status") == "done") for x in self.meta["entries"])
            self.app._save_transfer(self.meta, force=True)
            self.app._publish_transfer(self.meta, force=True)
            self._send_ctrl({"t": "file_done", "bid": self.bid, "tid": tid, "ok": True})
            self.app._incoming_file_done(self, e, all_done)
            if all_done:
                self.app._finish_incoming_batch(self)
        except OSError as ex:
            self.app._fail_incoming_batch(self, "could not save file: %s" % ex)
        except Exception as ex:
            self.app.log("verify error (%s tid=%s): %s" % (self.bid, tid, ex))
            self._restart_entry(tid, "verification error")

    def _restart_entry(self, tid, reason):
        with self.lock:
            if self.finished or self.failed:
                return
            e = self.by_tid.get(tid)
            if e is None:
                return
            st = self.files.pop(tid, None)
            if st:
                try:
                    st["fh"].close()
                except Exception:
                    pass
            if e.get("status") == "verifying":
                self.verify_pending = max(0, self.verify_pending - 1)
            try:
                os.remove(lp(self.partial_path(tid)))
            except Exception:
                pass
            e["status"] = "pending"
            e["done"] = 0
            for k in ("file_id", "saved_to", "final_name"):
                e.pop(k, None)
            self.meta["done_bytes"] = self._sum_done()
        self.app._save_transfer(self.meta, force=True)
        self.app._publish_transfer(self.meta, force=True)
        self._send_ctrl({"t": "file_restart", "bid": self.bid, "tid": tid, "reason": reason})


class Dialer(threading.Thread):
    """Keeps reconnecting to one target, forever (until stopped)."""

    def __init__(self, app, target):
        threading.Thread.__init__(self, name="dialer", daemon=True)
        self.app = app
        self.target = target
        self.stop_event = threading.Event()
        self.session = None
        self.last_fp = None
        self.backoff = RETRY_MIN
        self.last_error = ""

    def stop(self):
        self.stop_event.set()
        s = self.session
        if s is not None:
            try:
                s.close("dialer stopped")
            except Exception:
                pass

    def _sleep(self, secs):
        self.stop_event.wait(max(0.05, secs))

    def run(self):
        while not self.stop_event.is_set() and self.app.running:
            fp_guess = None
            try:
                row = self.app.store.list_addresses()
                for r in row:
                    if r["target"] == self.target:
                        fp_guess = r["fp"]
                        break
            except Exception:
                pass
            if fp_guess and fp_guess in self.app.sessions:
                self.stop_event.wait(0.5)
                continue
            try:
                session = self.app.dial_target(self, self.target)
                self.session = session
                self.last_fp = session.peer_fp
                self.backoff = RETRY_MIN
                self.last_error = ""
                session.close_event.wait()
                self.session = None
                if self.stop_event.is_set():
                    break
                fp = session.peer_fp
                while not self.stop_event.is_set() and fp in self.app.sessions:
                    self.stop_event.wait(0.5)
                if self.stop_event.is_set():
                    break
                self._sleep(0.5)
            except SelfTarget:
                self.app.on_self_target(self.target)
                return
            except AuthRejected as e:
                self.last_error = e.reason
                self.app.store.address_fail(self.target)
                self.app.log("target %s rejected: %s" % (self.target, e.reason))
                self._sleep(RETRY_MAX if e.permanent else max(RETRY_MAX / 2.0, self.backoff))
                self.backoff = min(RETRY_MAX, max(self.backoff, 3.0))
            except DuplicateSession as e:
                self.last_fp = e.fp
                while not self.stop_event.is_set() and e.fp in self.app.sessions:
                    self.stop_event.wait(0.5)
                self._sleep(RETRY_MIN)
            except Exception as e:
                self.last_error = str(e) or e.__class__.__name__
                if self.app.args.verbose:
                    self.app.log("dial %s failed: %s" % (self.target, self.last_error))
                try:
                    self.app.store.address_fail(self.target)
                except Exception:
                    pass
                self._sleep(self.backoff)
                self.backoff = min(RETRY_MAX, self.backoff * 1.6)
        self.session = None


# ===========================================================================
# Browser GUI event hub + App core (sessions, peers, grace/reconnect)
# ===========================================================================
class GuiClient(object):
    def __init__(self):
        self.q = queue.Queue(maxsize=MAX_EVENT_QUEUE)
        self.overflow = False
        self.alive = True
        self.id = os.urandom(4).hex()


class App(object):
    def __init__(self, args, modules=None):
        self.args = args
        self.running = True
        self.home = os.path.abspath(os.path.expanduser(
            args.home or os.environ.get("SAFE_MESSENGER_HOME") or os.path.join(SCRIPT_DIR, ".safe-menger")))
        os.makedirs(self.home, mode=0o700, exist_ok=True)
        self.download_dir = os.path.abspath(os.path.expanduser(
            args.dir or os.path.join(self.home, "downloads")))
        self.voice_dir = os.path.join(self.download_dir, "Voice Messages")
        self.partials_dir = os.path.join(self.home, "partials")
        self.staging_dir = os.path.join(self.home, "staging")
        for d in (self.download_dir, self.voice_dir, self.partials_dir, self.staging_dir):
            os.makedirs(d, exist_ok=True)
        self.grace_secs = float(args.grace if getattr(args, "grace", None) is not None else DEFAULT_GRACE)
        self.jobs = max(1, int(getattr(args, "jobs", None) or DEFAULT_STREAMS))
        self.args.jobs = self.jobs
        self.shutdown_event = threading.Event()
        self.prepare_tls_files()
        self.identity = Identity(self.home, name=getattr(args, "name", None))
        self.store = Store(self.home, self.identity)
        self.store.recover_stale()
        self.lock = threading.RLock()
        self.dialer_lock = threading.RLock()
        self.save_lock = threading.Lock()
        self.last_transfer_save = {}
        self.dirty_lock = threading.Lock()
        self.dirty_transfers = {}
        self.sessions = {}
        self.dialers = {}
        self.self_targets = set()
        self.paused_peers = {}
        self.candidate_pref = {}
        self.transfer_workers = {}
        self.incoming_runtime = {}
        self.incoming_tid_map = {}
        self.call_state = None
        self.call_lock = threading.RLock()
        self.gui_clients = set()
        self.gui_lock = threading.Lock()
        self.gui_token = base64.urlsafe_b64encode(os.urandom(18)).decode("ascii").rstrip("=")
        self.gui_enabled = not bool(getattr(args, "no_gui", False))
        self.listen_port = None
        self.listener = None
        self.modules = modules if modules is not None else load_optional_modules(self)
        self.staging = {}
        self._typing = {}
        self.hash_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=HASH_WORKERS, thread_name_prefix="sm-hash")
        self.verify_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=min(4, HASH_WORKERS), thread_name_prefix="sm-verify")
        self._flusher = None
        self._local_ips = None

    # --- basic helpers -----------------------------------------------------
    def log(self, msg):
        if getattr(self.args, "verbose", False):
            say("[sm] " + str(msg))

    def notify(self, text):
        if getattr(self.args, "cli", False) or getattr(self.args, "no_gui", False):
            say("\n* " + str(text))

    def prepare_tls_files(self):
        cert = os.path.join(self.home, "tls_cert.pem")
        key = os.path.join(self.home, "tls_key.pem")
        if not os.path.exists(cert):
            with open(cert, "w", encoding="ascii") as f:
                f.write(_TLS_CERT + "\n")
        if not os.path.exists(key):
            fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as f:
                f.write(_TLS_KEY + "\n")
            try:
                os.chmod(key, 0o600)
            except Exception:
                pass
        self._tls_cert_path = cert
        self._tls_key_path = key

    def local_ips(self):
        if self._local_ips is None:
            self._local_ips = lan_ips()
        return self._local_ips

    def self_gui_urls(self):
        port = self.listen_port or self.args.port
        out = []
        for ip in self.local_ips():
            host = "[%s]" % ip if ":" in ip else ip
            out.append("http://%s:%d/g/%s/" % (host, port, self.gui_token))
        out.append("http://127.0.0.1:%d/g/%s/" % (port, self.gui_token))
        return out

    def gui_entry_url(self):
        port = self.listen_port or self.args.port
        return "http://127.0.0.1:%d/g/%s/" % (port, self.gui_token)

    @property
    def verbose(self):
        return bool(getattr(self.args, "verbose", False))

    # --- lifecycle ---------------------------------------------------------
    def start(self):
        self.cleanup_staging()
        self.listener = Listener(self, self.args.port, strict_port=bool(getattr(self.args, "strict_port", False)))
        self.listener.start(self._tls_cert_path, self._tls_key_path)
        self.listen_port = self.listener.port
        if self.args.port and self.listen_port != self.args.port:
            say("Port %s was busy; listening on %s instead." % (self.args.port, self.listen_port))
        for target in list(getattr(self.args, "peer", None) or []):
            try:
                self.add_target(target, enabled=True, auto=False, persist=True, announce=False)
            except Exception as e:
                say("Ignoring peer target %r: %s" % (target, e))
        for row in self.store.list_addresses(enabled_only=True):
            if row["target"] not in self.self_targets:
                self.ensure_dialer(row["target"])
        self._flusher = threading.Thread(target=self._flush_loop, name="sm-flush", daemon=True)
        self._flusher.start()
        return self.listen_port

    def stop(self):
        if not self.running:
            return
        self.running = False
        self.shutdown_event.set()
        with self.dialer_lock:
            dials = list(self.dialers.values())
            self.dialers.clear()
        for d in dials:
            try:
                d.stop()
            except Exception:
                pass
        with self.lock:
            sessions = list(self.sessions.values())
        for s in sessions:
            try:
                s.close("shutting down")
            except Exception:
                pass
        for rt in list(self.transfer_workers.values()):
            try:
                rt.stop()
            except Exception:
                pass
        for b in list(self.incoming_runtime.values()):
            self._close_incoming_batch_files(b)
        if self.listener is not None:
            try:
                self.listener.stop()
            except Exception:
                pass
        try:
            self.hash_pool.shutdown(wait=False)
            self.verify_pool.shutdown(wait=False)
        except Exception:
            pass
        try:
            self.store.close()
        except Exception:
            pass

    def cleanup_staging(self):
        refs = set()
        try:
            for meta in self.store.list_transfers(active_only=True):
                if meta.get("stage_dir"):
                    refs.add(os.path.abspath(meta["stage_dir"]))
        except Exception:
            pass
        try:
            for entry in os.scandir(self.staging_dir):
                p = os.path.abspath(entry.path)
                if entry.is_dir(follow_symlinks=False) and p not in refs:
                    shutil.rmtree(entry.path, ignore_errors=True)
                elif entry.is_file(follow_symlinks=False):
                    try:
                        os.remove(entry.path)
                    except Exception:
                        pass
        except Exception:
            pass

    def _flush_loop(self):
        while not self.shutdown_event.is_set():
            now = time.monotonic()
            due = []
            with self.dirty_lock:
                for bid, (ts, meta) in list(self.dirty_transfers.items()):
                    if ts <= now:
                        due.append(meta)
                        self.dirty_transfers.pop(bid, None)
            for meta in due:
                try:
                    self.publish("transfer", {"transfer": self.sanitize_transfer(meta)})
                except Exception:
                    pass
            self.shutdown_event.wait(0.1)

    # --- event bus ---------------------------------------------------------
    def publish(self, event, data):
        with self.gui_lock:
            clients = list(self.gui_clients)
        if not clients:
            return
        item = (event, data)
        for c in clients:
            try:
                c.q.put_nowait(item)
            except queue.Full:
                c.overflow = True

    def add_gui_client(self, client):
        with self.gui_lock:
            self.gui_clients.add(client)
        self.publish_peers()

    def remove_gui_client(self, client):
        with self.gui_lock:
            self.gui_clients.discard(client)

    def gui_client_count(self):
        with self.gui_lock:
            return len(self.gui_clients)

    def publish_peers(self):
        self.publish("peers", {"peers": self.peers_public()})

    def publish_targets(self):
        self.publish("targets", {"targets": self.addresses_public()})

    def _pub_message(self, msg):
        self.publish("message", {"peer": msg.get("peer"), "message": msg})

    def _pub_message_update(self, msg):
        if msg:
            self.publish("message_update", {"peer": msg.get("peer"), "message": msg})

    # --- targets / dialers -------------------------------------------------
    def _is_own_address(self, target, cands):
        if not self.listen_port:
            return False
        mine = set(["127.0.0.1", "::1", "localhost", "0.0.0.0", "::"]) | set(self.local_ips())
        try:
            mine.add(socket.gethostname())
        except Exception:
            pass
        for c in cands:
            if int(c.get("port", 0)) == int(self.listen_port) and c.get("host") in mine:
                return True
        return False

    def add_target(self, target, enabled=True, auto=False, persist=True, announce=True):
        target = str(target).strip()
        cands = parse_target_candidates(target)
        if self._is_own_address(target, cands):
            raise ValueError("that address is this device itself")
        if persist:
            self.store.upsert_address(target, enabled=enabled, auto=auto)
        if enabled:
            self.ensure_dialer(target)
        else:
            self.remove_dialer(target)
        if announce:
            self.publish_targets()
        return target

    def ensure_dialer(self, target):
        with self.dialer_lock:
            d = self.dialers.get(target)
            if d is not None and d.is_alive() and not d.stop_event.is_set():
                return d
            d = Dialer(self, target)
            self.dialers[target] = d
            d.start()
            return d

    def remove_dialer(self, target):
        with self.dialer_lock:
            d = self.dialers.pop(target, None)
        if d is not None:
            d.stop()

    def set_target_enabled(self, target, enabled):
        rows = [r for r in self.store.list_addresses() if r["target"] == target]
        if not rows:
            raise ValueError("unknown target")
        self.store.set_address_enabled(target, enabled)
        if enabled:
            self.ensure_dialer(target)
        else:
            self.remove_dialer(target)
        self.publish_targets()

    def remove_target(self, target):
        self.remove_dialer(target)
        self.store.remove_address(target)
        self.publish_targets()

    def on_self_target(self, target):
        self.self_targets.add(target)
        try:
            self.store.set_address_enabled(target, False)
            self.store.set_peer_alert(self.identity.fp, "")
        except Exception:
            pass
        self.publish("toast", {"text": "%s is this device's own address; target disabled." % target, "level": "warn"})
        self.publish_targets()

    def disconnect_peer(self, fp):
        peer = self.store.get_peer(fp)
        with self.lock:
            sess = self.sessions.get(fp)
        if sess is not None:
            sess.close("disconnected by user")
        self.paused_peers[fp] = time.time() + 3.0
        changed = False
        for row in self.store.list_addresses(fp=fp):
            self.store.set_address_enabled(row["target"], False)
            self.remove_dialer(row["target"])
            changed = True
        with self.dialer_lock:
            for target, d in list(self.dialers.items()):
                if d.last_fp == fp:
                    self.remove_dialer(target)
                    self.store.set_address_enabled(target, False)
                    changed = True
        if changed:
            self.publish_targets()
        self.publish("toast", {"text": "Disconnected from %s" % (peer["name"] if peer else fp[:8]), "level": "info"})

    def addresses_public(self):
        out = []
        with self.dialer_lock:
            dialers = dict(self.dialers)
        for row in self.store.list_addresses():
            d = dialers.get(row["target"])
            online = bool(row["fp"] and row["fp"] in self.sessions)
            out.append({
                "target": row["target"], "fp": row["fp"], "enabled": bool(row["enabled"]),
                "auto": bool(row["auto"]), "last_ok": row["last_ok"], "fail_count": row["fail_count"],
                "online": online, "dialing": bool(d and d.is_alive()),
                "last_error": (d.last_error if d else ""),
            })
        return out

    def peers_public(self):
        with self.lock:
            sessions = dict(self.sessions)
        out = []
        for p in self.store.list_peers():
            fp = p["fp"]
            sess = sessions.get(fp)
            online = bool(sess and not sess.closed)
            peer_name = p["name"]
            if sess and not sess.closed:
                try:
                    sess_info = sess.info()
                except Exception:
                    sess_info = None
            else:
                sess_info = None
            try:
                safety = compute_safety_number(self.identity.bundle, p["bundle"])[0]
            except Exception:
                safety = p.get("safety") or ""
            out.append({
                "fp": fp, "name": peer_name, "online": online,
                "verified": p["verified"], "blocked": p["blocked"], "alert": p["alert"],
                "safety": safety, "first_seen": p["first_seen"], "last_seen": p["last_seen"],
                "instance_id": p["instance_id"], "session": sess_info,
                "unread": self.store.unread_count(fp),
                "addresses": [r["target"] for r in self.store.list_addresses(fp=fp)],
            })
        return out

    def resolve_peer(self, name_or_fp, required=True):
        if not name_or_fp:
            if required:
                raise ValueError("no peer specified")
            return None
        fp = str(name_or_fp).strip()
        peer = self.store.get_peer(fp)
        if peer:
            return peer
        peer = self.store.find_peer_by_name(fp)
        if peer:
            return peer
        if required:
            raise ValueError("unknown peer %r" % name_or_fp)
        return None

    def dial_target(self, dialer, target):
        cands = parse_target_candidates(target)
        with self.dialer_lock:
            pref = self.candidate_pref.get(target)
        if pref:
            cands = sorted(cands, key=lambda c: 0 if c["kind"] == pref else 1)
        last_err = None
        for cand in cands:
            if dialer.stop_event.is_set() or not self.running:
                raise AuthRejected("dialer stopped", False)
            conn = None
            try:
                conn = _connect_candidate(cand, timeout=CONNECT_TIMEOUT)
                ctx, info, hello = handshake_perform(
                    conn, self.identity, False, self.listen_port or 0, timeout=CONNECT_TIMEOUT + 2)
                if info["fp"] == self.identity.fp:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    raise SelfTarget()
                self.candidate_pref[target] = cand["kind"]
                return self.attach_session(conn, ctx, info, initiator=True, address=target)
            except (SelfTarget, DuplicateSession, AuthRejected):
                try:
                    if conn is not None:
                        conn.close()
                except Exception:
                    pass
                raise
            except Exception as e:
                last_err = e
                try:
                    if conn is not None:
                        conn.close()
                except Exception:
                    pass
                continue
        raise AuthRejected(str(last_err) if last_err else "all transports failed", False)

    def handle_app_conn(self, conn, incoming=True):
        try:
            ctx, info, hello = handshake_perform(
                conn, self.identity, True, self.listen_port or 0, timeout=HANDSHAKE_TIMEOUT)
            if info["fp"] == self.identity.fp:
                conn.close()
                return
            self.attach_session(conn, ctx, info, initiator=False, address="")
        except Exception as e:
            if self.verbose:
                self.log("inbound connection failed: %s" % e)
            try:
                conn.close()
            except Exception:
                pass

    def attach_session(self, conn, ctx, info, initiator, address=""):
        fp = info["fp"]
        bundle = info["bundle"]
        if fp == self.identity.fp:
            raise AuthRejected("connected to self", True)
        if self.paused_peers.get(fp, 0) > time.time():
            raise AuthRejected("peer paused after disconnect", False)
        existing = self.store.get_peer(fp)
        if existing is not None and existing["bundle"] != bundle:
            self.publish("toast", {"text": "Security alert: identity key mismatch for %s; connection refused." % fp[:8], "level": "error"})
            raise AuthRejected("identity key mismatch", True)
        ok, peer, reason = self.store.trust_peer_identity(bundle, info["name"], info["instance_id"])
        if not ok or peer is None:
            raise AuthRejected(reason or "identity rejected", True)
        if peer.get("blocked"):
            raise AuthRejected("peer is blocked", True)
        if existing is None:
            for p in self.store.list_peers():
                if p["fp"] != fp and p["verified"] and (p["name"] or "").lower() == (peer["name"] or "").lower():
                    self.store.set_peer_alert(fp, "same name as verified peer %s" % p["fp"][:8])
                    peer = self.store.get_peer(fp)
                    self.publish("toast", {"text": "Warning: a new identity (%s) uses the name %r of a verified peer. Verify the safety number!" % (fp[:8], peer["name"]), "level": "warn"})
                    break
        if address:
            rows = [a for a in self.store.list_addresses() if a["target"] == address]
            if rows and rows[0]["fp"] and rows[0]["fp"] != fp:
                self.publish("toast", {"text": "Security alert: %s presented a different identity than before. Refused." % address, "level": "error"})
                raise AuthRejected("target %s is bound to a different identity" % address, True)
        # Resolve simultaneous/duplicate connections deterministically.
        with self.lock:
            existing_sess = self.sessions.get(fp)
            if existing_sess is not None and not existing_sess.closed:
                local_smaller = self.identity.instance_id < (peer.get("instance_id") or "")
                prefer_new = (bool(initiator) == bool(local_smaller))
                if not prefer_new:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    raise DuplicateSession(fp)
                try:
                    existing_sess.close("replaced by preferred session")
                except Exception:
                    pass
            session = Session(self, conn, fp, ctx, initiator, address=address)
            self.sessions[fp] = session
        if address:
            rows = [a for a in self.store.list_addresses() if a["target"] == address]
            if rows:
                self.store.address_ok(address, fp)
            else:
                self.store.upsert_address(address, fp=fp, enabled=True, auto=False, touch_ok=True)
        self.store.touch_peer(fp)
        self.paused_peers.pop(fp, None)
        self.log("peer %s (%s) connected via %s (%s)" % (peer["name"], fp[:8], session.transport, "out" if initiator else "in"))
        self.publish_peers()
        if not initiator:
            self._maybe_learn_target(session, info, conn)
            self.publish_targets()
        try:
            self.on_session_ready(session)
        except Exception as e:
            self.log("session ready error: %s" % e)
        return session

    def _maybe_learn_target(self, session, info, conn):
        try:
            peer = conn.peername()
            if not peer or not isinstance(peer, tuple) or len(peer) < 1:
                return
            ip = str(peer[0])
            if ip.startswith("::ffff:"):
                ip = ip[7:]
            if ip.startswith("127.") or ip == "::1" or ip == "localhost" or ip == "0.0.0.0":
                return
            if not is_private_host(ip) and ip not in self.local_ips():
                return
            port = int(info.get("port") or 0)
            if port < 1 or port > 65535 or port == self.listen_port:
                return
            target = ("[%s]:%d" % (ip, port)) if ":" in ip else ("%s:%d" % (ip, port))
            rows = [a for a in self.store.list_addresses() if a["target"] == target]
            if rows:
                if rows[0]["fp"] is None:
                    self.store.upsert_address(target, fp=session.peer_fp, enabled=True, auto=True)
                return
            self.store.upsert_address(target, fp=session.peer_fp, enabled=True, auto=True)
            self.ensure_dialer(target)
            self.log("learned reconnect address %s for %s" % (target, session.peer_fp[:8]))
        except Exception:
            pass

    def on_session_ready(self, session):
        fp = session.peer_fp
        peer = self.store.get_peer(fp)
        self.publish("presence", {"peer": fp, "online": True})
        self._flush_for_peer(session)
        self.call_on_session_ready(session)
        if peer:
            self.notify("%s is online" % peer["name"])

    def on_session_closed(self, session, reason):
        fp = session.peer_fp
        removed = False
        with self.lock:
            if self.sessions.get(fp) is session:
                del self.sessions[fp]
                removed = True
        if not removed:
            return
        self.log("session with %s closed: %s" % (fp[:8], reason))
        # Stop outgoing streaming workers for this peer (transfer state is kept).
        with self.lock:
            rts = [(bid, rt) for bid, rt in self.transfer_workers.items() if rt.meta.get("fp") == fp]
        for bid, rt in rts:
            try:
                rt.stop()
            except Exception:
                pass
            with self.lock:
                if self.transfer_workers.get(bid) is rt:
                    self.transfer_workers.pop(bid, None)
            try:
                self._save_transfer(rt.meta, force=True)
            except Exception:
                pass
        with self.lock:
            batches = [(bid, b) for bid, b in self.incoming_runtime.items() if b.meta.get("fp") == fp]
        for bid, b in batches:
            self._unregister_incoming(b)
            with self.lock:
                if self.incoming_runtime.get(bid) is b:
                    self.incoming_runtime.pop(bid, None)
            if not b.finished and not b.failed:
                self._close_incoming_batch_files(b)
                try:
                    self._save_transfer(b.meta, force=True)
                except Exception:
                    pass
        self.publish("presence", {"peer": fp, "online": False})
        self.publish("typing", {"peer": fp, "on": False})
        self.publish_peers()
        self.call_on_session_closed(session, reason)
        threading.Thread(target=self._grace_wait, args=(fp,), name="sm-grace", daemon=True).start()

    def _grace_wait(self, fp):
        if self.shutdown_event.wait(self.grace_secs):
            return
        if not self.running:
            return
        with self.lock:
            if fp in self.sessions:
                return
        self._grace_expired(fp)

    def _grace_expired(self, fp):
        if fp in self.sessions:
            return
        for meta in self.store.list_transfers(fp=fp, active_only=True):
            if meta.get("status") not in ("transferring", "accepted", "running"):
                continue
            meta["status"] = "interrupted"
            try:
                self._save_transfer(meta, force=True)
            except Exception:
                pass
            self._set_transfer_message(meta, "interrupted")
            self._publish_transfer(meta, force=True)
        self.notify("Peer connection lost; active transfers are paused and will resume automatically when the peer reconnects.")

    # --- transfer persistence / summaries ---------------------------------
    def _save_transfer(self, meta, force=False):
        bid = meta.get("bid")
        if not bid:
            return
        now = time.monotonic()
        with self.save_lock:
            last = self.last_transfer_save.get(bid, 0.0)
            if not force and now - last < 1.5:
                return
            self.last_transfer_save[bid] = now
        try:
            self.store.save_transfer(meta)
        except Exception as e:
            self.log("save transfer %s failed: %s" % (bid, e))

    def _delete_transfer(self, bid):
        try:
            self.store.delete_transfer(bid)
        except Exception:
            pass
        with self.dirty_lock:
            self.dirty_transfers.pop(bid, None)
        with self.save_lock:
            self.last_transfer_save.pop(bid, None)

    def _transfer_runtime(self, bid):
        with self.lock:
            return self.transfer_workers.get(bid) or self.incoming_runtime.get(bid)

    def sanitize_transfer(self, meta):
        entries = meta.get("entries") or []
        files = [e for e in entries if e.get("type") == "file"]
        total = int(meta.get("total_size") or sum(e.get("size", 0) for e in files))
        done = 0
        for e in files:
            if e.get("status") == "done":
                done += e.get("size", 0)
            else:
                done += min(int(e.get("done", 0) or 0), e.get("size", 0))
        done = min(done, total)
        rt = self._transfer_runtime(meta.get("bid"))
        rate = 0.0
        status = meta.get("status", "")
        if rt is not None and status in ("transferring", "accepted", "running"):
            try:
                rate = rt.meter.rate()
            except Exception:
                rate = 0.0
        eta = None
        if rate > 1.0 and done < total:
            eta = (total - done) / rate
        return {
            "bid": meta.get("bid"), "fp": meta.get("fp"), "dir": meta.get("dir"),
            "kind": meta.get("kind"), "name": meta.get("name"), "note": meta.get("note", ""),
            "status": status, "total_size": total, "done_bytes": done,
            "files_total": len(files), "files_done": sum(1 for e in files if e.get("status") == "done"),
            "dirs_total": len(entries) - len(files), "created": meta.get("created"),
            "error": meta.get("error", ""), "rate": rate, "eta": eta,
            "saved_to": meta.get("final_root_rel") if meta.get("kind") == "folder" and status == "done" else "",
            "duration": meta.get("duration", 0), "mime": meta.get("mime", ""),
            "message_id": meta.get("message_id"),
            "pending_offer": status == "offer" and meta.get("dir") == "in",
        }

    def _publish_transfer(self, meta, force=False):
        bid = meta.get("bid")
        if not bid:
            return
        if force:
            with self.dirty_lock:
                self.dirty_transfers.pop(bid, None)
            self.publish("transfer", {"transfer": self.sanitize_transfer(meta)})
        else:
            with self.dirty_lock:
                self.dirty_transfers[bid] = (time.monotonic() + EVENT_PROGRESS_EVERY, meta)

    def _set_transfer_message(self, meta, status, meta_updates=None, save=False):
        msg_id = meta.get("message_id")
        if not msg_id:
            return None
        msg = self.store.get_message(msg_id)
        if not msg:
            return None
        m = dict(msg.get("meta") or {})
        if meta_updates:
            m.update(meta_updates)
        msg = self.store.update_message(msg_id, status=status, fields={"meta": m})
        if msg:
            self._pub_message_update(msg)
        return msg

    def _list_peer_transfers(self, fp=None, direction=None, active_only=True):
        out = []
        for meta in self.store.list_transfers(fp=fp, active_only=active_only):
            if direction and meta.get("dir") != direction:
                continue
            out.append(meta)
        return out

    # --- incoming helpers --------------------------------------------------
    def start_incoming_batch(self, meta):
        bid = meta["bid"]
        with self.lock:
            b = self.incoming_runtime.get(bid)
            if b is not None and not b.finished and not b.failed:
                return b
            b = IncomingBatch(self, meta)
            self.incoming_runtime[bid] = b
            for tid in b.by_tid:
                self.incoming_tid_map[tid] = (b, b.by_tid[tid])
            return b

    def _unregister_incoming(self, batch):
        with self.lock:
            for tid, pair in list(self.incoming_tid_map.items()):
                if pair[0] is batch:
                    self.incoming_tid_map.pop(tid, None)

    def _close_incoming_batch_files(self, batch):
        with batch.lock:
            for tid, st in list(batch.files.items()):
                try:
                    st["fh"].close()
                except Exception:
                    pass
            batch.files.clear()

    def on_data(self, session, tid, offset, chunk):
        with self.lock:
            pair = self.incoming_tid_map.get(tid)
        if pair is None:
            return
        batch, e = pair
        if batch.meta.get("fp") != session.peer_fp:
            return
        batch.receive_data(tid, offset, chunk)

    def _incoming_file_done(self, batch, e, all_done):
        msg_id = batch.meta.get("message_id")
        if not msg_id:
            return
        msg = self.store.get_message(msg_id)
        if not msg:
            return
        meta = dict(msg.get("meta") or {})
        kind = batch.meta.get("kind")
        if kind in ("file", "voice"):
            meta.update({
                "file_id": e.get("file_id"), "saved_to": e.get("saved_to"),
                "name": e.get("final_name") or os.path.basename(e.get("rel") or batch.meta.get("name") or "file"),
                "size": e.get("size", 0), "sha256": e.get("sha256", ""),
                "mime": guess_mime(e.get("final_name") or e.get("rel") or "file"),
            })
            if kind == "voice":
                meta["duration"] = batch.meta.get("duration", 0)
        else:
            meta["files_done"] = sum(1 for x in batch.meta.get("entries", [])
                                     if x.get("type") == "file" and x.get("status") == "done")
        meta["batch_id"] = batch.bid
        new = self.store.update_message(msg_id, fields={"meta": meta})
        if new:
            self._pub_message_update(new)

    def _finish_incoming_batch(self, batch):
        with self.lock:
            if batch.finished or batch.failed:
                return
            batch.finished = True
            if self.incoming_runtime.get(batch.bid) is batch:
                self.incoming_runtime.pop(batch.bid, None)
            self._unregister_incoming(batch)
        meta = batch.meta
        fp = meta.get("fp")
        meta["status"] = "done"
        kind = meta.get("kind")
        # Preserve directory mtimes (best effort; files first, dirs deepest first).
        if kind == "folder":
            try:
                dirs = [e for e in meta["entries"] if e["type"] == "dir"]
                dirs.sort(key=lambda e: e["rel"].count("/"), reverse=True)
                for e in dirs:
                    try:
                        d = _safe_join(batch.root_dir, e["rel"])
                        mt = float(e.get("mtime") or 0)
                        if mt > 0:
                            os.utime(lp(d), (mt, mt))
                    except Exception:
                        pass
            except Exception:
                pass
        msg = self.store.get_message(meta.get("message_id")) if meta.get("message_id") else None
        saved_to = ""
        if kind == "folder":
            saved_to = meta.get("final_root_rel", "")
            if msg:
                m = dict(msg.get("meta") or {})
                m.update({"batch_id": batch.bid, "saved_to": saved_to,
                          "files_done": sum(1 for x in meta["entries"] if x["type"] == "file" and x.get("status") == "done"),
                          "size": meta.get("total_size", 0)})
                msg = self.store.update_message(msg["id"], status="done", fields={"meta": m})
                self._pub_message_update(msg)
        elif msg and msg.get("status") != "done":
            msg = self.store.update_message(msg["id"], status="done")
            self._pub_message_update(msg)
        self._publish_transfer(meta, force=True)
        self._delete_transfer(batch.bid)
        try:
            shutil.rmtree(lp(batch.dir), ignore_errors=True)
        except Exception:
            pass
        sess = self.sessions.get(fp)
        if sess and not sess.closed:
            try:
                sess.send_ctrl({"t": "batch_done", "bid": batch.bid})
            except Exception:
                pass
        peer = self.store.get_peer(fp)
        pname = peer["name"] if peer else fp[:8]
        if kind == "folder":
            self.publish("toast", {"text": "Folder %r from %s saved to %s" % (meta.get("name"), pname, saved_to), "level": "ok"})
            self.notify("Saved folder %r from %s to %s" % (meta.get("name"), pname, os.path.join(self.download_dir, saved_to)))
        else:
            self.publish("toast", {"text": "%s from %s saved" % (meta.get("name"), pname), "level": "ok"})
            self.notify("Saved %r from %s" % (meta.get("name"), pname))

    def _fail_incoming_batch(self, batch, reason):
        with self.lock:
            if batch.finished or batch.failed:
                return
            batch.failed = True
            if self.incoming_runtime.get(batch.bid) is batch:
                self.incoming_runtime.pop(batch.bid, None)
            self._unregister_incoming(batch)
        self._close_incoming_batch_files(batch)
        meta = batch.meta
        meta["status"] = "failed"
        meta["error"] = str(reason)
        msg_id = meta.get("message_id")
        msg = self.store.get_message(msg_id) if msg_id else None
        if msg:
            m = dict(msg.get("meta") or {})
            m["error"] = str(reason)
            m["batch_id"] = batch.bid
            self.store.update_message(msg_id, status="failed", fields={"meta": m})
            msg = self.store.get_message(msg_id)
            self._pub_message_update(msg)
        self._publish_transfer(meta, force=True)
        self._delete_transfer(batch.bid)
        # Cleanup partials and any already-finalized files of this batch? Keep saved files.
        try:
            shutil.rmtree(lp(batch.dir), ignore_errors=True)
        except Exception:
            pass
        sess = self.sessions.get(meta.get("fp"))
        if sess and not sess.closed:
            try:
                sess.send_ctrl({"t": "cancel", "bid": batch.bid, "reason": "receive failed: %s" % reason})
            except Exception:
                pass
        self.publish("toast", {"text": "Incoming %s failed: %s" % (meta.get("name"), reason), "level": "error"})

    # --- outgoing helpers --------------------------------------------------
    def _fail_outgoing_batch(self, bid, reason):
        meta = self.store.load_transfer(bid)
        with self.lock:
            rt = self.transfer_workers.pop(bid, None)
        if rt is not None:
            try:
                rt.stop()
            except Exception:
                pass
        if not meta:
            return
        if meta.get("status") in ("done", "cancelled", "declined", "failed"):
            return
        meta["status"] = "failed"
        meta["error"] = str(reason)
        self._set_transfer_message(meta, "failed", {"error": str(reason)})
        self._publish_transfer(meta, force=True)
        self._delete_transfer(bid)
        self._cleanup_stage(meta)
        sess = self.sessions.get(meta.get("fp"))
        if sess and not sess.closed:
            try:
                sess.send_ctrl({"t": "cancel", "bid": bid, "reason": str(reason)})
            except Exception:
                pass
        self.publish("toast", {"text": "Transfer %s failed: %s" % (meta.get("name"), reason), "level": "error"})

    def _cleanup_stage(self, meta):
        uid = meta.get("staging_uid")
        stage_dir = meta.get("stage_dir")
        if stage_dir and _is_within(stage_dir, self.staging_dir):
            shutil.rmtree(lp(stage_dir), ignore_errors=True)
        if uid:
            self.staging.pop(uid, None)


    # --- messaging ---------------------------------------------------------
    def send_text(self, peer_ref, text):
        peer = self.resolve_peer(peer_ref)
        if not isinstance(text, str):
            text = str(text)
        text = text.replace("\r\n", "\n")
        if not text.strip():
            raise ValueError("message text is empty")
        if len(text) > MAX_TEXT:
            raise ValueError("message too long")
        fp = peer["fp"]
        msg = {"id": os.urandom(10).hex(), "peer": fp, "dir": "out", "kind": "text",
               "text": text, "ts": time.time(), "status": "queued", "meta": {}}
        msg = self.store.add_message(msg)
        self._pub_message(msg)
        with self.lock:
            sess = self.sessions.get(fp)
        if sess is not None and not sess.closed:
            try:
                self._send_text_over(sess, msg)
                msg = self.store.get_message(msg["id"])
            except Exception as e:
                self.log("send_text deferred: %s" % e)
        return msg

    def _send_text_over(self, session, msg):
        session.send_ctrl({"t": "msg", "id": msg["id"], "ts": msg["ts"], "text": msg.get("text", "")})
        new = self.store.update_message(msg["id"], status="sent")
        if new:
            self._pub_message_update(new)
        return new

    def send_typing(self, peer_ref, on):
        peer = self.resolve_peer(peer_ref)
        with self.lock:
            sess = self.sessions.get(peer["fp"])
        if sess is not None and not sess.closed:
            try:
                sess.send_ctrl({"t": "typing", "on": bool(on)})
            except Exception:
                pass

    def mark_read(self, peer_ref):
        peer = self.resolve_peer(peer_ref)
        fp = peer["fp"]
        msgs = self.store.mark_read_incoming(fp)
        ids = [m["id"] for m in msgs]
        if not ids:
            return {"peer": fp, "ids": []}
        self.publish("read", {"peer": fp, "ids": ids})
        with self.lock:
            sess = self.sessions.get(fp)
        if sess is not None and not sess.closed:
            try:
                sess.send_ctrl({"t": "ack", "ids": ids, "status": "read"})
            except Exception:
                pass
        return {"peer": fp, "ids": ids}

    def history(self, peer_ref, before=None, limit=200):
        peer = self.resolve_peer(peer_ref)
        limit = max(1, min(int(limit or 200), 500))
        before_ts = None
        if before is not None:
            try:
                before_ts = float(before)
            except Exception:
                before_ts = None
        msgs = self.store.list_messages(peer["fp"], limit=limit, before_ts=before_ts)
        out = []
        for m in msgs:
            if m.get("kind") in ("file", "folder", "voice"):
                bid = (m.get("meta") or {}).get("batch_id")
                tm = self.store.load_transfer(bid) if bid else None
                if tm:
                    m = dict(m)
                    m["transfer"] = self.sanitize_transfer(tm)
            out.append(m)
        return out

    # --- incoming control messages ----------------------------------------
    def on_ctrl(self, session, obj):
        t = obj.get("t")
        try:
            if t == "msg":
                self._ctrl_msg(session, obj)
            elif t == "ack":
                self._ctrl_ack(session, obj)
            elif t == "typing":
                self.publish("typing", {"peer": session.peer_fp, "on": bool(obj.get("on"))})
            elif t == "offer":
                self._ctrl_offer(session, obj)
            elif t == "accept":
                self._ctrl_accept(session, obj)
            elif t == "decline":
                self._ctrl_decline(session, obj)
            elif t == "sync":
                self._ctrl_sync(session, obj)
            elif t == "sync_ack":
                self._ctrl_sync_ack(session, obj)
            elif t == "prog":
                self._ctrl_prog(session, obj)
            elif t == "file_begin":
                self._ctrl_file_begin(session, obj)
            elif t == "file_done":
                self._ctrl_file_done(session, obj)
            elif t == "file_restart":
                self._ctrl_file_restart(session, obj)
            elif t == "need":
                self._ctrl_need(session, obj)
            elif t == "batch_done":
                self._ctrl_batch_done(session, obj)
            elif t == "cancel":
                self._ctrl_cancel(session, obj)
            elif t == "call":
                self.handle_call_ctrl(session, obj)
            else:
                if self.verbose:
                    self.log("ignoring unknown ctrl %r" % (t,))
        except Exception as e:
            self.log("ctrl %r handler error: %s" % (t, e))

    def _ctrl_msg(self, session, obj):
        mid = obj.get("id")
        if not isinstance(mid, str) or not re.match(r"^[A-Za-z0-9_-]{4,64}$", mid):
            return
        fp = session.peer_fp
        existing = self.store.get_message(mid)
        if existing:
            if existing["peer"] == fp and existing["dir"] == "in":
                try:
                    session.send_ctrl({"t": "ack", "ids": [mid], "status": "delivered"})
                except Exception:
                    pass
            return
        text = obj.get("text")
        if not isinstance(text, str) or len(text) > MAX_TEXT:
            return
        try:
            ts = float(obj.get("ts") or time.time())
        except Exception:
            ts = time.time()
        msg = {"id": mid, "peer": fp, "dir": "in", "kind": "text", "text": text, "ts": ts,
               "status": "delivered", "meta": {}}
        msg = self.store.add_message(msg)
        try:
            session.send_ctrl({"t": "ack", "ids": [mid], "status": "delivered"})
        except Exception:
            pass
        self._pub_message(msg)
        peer = self.store.get_peer(fp)
        self.notify("Message from %s: %s" % (peer["name"] if peer else fp[:8], text[:160]))
        self.publish("notify", {"peer": fp, "text": "%s: %s" % (peer["name"] if peer else fp[:8], text[:120]),
                                "kind": "message"})

    def _ctrl_ack(self, session, obj):
        ids = obj.get("ids")
        status = obj.get("status")
        if not isinstance(ids, list) or status not in ("delivered", "read"):
            return
        rank = {"queued": 0, "sending": 0, "sent": 1, "delivered": 2, "read": 3}
        fp = session.peer_fp
        for mid in ids[:5000]:
            if not isinstance(mid, str):
                continue
            msg = self.store.get_message(mid)
            if not msg or msg["peer"] != fp or msg["dir"] != "out":
                continue
            cur = msg.get("status", "")
            if cur not in rank or rank[cur] >= rank[status]:
                continue
            new = self.store.update_message(mid, status=status)
            self._pub_message_update(new)

    def _ctrl_typing(self, session, obj):
        pass  # handled in on_ctrl

    # --- offers / decisions ------------------------------------------------
    def _offer_payload(self, meta):
        entries = []
        for e in meta.get("entries", []):
            entries.append({"tid": e["tid"], "rel": e["rel"], "type": e["type"],
                            "size": e.get("size", 0), "mtime": e.get("mtime", 0)})
        return {"t": "offer", "bid": meta["bid"], "kind": meta["kind"], "name": meta.get("name", ""),
                "note": meta.get("note", ""), "entries": entries,
                "duration": meta.get("duration", 0), "mime": meta.get("mime", "")}

    def _send_offer(self, meta, session):
        session.send_ctrl(self._offer_payload(meta))

    def _ctrl_offer(self, session, obj):
        try:
            clean = validate_offer(obj)
        except ValueError as e:
            bid = str(obj.get("bid") or "") if isinstance(obj, dict) else ""
            if re.match(r"^[0-9a-f]{8,64}$", bid):
                try:
                    session.send_ctrl({"t": "decline", "bid": bid, "reason": "invalid offer: %s" % e})
                except Exception:
                    pass
            return
        fp = session.peer_fp
        bid = clean["bid"]
        existing = self.store.load_transfer(bid)
        if existing is not None:
            if existing.get("fp") != fp or existing.get("dir") != "in":
                return
            st = existing.get("status")
            if st in ("accepted", "transferring", "running", "interrupted"):
                if existing.get("status") == "interrupted":
                    existing["status"] = "transferring"
                b = self.start_incoming_batch(existing)
                self._save_transfer(existing, force=True)
                self._set_transfer_message(existing, "transferring")
                self._publish_transfer(existing, force=True)
                session.send_ctrl({"t": "accept", "bid": bid})
                if not b.by_tid:
                    self._finish_incoming_batch(b)
            elif st == "offer":
                pass
            elif st == "done":
                try:
                    session.send_ctrl({"t": "batch_done", "bid": bid})
                except Exception:
                    pass
            elif st == "declined":
                try:
                    session.send_ctrl({"t": "decline", "bid": bid})
                except Exception:
                    pass
            else:
                try:
                    session.send_ctrl({"t": "cancel", "bid": bid, "reason": "cancelled"})
                except Exception:
                    pass
            return
        now = time.time()
        msg_id = os.urandom(10).hex()
        kind = clean["kind"]
        meta = {"bid": bid, "fp": fp, "dir": "in", "kind": kind, "name": clean["name"],
                "note": clean["note"], "entries": clean["entries"], "total_size": clean["total_size"],
                "done_bytes": 0, "created": now, "message_id": msg_id, "status": "offer",
                "duration": clean["duration"], "mime": clean["mime"]}
        msg_meta = {"batch_id": bid, "name": clean["name"], "size": clean["total_size"],
                    "files": clean["files"], "dirs": clean["dirs"], "note": clean["note"]}
        if kind == "voice":
            msg_meta.update({"duration": clean["duration"], "mime": clean["mime"]})
            msg = {"id": msg_id, "peer": fp, "dir": "in", "kind": "voice", "ts": now,
                   "status": "offer", "meta": msg_meta}
            msg = self.store.add_message(msg)
            self.store.save_transfer(meta)
            self._pub_message(msg)
            peer = self.store.get_peer(fp)
            pname = peer["name"] if peer else fp[:8]
            self.notify("Voice message from %s (%s)" % (pname, human(clean["total_size"])))
            self._accept_incoming_offer(meta, session)
            return
        msg = {"id": msg_id, "peer": fp, "dir": "in", "kind": kind, "ts": now,
               "status": "offer", "meta": msg_meta}
        msg = self.store.add_message(msg)
        self.store.save_transfer(meta)
        self._pub_message(msg)
        self._publish_transfer(meta, force=True)
        peer = self.store.get_peer(fp)
        pname = peer["name"] if peer else fp[:8]
        what = "folder" if kind == "folder" else "file"
        desc = "%s (%s, %d file%s)" % (clean["name"], human(clean["total_size"]), clean["files"],
                                       "" if clean["files"] == 1 else "s")
        self.notify("Incoming %s offer from %s: %s — use 'accept %s' (asks twice) or 'decline %s'." % (
            what, pname, desc, bid[:8], bid[:8]))
        self.publish("notify", {"peer": fp, "kind": "offer",
                                "text": "%s wants to send %s %s (%s)" % (pname, what, clean["name"], human(clean["total_size"]))})

    def _decide_bid(self, bid):
        if not isinstance(bid, str):
            raise ValueError("bad batch id")
        bids = [b for b in self.store.list_transfers(active_only=True) if b["bid"].startswith(bid)]
        if not bids:
            raise ValueError("no pending offer matches %r" % bid)
        if len(bids) > 1:
            raise ValueError("ambiguous batch id")
        return bids[0]

    def _accept_incoming_offer(self, meta, session=None):
        fp = meta["fp"]
        sess = session
        if sess is None:
            with self.lock:
                sess = self.sessions.get(fp)
        if sess is None or sess.closed:
            raise ConnectionError("peer is offline; accept the offer when they reconnect")
        meta["status"] = "transferring"
        b = self.start_incoming_batch(meta)
        self._save_transfer(meta, force=True)
        self._set_transfer_message(meta, "transferring")
        self._publish_transfer(meta, force=True)
        sess.send_ctrl({"t": "accept", "bid": meta["bid"]})
        if not b.by_tid:
            self._finish_incoming_batch(b)
        return meta

    def decide_offer(self, bid, accept):
        meta = self.store.load_transfer(bid) if isinstance(bid, str) and len(bid) >= 8 else None
        if meta is None:
            # allow short bid prefix like the CLI and GUI use
            try:
                meta = self._decide_bid(bid)
            except ValueError as e:
                raise ValueError(str(e))
        if meta.get("dir") != "in" or meta.get("status") != "offer":
            raise ValueError("offer is no longer pending")
        fp = meta["fp"]
        with self.lock:
            sess = self.sessions.get(fp)
        if sess is None or sess.closed:
            raise ConnectionError("peer is offline; try again when they reconnect")
        if accept:
            self._accept_incoming_offer(meta, sess)
            return meta
        peer = self.store.get_peer(fp)
        meta["status"] = "declined"
        self._set_transfer_message(meta, "declined")
        self._publish_transfer(meta, force=True)
        self._delete_transfer(meta["bid"])
        try:
            sess.send_ctrl({"t": "decline", "bid": meta["bid"]})
        except Exception:
            pass
        self.notify("Declined %s from %s" % (meta.get("name"), peer["name"] if peer else fp[:8]))
        return meta

    def _ctrl_accept(self, session, obj):
        bid = obj.get("bid")
        if not isinstance(bid, str):
            return
        meta = self.store.load_transfer(bid)
        if not meta or meta.get("fp") != session.peer_fp or meta.get("dir") != "out":
            return
        if meta.get("status") in ("declined", "cancelled", "done", "failed"):
            return
        with self.lock:
            running = self.transfer_workers.get(bid)
        if running is not None and not running.stop_flag and not running.finished and meta.get("status") == "transferring":
            return
        meta["status"] = "transferring"
        self._save_transfer(meta, force=True)
        self._set_transfer_message(meta, "transferring")
        self._publish_transfer(meta, force=True)
        files = [e for e in meta["entries"] if e["type"] == "file"]
        if not files:
            return  # wait for receiver batch_done
        self._start_outgoing_runtime(meta, session, offsets=None)

    def _ctrl_decline(self, session, obj):
        bid = obj.get("bid")
        if not isinstance(bid, str):
            return
        meta = self.store.load_transfer(bid)
        if not meta or meta.get("fp") != session.peer_fp or meta.get("dir") != "out":
            return
        if meta.get("status") in ("done", "declined", "cancelled", "failed"):
            return
        with self.lock:
            rt = self.transfer_workers.pop(bid, None)
        if rt:
            rt.stop()
        reason = str(obj.get("reason") or "")[:200]
        meta["status"] = "declined"
        meta["error"] = reason
        self._set_transfer_message(meta, "declined", {"error": reason} if reason else None)
        self._publish_transfer(meta, force=True)
        self._delete_transfer(bid)
        self._cleanup_stage(meta)
        peer = self.store.get_peer(meta["fp"])
        self.notify("%s declined %s" % (peer["name"] if peer else meta["fp"][:8], meta.get("name")))

    # --- resume / sync -----------------------------------------------------
    def _ctrl_sync(self, session, obj):
        items = obj.get("items")
        if not isinstance(items, list):
            return
        fp = session.peer_fp
        batches = {}
        for it in items[:MAX_BATCH]:
            if not isinstance(it, dict):
                continue
            bid = it.get("bid")
            tids = it.get("tids")
            if not isinstance(bid, str) or not isinstance(tids, list):
                continue
            meta = self.store.load_transfer(bid)
            if not meta or meta.get("fp") != fp or meta.get("dir") != "in":
                continue
            st = meta.get("status")
            if st in ("offer", "declined", "cancelled", "failed", "done"):
                continue
            changed = False
            if st in ("accepted", "interrupted", "running"):
                meta["status"] = "transferring"
                changed = True
            try:
                b = self.start_incoming_batch(meta)
            except Exception as e:
                self.log("cannot start incoming batch %s: %s" % (bid, e))
                continue
            if changed:
                self._save_transfer(meta, force=True)
                self._set_transfer_message(meta, "transferring")
                self._publish_transfer(meta, force=True)
            files = {}
            for t in tids[:MAX_ENTRIES]:
                if not isinstance(t, dict):
                    continue
                try:
                    tid = int(t.get("tid"))
                except Exception:
                    continue
                e = b.by_tid.get(tid)
                if e is None:
                    continue
                if e.get("status") == "done":
                    files[str(tid)] = {"offset": e["size"], "done": True}
                    continue
                stt = b.files.get(tid)
                if stt is not None:
                    pos = int(stt["pos"])
                else:
                    pp = b.partial_path(tid)
                    pos = os.path.getsize(lp(pp)) if os.path.exists(lp(pp)) else 0
                if pos >= e["size"]:
                    # Complete-length partial without a confirmed commit: restart it.
                    if stt is not None:
                        try:
                            stt["fh"].close()
                        except Exception:
                            pass
                        b.files.pop(tid, None)
                    try:
                        os.remove(lp(b.partial_path(tid)))
                    except Exception:
                        pass
                    e["done"] = 0
                    pos = 0
                    self._save_transfer(meta, force=True)
                files[str(tid)] = {"offset": int(pos), "done": False}
            batches[bid] = files
        if batches:
            session.send_ctrl({"t": "sync_ack", "batches": batches})

    def _normalize_outgoing(self, meta):
        for e in meta.get("entries", []):
            if e["type"] != "file":
                continue
            if e.get("status") == "done":
                continue
            if e.get("status") in ("sending", "pending", "verifying"):
                e["status"] = "pending"
                if e.get("sent"):
                    e["sent"] = 0

    def _ctrl_sync_ack(self, session, obj):
        batches = obj.get("batches")
        if not isinstance(batches, dict):
            return
        fp = session.peer_fp
        for bid, files in batches.items():
            if not isinstance(bid, str) or not isinstance(files, dict):
                continue
            meta = self.store.load_transfer(bid)
            if not meta or meta.get("fp") != fp or meta.get("dir") != "out":
                continue
            if meta.get("status") in ("declined", "cancelled", "done", "failed"):
                continue
            offsets = {}
            for tid_s, info in files.items():
                try:
                    tid = int(tid_s)
                except Exception:
                    continue
                e = None
                for x in meta["entries"]:
                    if x.get("type") == "file" and x.get("tid") == tid:
                        e = x
                        break
                if e is None:
                    continue
                if isinstance(info, dict) and info.get("done"):
                    e["status"] = "done"
                    e["done"] = e["size"]
                    e["sent"] = e["size"]
                else:
                    try:
                        off = int((info or {}).get("offset") or 0) if isinstance(info, dict) else 0
                    except Exception:
                        off = 0
                    off = max(0, min(off, e["size"]))
                    e["done"] = off
                    e["sent"] = off
                    offsets[e["tid"]] = off
            self._normalize_outgoing(meta)
            meta["status"] = "transferring"
            self._save_transfer(meta, force=True)
            self._set_transfer_message(meta, "transferring")
            self._publish_transfer(meta, force=True)
            files_left = [e for e in meta["entries"] if e["type"] == "file" and e.get("status") != "done"]
            if not files_left:
                self._finish_outgoing_batch(bid)
                continue
            self._start_outgoing_runtime(meta, session, offsets=offsets)

    def _start_outgoing_runtime(self, meta, session, offsets=None):
        bid = meta["bid"]
        with self.lock:
            existing = self.transfer_workers.get(bid)
            if existing is not None and not existing.stop_flag and not existing.finished:
                return existing
            self._normalize_outgoing(meta)
            rt = OutgoingBatch(self, meta, session, offsets)
            self.transfer_workers[bid] = rt
        rt.start()
        return rt

    def _ctrl_prog(self, session, obj):
        bid = obj.get("bid")
        try:
            tid = int(obj.get("tid"))
            done = int(obj.get("done"))
        except Exception:
            return
        if not isinstance(bid, str):
            return
        with self.lock:
            rt = self.transfer_workers.get(bid)
        meta = rt.meta if rt is not None else self.store.load_transfer(bid)
        if not meta or meta.get("fp") != session.peer_fp or meta.get("dir") != "out":
            return
        with (rt.lock if rt is not None else self.lock):
            for e in meta["entries"]:
                if e["type"] == "file" and e["tid"] == tid:
                    if e.get("status") != "done":
                        e["done"] = max(int(e.get("done", 0) or 0), min(done, e["size"]))
                    break
            else:
                return
            files = [e for e in meta["entries"] if e["type"] == "file"]
            meta["done_bytes"] = min(sum((e["size"] if e.get("status") == "done" else max(int(e.get("done", 0) or 0), int(e.get("sent", 0) or 0))) for e in files), meta.get("total_size", 0))
        self._publish_transfer(meta)
        self._save_transfer(meta)

    def _ctrl_file_begin(self, session, obj):
        bid = obj.get("bid")
        try:
            tid = int(obj.get("tid"))
            size = int(obj.get("size"))
            offset = int(obj.get("offset") or 0)
            mtime = float(obj.get("mtime") or 0)
        except Exception:
            return
        if not isinstance(bid, str):
            return
        b = self._get_incoming_batch(bid, session.peer_fp, create=True)
        if b is None:
            return
        sha = str(obj.get("sha256") or "")
        with b.lock:
            e = b.by_tid.get(tid)
            if e is None:
                return
            if e.get("status") == "done":
                try:
                    session.send_ctrl({"t": "file_done", "bid": bid, "tid": tid, "ok": True})
                except Exception:
                    pass
                return
            if size != e["size"] or not re.match(r"^[0-9a-f]{64}$", sha):
                self._fail_incoming_batch(b, "file metadata mismatch")
                return
            e["sha256"] = sha
            if 0 < mtime <= 4102444800:
                e["mtime"] = mtime
            st = b.files.get(tid)
            if st is not None:
                actual = int(st["pos"])
            else:
                pp = b.partial_path(tid)
                actual = os.path.getsize(lp(pp)) if os.path.exists(lp(pp)) else 0
            if offset != actual:
                if st is not None:
                    try:
                        st["fh"].close()
                    except Exception:
                        pass
                    b.files.pop(tid, None)
                try:
                    session.send_ctrl({"t": "need", "bid": bid, "tid": tid, "offset": int(actual)})
                except Exception:
                    pass
                return
            if e["size"] == 0:
                # Zero-byte files carry no DATA frames; finalize them right here.
                try:
                    open(lp(b.partial_path(tid)), "wb").close()
                except OSError as ex:
                    self._fail_incoming_batch(b, "could not create empty file: %s" % ex)
                    return
                e["status"] = "verifying"
                b.verify_pending += 1
                b._send_prog(tid, 0, force=True)
                self._save_transfer(b.meta, force=True)
                self._publish_transfer(b.meta, force=True)
                self.verify_pool.submit(b._verify_and_finalize, e)
                return
            if offset == 0:
                if st is not None:
                    try:
                        st["fh"].close()
                    except Exception:
                        pass
                    b.files.pop(tid, None)
                try:
                    os.remove(lp(b.partial_path(tid)))
                except Exception:
                    pass
                e["done"] = 0
                e["status"] = "pending"
                b.meta["done_bytes"] = b._sum_done()
            elif st is None:
                try:
                    fh = open(lp(b.partial_path(tid)), "r+b")
                    fh.seek(0, 2)
                    b.files[tid] = {"fh": fh, "pos": actual}
                except OSError:
                    return
        self._save_transfer(b.meta, force=True)
        self._publish_transfer(b.meta, force=True)

    def _get_incoming_batch(self, bid, fp, create=False):
        with self.lock:
            b = self.incoming_runtime.get(bid)
        if b is not None and not b.finished and not b.failed:
            return b if b.meta.get("fp") == fp else None
        if not create:
            return None
        meta = self.store.load_transfer(bid)
        if not meta or meta.get("fp") != fp or meta.get("dir") != "in":
            return None
        if meta.get("status") not in ("accepted", "transferring", "running", "interrupted"):
            return None
        if meta.get("status") != "transferring":
            meta["status"] = "transferring"
            self._save_transfer(meta, force=True)
            self._set_transfer_message(meta, "transferring")
            self._publish_transfer(meta, force=True)
        try:
            return self.start_incoming_batch(meta)
        except Exception as e:
            self.log("start incoming failed: %s" % e)
            return None

    def _ctrl_file_done(self, session, obj):
        bid = obj.get("bid")
        if not isinstance(bid, str):
            return
        try:
            tid = int(obj.get("tid"))
        except Exception:
            return
        ok = bool(obj.get("ok"))
        with self.lock:
            rt = self.transfer_workers.get(bid)
        if rt is None:
            return
        with rt.lock:
            e = rt.entries.get(tid)
            if e is None:
                return
            if ok:
                e["status"] = "done"
                e["done"] = e["size"]
                e["sent"] = e["size"]
            else:
                e["status"] = "failed"
            files = list(rt.entries.values())
            rt.meta["done_bytes"] = min(sum((x["size"] if x.get("status") == "done" else max(int(x.get("done", 0) or 0), int(x.get("sent", 0) or 0))) for x in files), rt.meta.get("total_size", 0))
        self._save_transfer(rt.meta)
        self._publish_transfer(rt.meta)

    def _ctrl_file_restart(self, session, obj):
        bid = obj.get("bid")
        try:
            tid = int(obj.get("tid"))
        except Exception:
            return
        if not isinstance(bid, str):
            return
        with self.lock:
            rt = self.transfer_workers.get(bid)
        if rt is None or rt.meta.get("fp") != session.peer_fp:
            return
        with rt.lock:
            e = rt.entries.get(tid)
            if e is not None:
                e["sha256"] = None
        rt.requeue(tid, 0)
        self._save_transfer(rt.meta)

    def _ctrl_need(self, session, obj):
        bid = obj.get("bid")
        try:
            tid = int(obj.get("tid"))
            off = int(obj.get("offset") or 0)
        except Exception:
            return
        if not isinstance(bid, str):
            return
        with self.lock:
            rt = self.transfer_workers.get(bid)
        if rt is None or rt.meta.get("fp") != session.peer_fp:
            return
        off = max(0, off)
        rt.requeue(tid, off)

    def _ctrl_batch_done(self, session, obj):
        bid = obj.get("bid")
        if not isinstance(bid, str):
            return
        meta = self.store.load_transfer(bid)
        if not meta or meta.get("fp") != session.peer_fp or meta.get("dir") != "out":
            return
        self._finish_outgoing_batch(bid)

    def _finish_outgoing_batch(self, bid):
        with self.lock:
            rt = self.transfer_workers.pop(bid, None)
        meta = rt.meta if rt is not None else self.store.load_transfer(bid)
        if rt is not None:
            rt.finished = True
            try:
                rt.stop()
            except Exception:
                pass
        if not meta:
            return
        if meta.get("status") == "done":
            return
        meta["status"] = "done"
        meta["error"] = ""
        for e in meta.get("entries", []):
            if e.get("type") == "file":
                e["status"] = "done"
                e["done"] = e.get("size", 0)
                e["sent"] = e.get("size", 0)
        meta["done_bytes"] = meta.get("total_size", 0)
        self._set_transfer_message(meta, "done")
        self._publish_transfer(meta, force=True)
        self._delete_transfer(bid)
        self._cleanup_stage(meta)
        peer = self.store.get_peer(meta["fp"])
        self.publish("toast", {"text": "%s delivered to %s" % (meta.get("name"), peer["name"] if peer else meta["fp"][:8]), "level": "ok"})
        self.notify("%s delivered to %s" % (meta.get("name"), peer["name"] if peer else meta["fp"][:8]))

    # --- cancelling --------------------------------------------------------
    def _ctrl_cancel(self, session, obj):
        bid = obj.get("bid")
        if not isinstance(bid, str):
            return
        reason = str(obj.get("reason") or "")[:200]
        meta = self.store.load_transfer(bid)
        if not meta or meta.get("fp") != session.peer_fp:
            return
        if meta.get("status") in ("done", "declined", "cancelled", "failed"):
            return
        if meta.get("dir") == "out":
            self._cancel_outgoing(bid, notify_peer=False, reason=reason or "cancelled by peer", status="failed" if reason else "cancelled")
        else:
            self._abort_incoming(bid, "failed" if reason else "cancelled", reason)

    def _abort_incoming(self, bid, status, reason=""):
        meta = self.store.load_transfer(bid)
        with self.lock:
            b = self.incoming_runtime.pop(bid, None)
        if b is not None:
            with b.lock:
                b.finished = True
            self._unregister_incoming(b)
            self._close_incoming_batch_files(b)
        if meta is None:
            return
        if meta.get("dir") != "in" or meta.get("status") in ("done",):
            return
        meta["status"] = status
        meta["error"] = reason
        self._set_transfer_message(meta, status, {"error": reason} if reason else None)
        self._publish_transfer(meta, force=True)
        self._delete_transfer(bid)
        try:
            shutil.rmtree(lp(os.path.join(self.partials_dir, bid)), ignore_errors=True)
        except Exception:
            pass

    def _cancel_outgoing(self, bid, notify_peer=True, reason="cancelled", status="cancelled"):
        with self.lock:
            rt = self.transfer_workers.pop(bid, None)
        if rt is not None:
            rt.finished = True
            rt.stop()
        meta = rt.meta if rt is not None else self.store.load_transfer(bid)
        if not meta or meta.get("dir") != "out":
            return
        if meta.get("status") in ("done",):
            return
        meta["status"] = status
        meta["error"] = reason if status != "cancelled" else ""
        self._set_transfer_message(meta, status, {"error": meta["error"]} if meta["error"] else None)
        self._publish_transfer(meta, force=True)
        self._delete_transfer(bid)
        self._cleanup_stage(meta)
        if notify_peer:
            with self.lock:
                sess = self.sessions.get(meta.get("fp"))
            if sess is not None and not sess.closed:
                try:
                    sess.send_ctrl({"t": "cancel", "bid": bid, "reason": reason})
                except Exception:
                    pass

    def cancel_transfer(self, bid):
        if not isinstance(bid, str):
            raise ValueError("bad batch id")
        meta = self.store.load_transfer(bid)
        if meta is None:
            try:
                meta = self._decide_bid(bid)
            except ValueError:
                raise ValueError("unknown transfer %r" % bid)
        fp = meta.get("fp")
        st = meta.get("status")
        if st in ("done", "declined", "cancelled", "failed"):
            return meta
        if meta.get("dir") == "in" and st == "offer":
            with self.lock:
                sess = self.sessions.get(fp)
            if sess is None or sess.closed:
                raise ConnectionError("peer is offline; decline/ignore the offer instead")
            meta["status"] = "declined"
            self._set_transfer_message(meta, "declined")
            self._publish_transfer(meta, force=True)
            self._delete_transfer(meta["bid"])
            try:
                sess.send_ctrl({"t": "decline", "bid": meta["bid"]})
            except Exception:
                pass
            return meta
        with self.lock:
            sess = self.sessions.get(fp)
        if meta.get("dir") == "out":
            self._cancel_outgoing(meta["bid"], notify_peer=True, reason="cancelled by user")
        else:
            self._abort_incoming(meta["bid"], "cancelled", "cancelled by user")
            if sess is not None and not sess.closed:
                try:
                    sess.send_ctrl({"t": "cancel", "bid": meta["bid"], "reason": "cancelled by user"})
                except Exception:
                    pass
        return meta

    # --- flushing queued work when a peer connects ------------------------
    def _flush_for_peer(self, session):
        fp = session.peer_fp
        for msg in self.store.queued_outgoing(fp):
            if msg.get("kind") != "text":
                continue
            try:
                self._send_text_over(session, msg)
            except ConnectionClosed:
                return
            except Exception as e:
                self.log("flush text failed: %s" % e)
        sync_items = []
        for meta in self.store.list_transfers(fp=fp, active_only=True):
            if meta.get("dir") != "out":
                continue
            st = meta.get("status")
            if st in ("waiting_peer", "offer"):
                try:
                    self._send_offer(meta, session)
                except ConnectionClosed:
                    return
                except Exception as e:
                    self.log("re-offer failed: %s" % e)
                    continue
                if st != "offer" or st == "waiting_peer":
                    meta["status"] = "offer"
                    self._save_transfer(meta, force=True)
                    self._set_transfer_message(meta, "offer")
                    self._publish_transfer(meta, force=True)
            elif st in ("accepted", "transferring", "running", "interrupted"):
                if st != "transferring":
                    meta["status"] = "transferring"
                    self._save_transfer(meta, force=True)
                    self._set_transfer_message(meta, "transferring")
                    self._publish_transfer(meta, force=True)
                tids = [{"tid": e["tid"], "size": e["size"]} for e in meta["entries"] if e["type"] == "file"]
                sync_items.append({"bid": meta["bid"], "tids": tids})
        if sync_items:
            try:
                session.send_ctrl({"t": "sync", "items": sync_items})
            except ConnectionClosed:
                pass


    # --- outgoing batch construction --------------------------------------
    def _walk_tree(self, root, used_tids, include_dirs=True):
        entries = []
        files = 0
        total = 0
        dirs = 0
        stack = [(os.path.abspath(root), "")]
        while stack:
            abs_dir, rel_prefix = stack.pop()
            try:
                items = list(os.scandir(lp(abs_dir)))
            except OSError as e:
                if rel_prefix == "":
                    raise ValueError("cannot read folder: %s" % e)
                continue
            items.sort(key=lambda d: d.name)
            subdirs = []
            for de in items:
                name = de.name
                rel_raw = (rel_prefix + "/" + name) if rel_prefix else name
                try:
                    if de.is_symlink():
                        continue
                    if de.is_dir(follow_symlinks=False):
                        dirs += 1
                        if dirs > MAX_DIRS or (files + dirs) > MAX_ENTRIES:
                            raise ValueError("folder has too many entries (limit %d)" % MAX_ENTRIES)
                        try:
                            st = de.stat(follow_symlinks=False)
                            mtime = st.st_mtime
                        except Exception:
                            mtime = time.time()
                        rel = safe_relpath(rel_raw)
                        if include_dirs:
                            entries.append({"tid": _new_tid(used_tids), "rel": rel, "type": "dir",
                                            "size": 0, "mtime": mtime, "status": "pending", "done": 0})
                        subdirs.append((os.path.abspath(de.path), rel_raw))
                    elif de.is_file(follow_symlinks=False):
                        files += 1
                        if files > MAX_ENTRIES or (files + dirs) > MAX_ENTRIES:
                            raise ValueError("folder has too many entries (limit %d)" % MAX_ENTRIES)
                        st = de.stat(follow_symlinks=False)
                        total += st.st_size
                        rel = safe_relpath(rel_raw)
                        entries.append({"tid": _new_tid(used_tids), "rel": rel, "type": "file",
                                        "size": int(st.st_size), "mtime": float(st.st_mtime),
                                        "src": os.path.abspath(de.path), "sha256": None,
                                        "status": "pending", "done": 0})
                except ValueError:
                    raise
                except OSError:
                    continue
            for sd in reversed(subdirs):
                stack.append(sd)
        return entries, files, dirs, total

    def _file_entry(self, path, rel, used_tids):
        st = os.stat(lp(path))
        return {"tid": _new_tid(used_tids), "rel": safe_relpath(rel), "type": "file",
                "size": int(st.st_size), "mtime": float(st.st_mtime), "src": os.path.abspath(path),
                "sha256": None, "status": "pending", "done": 0}

    def _create_outgoing_batch(self, fp, kind, name, entries, note="", stage_dir=None,
                               staging_uid=None, extra=None):
        peer = self.store.get_peer(fp)
        if not peer:
            raise ValueError("unknown peer")
        files = [e for e in entries if e["type"] == "file"]
        dirs = [e for e in entries if e["type"] == "dir"]
        if len(entries) > MAX_ENTRIES:
            raise ValueError("too many files/folders to send in one batch")
        total = sum(e["size"] for e in files)
        now = time.time()
        bid = os.urandom(8).hex()
        msg_id = os.urandom(10).hex()
        with self.lock:
            sess = self.sessions.get(fp)
        online = bool(sess and not sess.closed)
        status = "offer" if online else "waiting_peer"
        meta = {"bid": bid, "fp": fp, "dir": "out", "kind": kind, "name": name,
                "note": str(note or "")[:1000], "entries": entries, "total_size": total,
                "done_bytes": 0, "created": now, "message_id": msg_id, "status": status,
                "stage_dir": stage_dir, "staging_uid": staging_uid}
        msg_meta = {"batch_id": bid, "name": name, "size": total, "files": len(files),
                    "dirs": len(dirs), "note": meta["note"]}
        if extra:
            for k, v in extra.items():
                meta[k] = v
                msg_meta[k] = v
        msg = {"id": msg_id, "peer": fp, "dir": "out", "kind": kind, "text": "",
               "ts": now, "status": status, "meta": msg_meta}
        msg = self.store.add_message(msg)
        self.store.save_transfer(meta)
        self._pub_message(msg)
        self._publish_transfer(meta, force=True)
        if online:
            try:
                self._send_offer(meta, sess)
            except Exception as e:
                self.log("offer send deferred: %s" % e)
        return msg

    def begin_outgoing_paths(self, peer_ref, paths, note=""):
        peer = self.resolve_peer(peer_ref)
        fp = peer["fp"]
        if not paths:
            raise ValueError("no files or folders specified")
        norm = []
        for p in paths:
            p = os.path.abspath(os.path.expanduser(str(p)))
            if not os.path.exists(lp(p)):
                raise ValueError("path does not exist: %s" % p)
            if os.path.islink(lp(p)):
                raise ValueError("symlinks are not sent: %s" % p)
            norm.append(p)
        dirs = [p for p in norm if os.path.isdir(lp(p))]
        files = [p for p in norm if os.path.isfile(lp(p))]
        if len(dirs) + len(files) != len(norm):
            raise ValueError("only regular files and folders can be sent")
        msgs = []
        for d in dirs:
            used = set()
            entries, nfiles, ndirs, total = self._walk_tree(d, used)
            name = safe_component(os.path.basename(d.rstrip(os.sep)) or "Folder")[:200]
            msgs.append(self._create_outgoing_batch(fp, "folder", name, entries, note=note))
        if files:
            used = set()
            entries = []
            for p in files:
                entries.append(self._file_entry(p, os.path.basename(p), used))
            name = safe_component(os.path.basename(files[0]))[:200] if len(files) == 1 else "%d files" % len(files)
            msgs.append(self._create_outgoing_batch(fp, "file", name, entries, note=note))
        return msgs

    def begin_staged_batch(self, peer_ref, uid, kind, name, note="", empty_dirs=None):
        peer = self.resolve_peer(peer_ref)
        fp = peer["fp"]
        if not re.match(r"^[0-9a-f]{8,40}$", str(uid or "")):
            raise ValueError("bad staging id")
        stage_dir = os.path.join(self.staging_dir, uid)
        if not os.path.isdir(lp(stage_dir)):
            raise ValueError("nothing was staged for this upload")
        if kind not in ("file", "folder"):
            raise ValueError("bad batch kind")
        name = safe_component(str(name or "").strip() or ("Shared files" if kind == "folder" else "file"))[:200]
        used = set()
        entries, nfiles, ndirs, total = self._walk_tree(stage_dir, used, include_dirs=(kind == "folder"))
        if kind == "folder" and empty_dirs:
            for d in empty_dirs[:MAX_DIRS]:
                try:
                    rel = safe_relpath(d)
                except ValueError:
                    continue
                if not any(e["rel"] == rel and e["type"] == "dir" for e in entries):
                    entries.append({"tid": _new_tid(used), "rel": rel, "type": "dir", "size": 0,
                                    "mtime": time.time(), "status": "pending", "done": 0})
        if not entries and kind != "folder":
            raise ValueError("nothing was uploaded")
        msg = self._create_outgoing_batch(fp, kind, name, entries, note=note,
                                          stage_dir=os.path.abspath(stage_dir), staging_uid=uid)
        return msg

    def stage_file_path(self, uid, rel):
        if not re.match(r"^[0-9a-f]{8,40}$", str(uid or "")):
            raise ValueError("bad staging id")
        rel = safe_relpath(rel)
        root = os.path.join(self.staging_dir, uid)
        dest = _safe_join(root, rel)
        _ensure_parent(dest)
        return dest

    def begin_voice_message(self, peer_ref, source_path, display_name=None, mime=None, duration=0.0):
        peer = self.resolve_peer(peer_ref)
        fp = peer["fp"]
        src = os.path.abspath(source_path)
        if not os.path.isfile(lp(src)):
            raise ValueError("voice file missing")
        size = os.path.getsize(lp(src))
        if size <= 0 or size > MAX_VOICE_BYTES:
            raise ValueError("voice message size out of range")
        mime = (mime or guess_mime(display_name or src) or "audio/webm").split(";")[0].strip() or "audio/webm"
        ext = os.path.splitext(display_name or "")[1]
        if not ext:
            ext = mimetypes.guess_extension(mime) or os.path.splitext(src)[1] or ".webm"
        base = os.path.splitext(os.path.basename(display_name or ""))[0] or ("voice-" + time.strftime("%Y%m%d-%H%M%S"))
        fname = safe_component(base + ext)
        try:
            dur = float(duration or 0)
        except Exception:
            dur = 0.0
        dur = max(0.0, min(dur, 86400.0))
        final_path = unique_path(self.voice_dir, fname)
        # Copy (never move/delete) the user's original source file.
        try:
            shutil.copy2(lp(src), lp(final_path))
        except Exception as e:
            raise IOError("could not copy voice file: %s" % e)
        size = os.path.getsize(lp(final_path))
        local = self.store.register_local_file(final_path, name=os.path.basename(final_path), size=size, mime=mime)
        used = set()
        entries = [{"tid": _new_tid(used), "rel": safe_relpath(os.path.basename(final_path)),
                    "type": "file", "size": size, "mtime": os.path.getmtime(lp(final_path)),
                    "src": final_path, "sha256": None, "status": "pending", "done": 0}]
        extra = {"duration": dur, "mime": mime, "file_id": local["id"]}
        msg = self._create_outgoing_batch(fp, "voice", os.path.basename(final_path), entries, extra=extra)
        self.notify("Voice message queued/sent to %s" % peer["name"])
        return msg

    # --- optional dictation -------------------------------------------------
    def transcribe_message(self, msg_id):
        msg = self.store.get_message(msg_id)
        if not msg:
            raise ValueError("unknown message")
        if msg.get("kind") != "voice":
            raise ValueError("not a voice message")
        meta = dict(msg.get("meta") or {})
        fid = meta.get("file_id")
        if not fid:
            raise ValueError("voice file is not available yet")
        lf = self.store.get_local_file(fid)
        if not lf or not _is_within(lf["path"], self.download_dir) or not os.path.isfile(lf["path"]):
            raise ValueError("voice file missing")
        m = self.modules.get("dictation")
        if not m or not m.get("loaded") or m.get("module") is None:
            raise RuntimeError("dictation module is not available (install dictation.py / run --setup-dictation)")
        mod = m["module"]
        if not hasattr(mod, "transcribe"):
            raise RuntimeError("dictation module has no transcribe()")
        res = mod.transcribe(lf["path"])
        if isinstance(res, str):
            res = {"text": res}
        if not isinstance(res, dict):
            raise RuntimeError("dictation module returned an unexpected result")
        if res.get("error") and not res.get("text"):
            raise RuntimeError(str(res.get("error")))
        text = str(res.get("text") or "").strip()
        if not text:
            raise RuntimeError("dictation returned no text")
        meta["transcript"] = text
        meta["transcript_backend"] = str(res.get("backend") or "")
        new = self.store.update_message(msg_id, fields={"meta": meta})
        self._pub_message_update(new)
        return new


    # --- optional module info / calls ---------------------------------------
    def _module_public(self, key):
        m = self.modules.get(key) or {}
        return {
            "key": key, "loaded": bool(m.get("loaded")), "available": bool(m.get("available")),
            "status": m.get("status", "missing"), "reason": str(m.get("reason") or ""),
            "path": m.get("path", ""), "version": str(m.get("version") or ""),
            "backend": str(m.get("backend") or ""),
        }

    def features_public(self):
        mods = {}
        for key in ("dictation", "mic", "camera", "calls"):
            mods[key] = self._module_public(key)
        return {
            "modules": mods,
            "dictation": mods["dictation"],
            "mic": mods["mic"],
            "camera": mods["camera"],
            "calls": mods["calls"],
            "voice_messages": True,
            "voice_max_bytes": MAX_VOICE_BYTES,
            "browser_media": True,
            "calls_available": bool(mods["calls"]["loaded"] and mods["calls"]["available"]),
        }

    def calls_info(self):
        m = self.modules.get("calls") or {}
        if not m.get("loaded") or m.get("module") is None:
            return False, "optional audio_or_video_calls.py module is not loaded"
        if not m.get("available"):
            return False, str(m.get("reason") or "calls module reports unavailable")
        return True, "ready"

    def calls_config(self):
        m = self.modules.get("calls") or {}
        mod = m.get("module")
        cfg = {}
        if mod is not None and hasattr(mod, "call_config"):
            try:
                res = mod.call_config()
                if isinstance(res, dict):
                    cfg = dict(res)
            except Exception as e:
                self.log("calls module config failed: %s" % e)
        cfg.setdefault("ice_servers", [])
        cfg.setdefault("audio", True)
        cfg.setdefault("video", True)
        cfg.setdefault("ring_timeout", 60.0)
        return cfg

    def _call_hook(self, event, state):
        m = self.modules.get("calls") or {}
        mod = m.get("module")
        if mod is None:
            return
        fn = getattr(mod, "on_event", None)
        if callable(fn):
            try:
                fn(event, state)
            except Exception as e:
                self.log("calls module hook error: %s" % e)

    def call_public(self):
        with self.call_lock:
            st = dict(self.call_state) if self.call_state else None
        if not st:
            return None
        peer = self.store.get_peer(st["peer"])
        return {
            "call_id": st["call_id"], "peer": st["peer"],
            "peer_name": peer["name"] if peer else st["peer"][:8],
            "video": bool(st.get("video")), "direction": st.get("direction", "out"),
            "state": st.get("state", "ringing"), "created": st.get("created", 0),
            "reason": st.get("reason", ""),
        }

    def _call_publish(self, action="", reason=""):
        state = self.call_public()
        self.publish("call", {"call": state, "action": action or "", "reason": str(reason or ""),
                              "signal": None})
        try:
            self._call_hook(action or (state.get("state") if state else "ended"), state)
        except Exception:
            pass
        return state

    def _call_send(self, st, action, **fields):
        obj = {"t": "call", "action": action, "call_id": st["call_id"]}
        obj.update(fields)
        with self.lock:
            sess = self.sessions.get(st["peer"])
        if sess is None or sess.closed:
            raise ConnectionError("peer is offline")
        sess.send_ctrl(obj)

    def start_call(self, peer_ref, video=False):
        peer = self.resolve_peer(peer_ref)
        fp = peer["fp"]
        ok, reason = self.calls_info()
        if not ok:
            raise RuntimeError("calls unavailable: %s" % reason)
        with self.lock:
            sess = self.sessions.get(fp)
        if sess is None or sess.closed:
            raise ConnectionError("peer is offline")
        with self.call_lock:
            if self.call_state is not None:
                raise ValueError("another call is already in progress")
            call_id = os.urandom(8).hex()
            st = {"call_id": call_id, "peer": fp, "video": bool(video), "direction": "out",
                  "state": "ringing", "created": time.time(), "reason": ""}
            self.call_state = st
        try:
            self._call_send(st, "invite", video=bool(video))
        except Exception as e:
            with self.call_lock:
                if self.call_state is st:
                    self.call_state = None
            self._call_publish("ended", "could not send invite: %s" % e)
            raise
        self._call_publish("invite")
        self.notify("Calling %s (%s)..." % (peer["name"], "video" if video else "audio"))
        threading.Thread(target=self._call_ring_watchdog, args=(call_id,),
                         name="sm-ring", daemon=True).start()
        return self.call_public()

    def _call_ring_watchdog(self, call_id):
        try:
            timeout = float(self.calls_config().get("ring_timeout") or 60.0)
        except Exception:
            timeout = 60.0
        timeout = max(10.0, min(timeout, 300.0))
        deadline = time.time() + timeout
        while self.running and time.time() < deadline:
            with self.call_lock:
                st = self.call_state
                if not st or st["call_id"] != call_id or st["state"] != "ringing":
                    return
            time.sleep(0.5)
        with self.call_lock:
            st = self.call_state
            if not st or st["call_id"] != call_id or st["state"] != "ringing":
                return
            direction = st["direction"]
            snapshot = dict(st)
            self.call_state = None
        if direction == "out":
            try:
                self._call_send(snapshot, "hangup", reason="no answer")
            except Exception:
                pass
            self._call_publish("ended", "no answer")
            self.notify("Call ended: no answer")
        else:
            try:
                self._call_send(snapshot, "decline", reason="timeout")
            except Exception:
                pass
            self._call_publish("ended", "missed call")
            peer = self.store.get_peer(snapshot["peer"])
            self.notify("Missed call from %s" % (peer["name"] if peer else snapshot["peer"][:8]))

    def _clear_call(self, call_id, action, reason="", notify_text=""):
        with self.call_lock:
            st = self.call_state
            if st is None or (call_id and st["call_id"] != call_id):
                return None
            self.call_state = None
        self._call_publish(action, reason)
        if notify_text:
            self.notify(notify_text)
        return st

    def handle_call_ctrl(self, session, obj):
        action = obj.get("action")
        call_id = obj.get("call_id")
        if action not in ("invite", "accept", "decline", "hangup", "busy", "sdp", "ice"):
            return
        if not isinstance(call_id, str) or not re.match(r"^[0-9a-f]{8,32}$", call_id):
            return
        fp = session.peer_fp
        if action == "invite":
            video = bool(obj.get("video"))
            busy = False
            reject = ""
            proceed = False
            with self.call_lock:
                if self.call_state is not None:
                    busy = True
                else:
                    ok, why = self.calls_info()
                    if not ok:
                        reject = why
                    else:
                        self.call_state = {"call_id": call_id, "peer": fp, "video": video,
                                           "direction": "in", "state": "ringing",
                                           "created": time.time(), "reason": ""}
                        proceed = True
            if proceed:
                self._call_publish("invite")
                peer = self.store.get_peer(fp)
                pname = peer["name"] if peer else fp[:8]
                self.notify("Incoming %s call from %s — answer in GUI or type 'answer'." % (
                    "video" if video else "audio", pname))
                self.publish("notify", {"peer": fp, "kind": "call",
                                        "text": "%s is calling you (%s)" % (pname, "video" if video else "audio")})
                threading.Thread(target=self._call_ring_watchdog, args=(call_id,),
                                 name="sm-ring", daemon=True).start()
            elif busy:
                try:
                    session.send_ctrl({"t": "call", "call_id": call_id, "action": "busy"})
                except Exception:
                    pass
            else:
                try:
                    session.send_ctrl({"t": "call", "call_id": call_id, "action": "decline",
                                       "reason": reject})
                except Exception:
                    pass
            return
        with self.call_lock:
            st = self.call_state
            if st is None or st["call_id"] != call_id or st["peer"] != fp:
                if action in ("accept", "sdp", "ice"):
                    try:
                        session.send_ctrl({"t": "call", "call_id": call_id, "action": "hangup",
                                           "reason": "call is no longer active"})
                    except Exception:
                        pass
                return
            if action == "accept":
                if st["direction"] != "out":
                    return
                st["state"] = "active"
                snapshot = dict(st)
                self._call_publish("accepted")
                return
            if action in ("decline", "busy", "hangup"):
                reason = str(obj.get("reason") or ("busy" if action == "busy" else action))[:120]
                self.call_state = None
                snapshot = dict(st)
            else:
                snapshot = None
        if snapshot is not None:
            self._call_publish("ended", reason)
            peer = self.store.get_peer(fp)
            pname = peer["name"] if peer else fp[:8]
            if action == "decline":
                self.notify("%s declined the call%s" % (pname, (": " + reason) if reason else ""))
            elif action == "busy":
                self.notify("%s is busy" % pname)
            else:
                self.notify("Call ended with %s%s" % (pname, (": " + reason) if reason else ""))
            return
        if action == "sdp":
            sdp = obj.get("sdp")
            if sdp is None:
                return
            raw = json.dumps(sdp, ensure_ascii=False) if not isinstance(sdp, str) else sdp
            if len(raw) > 500000:
                return
            self.publish("call_signal", {"call_id": call_id, "peer": fp, "action": "sdp", "sdp": sdp})
        elif action == "ice":
            cand = obj.get("candidate")
            if cand is None:
                return
            try:
                raw = json.dumps(cand, ensure_ascii=False)
            except Exception:
                return
            if len(raw) > 16384:
                return
            self.publish("call_signal", {"call_id": call_id, "peer": fp, "action": "ice",
                                         "candidate": cand})

    def call_action(self, peer_ref, action, call_id=None, **kw):
        action = str(action or "")
        peer = self.resolve_peer(peer_ref)
        fp = peer["fp"]
        if action == "invite":
            return self.start_call(fp, video=bool(kw.get("video")))
        with self.call_lock:
            st = self.call_state
            if st is None or st["peer"] != fp:
                raise ValueError("no active call with this peer")
            if call_id and st["call_id"] != call_id:
                raise ValueError("call id does not match")
            if action == "accept":
                if st["direction"] != "in" or st["state"] != "ringing":
                    raise ValueError("no incoming call to accept")
                if not self.calls_info()[0]:
                    raise RuntimeError("calls unavailable: %s" % self.calls_info()[1])
                st["state"] = "active"
                snapshot = dict(st)
                send_resp = True
            elif action == "decline":
                if st["direction"] != "in" or st["state"] != "ringing":
                    raise ValueError("no incoming call to decline")
                self.call_state = None
                snapshot = dict(st)
                send_resp = False
            elif action == "hangup":
                self.call_state = None
                snapshot = dict(st)
                send_resp = False
            elif action in ("sdp", "ice"):
                if st["state"] not in ("active", "ringing"):
                    raise ValueError("call is not active")
                snapshot = dict(st)
                send_resp = True
            else:
                raise ValueError("unknown call action")
        if action == "accept":
            try:
                self._call_send(snapshot, "accept")
            except Exception as e:
                self._clear_call(snapshot["call_id"], "ended", "connection lost")
                raise ConnectionError("could not accept call: %s" % e)
            self._call_publish("accepted")
            return self.call_public()
        if action == "decline":
            try:
                self._call_send(snapshot, "decline", reason=str(kw.get("reason") or "declined")[:120])
            except Exception:
                pass
            self._call_publish("ended", "declined")
            self.notify("Declined call from %s" % peer["name"])
            return None
        if action == "hangup":
            try:
                self._call_send(snapshot, "hangup", reason=str(kw.get("reason") or "hangup")[:120])
            except Exception:
                pass
            self._call_publish("ended", "hangup")
            self.notify("Call with %s ended" % peer["name"])
            return None
        if action == "sdp":
            sdp = kw.get("sdp")
            if sdp is None:
                raise ValueError("missing sdp")
            raw = json.dumps(sdp) if not isinstance(sdp, str) else sdp
            if len(raw) > 500000:
                raise ValueError("sdp too large")
            self._call_send(snapshot, "sdp", sdp=sdp)
            return {"ok": True}
        if action == "ice":
            cand = kw.get("candidate")
            if cand is None:
                raise ValueError("missing candidate")
            raw = json.dumps(cand)
            if len(raw) > 16384:
                raise ValueError("candidate too large")
            self._call_send(snapshot, "ice", candidate=cand)
            return {"ok": True}
        raise ValueError("unknown call action")

    def call_on_session_ready(self, session):
        return None

    def call_on_session_closed(self, session, reason):
        fp = session.peer_fp
        with self.call_lock:
            st = self.call_state
            if st is None or st["peer"] != fp:
                return
            self.call_state = None
        self._call_publish("ended", "connection lost")
        peer = self.store.get_peer(fp)
        self.notify("Call with %s ended: connection lost" % (peer["name"] if peer else fp[:8]))

    # --- GUI state helpers ------------------------------------------------
    def active_transfers_public(self):
        out = []
        for meta in self.store.list_transfers(active_only=True):
            item = self.sanitize_transfer(meta)
            item["peer_name"] = (self.store.get_peer(meta.get("fp")) or {}).get("name", "")
            out.append(item)
        return out

    def gui_snapshot(self):
        port = self.listen_port or self.args.port
        targets = []
        for ip in self.local_ips():
            host = "[%s]" % ip if ":" in ip else ip
            targets.append("%s:%d" % (host, port))
        return {
            "self": {
                "name": self.identity.name, "fp": self.identity.fp,
                "instance_id": self.identity.instance_id, "port": port,
                "ips": self.local_ips(), "targets": targets,
                "download_dir": self.download_dir,
                "gui_urls": self.self_gui_urls(),
            },
            "peers": self.peers_public(), "targets": self.addresses_public(),
            "features": self.features_public(), "call": self.call_public(),
            "calls_config": self.calls_config() if self.calls_info()[0] else {"ice_servers": []},
            "transfers": self.active_transfers_public(),
            "version": APP_VERSION, "protocol": PROTO_VERSION,
            "server_time": time.time(),
        }


    # --- HTTP GUI/API dispatch ---------------------------------------------
    def _gui_headers(self):
        return {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": ("default-src 'self'; img-src 'self' data: blob:; "
                                        "media-src 'self' blob:; style-src 'self' 'unsafe-inline'; "
                                        "script-src 'self' 'unsafe-inline'; connect-src 'self'"),
        }

    def _peer_public_one(self, fp):
        for p in self.peers_public():
            if p["fp"] == fp:
                return p
        return None

    def http_dispatch(self, req):
        try:
            if not self.gui_enabled:
                req.close_after = True
                req.respond_json({"error": "GUI/API is disabled (--no-gui)"}, 404)
                return "close"
            m = re.match(r"^/g/([^/]+)(/.*)?$", req.path)
            if not m or not hmac.compare_digest(m.group(1), self.gui_token):
                req.close_after = True
                req.respond_json({"error": "not found"}, 404)
                return "close"
            sub = m.group(2) or "/"
            if sub == "/":
                if req.method not in ("GET", "HEAD"):
                    req.close_after = True
                    req.respond_json({"error": "method not allowed"}, 405)
                    return "close"
                html = self._gui_page().encode("utf-8")
                req.respond(200, html, "text/html; charset=utf-8", self._gui_headers())
                return "continue" if not req.close_after else "close"
            if sub == "/favicon.ico":
                req.respond(204, b"", None)
                return "continue" if not req.close_after else "close"
            if sub == "/events":
                if req.method != "GET":
                    req.close_after = True
                    req.respond_json({"error": "method not allowed"}, 405)
                    return "close"
                self._gui_events(req)
                return "close"
            if sub.startswith("/api/"):
                return self._http_api(req, sub)
            if sub.startswith("/media/"):
                self._gui_media(req, sub[len("/media/"):])
                return "close"
            req.respond_json({"error": "not found"}, 404)
            return "close" if req.close_after else "continue"
        except (ConnectionClosed, ConnTimeout):
            return "close"
        except Exception as e:
            self.log("http dispatch error: %s" % e)
            try:
                if not req.responded:
                    req.respond_json({"error": "internal error"}, 500)
            except Exception:
                pass
            return "close"

    def _http_api(self, req, sub):
        name = sub[len("/api/"):]
        if name == "state" and req.method == "GET":
            req.respond_json(self.gui_snapshot())
            return "continue" if not req.close_after else "close"
        if name == "features" and req.method == "GET":
            req.respond_json({"features": self.features_public(),
                              "calls_config": self.calls_config() if self.calls_info()[0] else {"ice_servers": []},
                              "version": APP_VERSION, "protocol": PROTO_VERSION})
            return "continue" if not req.close_after else "close"
        if name == "history" and req.method == "GET":
            try:
                peer_ref = req.q("peer")
                peer = self.resolve_peer(peer_ref)
                fp = peer["fp"]
                try:
                    limit = int(req.q("limit", "150") or 150)
                except ValueError:
                    raise ValueError("bad limit")
                limit = max(1, min(limit, 500))
                before_raw = req.q("before", "")
                before = None
                if before_raw:
                    try:
                        before = float(before_raw)
                    except ValueError:
                        raise ValueError("bad before")
                msgs = self.history(fp, before=before, limit=min(limit + 1, 500))
                has_more = len(msgs) > limit
                if has_more:
                    msgs = msgs[1:]
                req.respond_json({"peer": fp, "peer_info": self._peer_public_one(fp),
                                  "messages": msgs, "has_more": has_more})
            except ValueError as e:
                req.respond_json({"error": str(e)}, 400)
            except ConnectionError as e:
                req.respond_json({"error": str(e)}, 409)
            return "continue" if not req.close_after else "close"
        if name == "stage_file":
            if req.method != "POST":
                req.close_after = True
                req.respond_json({"error": "method not allowed"}, 405)
                return "close"
            self._api_stage_file(req)
            return "close" if req.close_after else "continue"
        if name == "voice_upload":
            if req.method != "POST":
                req.close_after = True
                req.respond_json({"error": "method not allowed"}, 405)
                return "close"
            self._api_voice_upload(req)
            return "close" if req.close_after else "continue"
        # All remaining endpoints are JSON POSTs.
        if not name or req.method != "POST":
            req.close_after = True
            try:
                req.discard_body()
            except Exception:
                pass
            req.respond_json({"error": "not found"}, 404 if not name else 405)
            return "close"
        try:
            body = req.json()
        except TransportError as e:
            req.close_after = True
            req.respond_json({"error": str(e)}, 413 if "too large" in str(e).lower() else 400)
            return "close"
        except (ValueError, UnicodeError) as e:
            req.close_after = True
            req.respond_json({"error": "bad JSON: %s" % e}, 400)
            return "close"
        handlers = {
            "send_text": self._api_send_text, "send_files": self._api_send_files,
            "stage_mkdir": self._api_stage_mkdir, "stage_send": self._api_stage_send,
            "stage_abort": self._api_stage_abort, "voice_path": self._api_voice_path,
            "decide": self._api_decide, "cancel": self._api_cancel,
            "connect": self._api_connect, "target_remove": self._api_target_remove,
            "disconnect": self._api_disconnect, "mark_read": self._api_mark_read,
            "typing": self._api_typing, "transcribe": self._api_transcribe,
            "call": self._api_call, "verify": self._api_verify,
            "peer_action": self._api_peer_action, "rename": self._api_rename,
        }
        fn = handlers.get(name)
        if fn is None:
            req.respond_json({"error": "unknown API endpoint"}, 404)
            return "continue" if not req.close_after else "close"
        try:
            result = fn(body)
            if result is not None and not req.responded:
                req.respond_json(result)
        except ConnectionClosed:
            return "close"
        except TransportError as e:
            if not req.responded:
                req.respond_json({"error": str(e)}, 400)
        except ValueError as e:
            if not req.responded:
                req.respond_json({"error": str(e)}, 400)
        except ConnectionError as e:
            if not req.responded:
                req.respond_json({"error": str(e)}, 409)
        except FileNotFoundError as e:
            if not req.responded:
                req.respond_json({"error": str(e) or "not found"}, 404)
        except PermissionError as e:
            if not req.responded:
                req.respond_json({"error": str(e) or "permission denied"}, 403)
        except RuntimeError as e:
            if not req.responded:
                req.respond_json({"error": str(e)}, 503)
        except Exception as e:
            self.log("API %s error: %s" % (name, e))
            if self.verbose:
                self.log(traceback.format_exc().strip())
            if not req.responded:
                req.respond_json({"error": "internal error"}, 500)
        return "close" if req.close_after else "continue"

    # --- JSON API handlers ------------------------------------------------
    @staticmethod
    def _req_str(body, key, required=True, default=""):
        val = body.get(key)
        if val is None:
            if required:
                raise ValueError("missing %s" % key)
            return default
        if not isinstance(val, str):
            raise ValueError("%s must be a string" % key)
        if required and not val.strip():
            raise ValueError("%s cannot be empty" % key)
        return val

    @staticmethod
    def _req_bool(body, key, default=None):
        val = body.get(key)
        if val is None:
            if default is None:
                raise ValueError("missing %s" % key)
            return default
        if isinstance(val, bool):
            return val
        raise ValueError("%s must be true or false" % key)

    def _api_send_text(self, body):
        peer = self._req_str(body, "peer")
        text = body.get("text")
        if not isinstance(text, str):
            raise ValueError("text must be a string")
        msg = self.send_text(peer, text)
        return {"ok": True, "message": msg, "peer": msg["peer"]}

    def _api_send_files(self, body):
        peer = self._req_str(body, "peer")
        paths = body.get("paths")
        if isinstance(paths, str):
            paths = [paths]
        if not isinstance(paths, list) or not paths:
            raise ValueError("paths must be a non-empty list")
        clean = []
        for p in paths:
            if not isinstance(p, str) or not p.strip():
                raise ValueError("bad path")
            clean.append(p)
        note = body.get("note", "")
        if not isinstance(note, str):
            raise ValueError("note must be a string")
        msgs = self.begin_outgoing_paths(peer, clean, note=note)
        return {"ok": True, "messages": msgs, "peer": msgs[0]["peer"] if msgs else ""}

    def _api_stage_mkdir(self, body):
        uid = self._req_str(body, "uid")
        rel = self._req_str(body, "rel", required=False, default="")
        if not re.match(r"^[0-9a-f]{8,40}$", uid):
            raise ValueError("bad staging id")
        root = os.path.join(self.staging_dir, uid)
        if rel.strip() in ("", "."):
            clean = ""
            dest = root
        else:
            clean = safe_relpath(rel)
            dest = _safe_join(root, clean)
        if os.path.isfile(lp(dest)):
            raise ValueError("path is a file")
        os.makedirs(lp(dest), exist_ok=True)
        return {"ok": True, "rel": clean}

    def _api_staging_in_use(self, uid):
        for meta in self.store.list_transfers(active_only=True):
            if meta.get("staging_uid") == uid and meta.get("status") not in ("done", "declined", "cancelled", "failed"):
                return True
        return False

    def _api_stage_abort(self, body):
        uid = self._req_str(body, "uid")
        if not re.match(r"^[0-9a-f]{8,40}$", uid):
            raise ValueError("bad staging id")
        if self._api_staging_in_use(uid):
            raise ValueError("staging is used by an active transfer")
        stage_dir = os.path.join(self.staging_dir, uid)
        if _is_within(stage_dir, self.staging_dir):
            shutil.rmtree(lp(stage_dir), ignore_errors=True)
        self.staging.pop(uid, None)
        return {"ok": True}

    def _api_stage_send(self, body):
        peer = self._req_str(body, "peer")
        uid = self._req_str(body, "uid")
        kind = self._req_str(body, "kind")
        if kind not in ("file", "folder"):
            raise ValueError("bad batch kind")
        name = self._req_str(body, "name", required=False, default="")
        note = self._req_str(body, "note", required=False, default="")
        empty_dirs = body.get("empty_dirs") or []
        if not isinstance(empty_dirs, list):
            raise ValueError("empty_dirs must be a list")
        msg = self.begin_staged_batch(peer, uid, kind, name or None, note=note, empty_dirs=empty_dirs)
        return {"ok": True, "message": msg, "peer": msg["peer"], "bid": msg["meta"].get("batch_id")}

    def _api_voice_path(self, body):
        peer = self._req_str(body, "peer")
        path = self._req_str(body, "path")
        path = os.path.abspath(os.path.expanduser(path))
        if not os.path.isfile(lp(path)):
            raise FileNotFoundError("voice file not found")
        size = os.path.getsize(lp(path))
        if size <= 0 or size > MAX_VOICE_BYTES:
            raise ValueError("voice file is empty or too large (max %s)" % human(MAX_VOICE_BYTES))
        try:
            duration = float(body.get("duration") or 0)
        except Exception:
            duration = 0.0
        mime = self._req_str(body, "mime", required=False, default="")
        name = self._req_str(body, "name", required=False, default="")
        msg = self.begin_voice_message(peer, path, display_name=name or os.path.basename(path),
                                       mime=mime or None, duration=duration)
        return {"ok": True, "message": msg, "peer": msg["peer"]}

    def _api_decide(self, body):
        bid = self._req_str(body, "bid")
        accept = self._req_bool(body, "accept")
        meta = self.decide_offer(bid, accept)
        return {"ok": True, "accepted": accept, "transfer": self.sanitize_transfer(meta)}

    def _api_cancel(self, body):
        bid = self._req_str(body, "bid")
        meta = self.cancel_transfer(bid)
        return {"ok": True, "transfer": self.sanitize_transfer(meta) if meta else None}

    def _api_connect(self, body):
        target = self._req_str(body, "target").strip()
        enabled = self._req_bool(body, "enabled", True)
        known = any(r["target"] == target for r in self.store.list_addresses())
        if known:
            self.set_target_enabled(target, enabled)
        else:
            self.add_target(target, enabled=enabled, auto=False, persist=True)
        return {"ok": True, "targets": self.addresses_public()}

    def _api_target_remove(self, body):
        target = self._req_str(body, "target").strip()
        self.remove_target(target)
        return {"ok": True, "targets": self.addresses_public()}

    def _api_disconnect(self, body):
        peer = self.resolve_peer(self._req_str(body, "peer"))
        self.disconnect_peer(peer["fp"])
        return {"ok": True, "targets": self.addresses_public()}

    def _api_mark_read(self, body):
        peer = self.resolve_peer(self._req_str(body, "peer"))
        return {"ok": True, "read": self.mark_read(peer["fp"])}

    def _api_typing(self, body):
        peer = self.resolve_peer(self._req_str(body, "peer"))
        on = self._req_bool(body, "on")
        self.send_typing(peer["fp"], on)
        return {"ok": True}

    def _api_transcribe(self, body):
        msg_id = self._req_str(body, "message_id")
        msg = self.transcribe_message(msg_id)
        return {"ok": True, "message": msg}

    def _api_call(self, body):
        peer = self.resolve_peer(self._req_str(body, "peer"))
        action = self._req_str(body, "action")
        call_id = self._req_str(body, "call_id", required=False, default="")
        kw = {}
        if action == "invite":
            kw["video"] = self._req_bool(body, "video", False)
        elif action == "sdp":
            kw["sdp"] = body.get("sdp")
        elif action == "ice":
            kw["candidate"] = body.get("candidate")
        elif action == "decline":
            kw["reason"] = self._req_str(body, "reason", required=False, default="declined")
        elif action == "hangup":
            kw["reason"] = self._req_str(body, "reason", required=False, default="hangup")
        result = self.call_action(peer["fp"], action, call_id=call_id or None, **kw)
        call = result if isinstance(result, dict) and "call_id" in result else self.call_public()
        return {"ok": True, "call": call, "peer": peer["fp"]}

    def _api_verify(self, body):
        peer = self.resolve_peer(self._req_str(body, "peer"))
        verified = self._req_bool(body, "verified", True)
        self.store.set_peer_verified(peer["fp"], verified)
        self.publish_peers()
        return {"ok": True, "verified": verified, "peer": self._peer_public_one(peer["fp"])}

    def _api_peer_action(self, body):
        peer = self.resolve_peer(self._req_str(body, "peer"))
        fp = peer["fp"]
        action = self._req_str(body, "action")
        if action in ("block", "blocked"):
            self.store.set_peer_blocked(fp, True)
        elif action in ("unblock", "unblocked"):
            self.store.set_peer_blocked(fp, False)
        elif action in ("verify", "verified"):
            self.store.set_peer_verified(fp, True)
        elif action in ("unverify", "unverified"):
            self.store.set_peer_verified(fp, False)
        else:
            raise ValueError("unknown peer action")
        if action in ("block", "blocked"):
            rows = self.store.list_addresses(fp=fp)
            with self.dialer_lock:
                targets = set(r["target"] for r in rows)
                for target, d in list(self.dialers.items()):
                    if target in targets or d.last_fp == fp:
                        targets.add(target)
                        self.dialers.pop(target, None)
                        try:
                            d.stop()
                        except Exception:
                            pass
            for target in targets:
                try:
                    self.store.set_address_enabled(target, False)
                except Exception:
                    pass
            with self.lock:
                sess = self.sessions.get(fp)
            if sess is not None:
                try:
                    sess.close("peer blocked")
                except Exception:
                    pass
            self.publish_targets()
        self.publish_peers()
        return {"ok": True, "peer": self._peer_public_one(fp)}

    def _api_rename(self, body):
        name = self._req_str(body, "name").strip()
        self.identity.set_name(name)
        self.publish("self", {"name": self.identity.name, "fp": self.identity.fp})
        self.publish_peers()
        return {"ok": True, "name": self.identity.name}


    # --- streaming uploads ------------------------------------------------
    def _stream_body_to_file(self, req, dest_tmp, expected_size, max_size):
        if req.header("transfer-encoding").lower() == "chunked":
            raise ValueError("chunked upload bodies are not supported; send Content-Length")
        cl = req.header("content-length", "").strip()
        if not cl:
            raise ValueError("Content-Length header is required")
        if not re.match(r"^[0-9]+$", cl):
            raise ValueError("bad Content-Length")
        n = int(cl)
        if n < 0 or n > max_size:
            raise ValueError("upload too large (max %s)" % human(max_size))
        if expected_size is not None and n != expected_size:
            raise ValueError("Content-Length does not match declared size")
        remaining = n
        try:
            with open(lp(dest_tmp), "wb") as f:
                while remaining > 0:
                    chunk = req.conn.recv_some(min(remaining, 1024 * 1024), timeout=HTTP_IDLE)
                    if not chunk:
                        raise ValueError("upload ended early")
                    f.write(chunk)
                    remaining -= len(chunk)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except Exception:
                    pass
        except OSError as e:
            raise ValueError("could not write upload: %s" % e)
        req._body_read = True
        return n

    def _api_stage_file(self, req):
        def fail(msg, status=400):
            req.close_after = True
            try:
                req.respond_json({"error": msg}, status)
            except Exception:
                pass
        uid = req.q("uid")
        rel_raw = req.q("rel")
        size_raw = req.q("size")
        if not re.match(r"^[0-9a-f]{8,40}$", uid or ""):
            fail("bad staging id")
            return
        try:
            rel = safe_relpath(rel_raw)
        except ValueError as e:
            fail(str(e))
            return
        if not re.match(r"^[0-9]+$", size_raw or ""):
            fail("size must be a non-negative integer")
            return
        size = int(size_raw)
        if size > (1 << 62):
            fail("file is too large")
            return
        stage_root = os.path.join(self.staging_dir, uid)
        try:
            dest = _safe_join(stage_root, rel)
            os.makedirs(lp(stage_root), exist_ok=True)
            _ensure_parent(dest)
        except Exception as e:
            fail("invalid destination: %s" % e)
            return
        if os.path.isdir(lp(dest)):
            fail("a folder already exists at that path")
            return
        if size > 16 * 1024 * 1024 and size > disk_free(self.staging_dir):
            fail("not enough free disk space for this upload", 413)
            return
        tmp = dest + ".smpart-" + os.urandom(4).hex()
        try:
            self._stream_body_to_file(req, tmp, size, 1 << 62)
        except ValueError as e:
            try:
                if os.path.exists(lp(tmp)):
                    os.remove(lp(tmp))
            except Exception:
                pass
            fail(str(e), 413 if "too large" in str(e).lower() else 400)
            return
        except (ConnectionClosed, ConnTimeout):
            try:
                if os.path.exists(lp(tmp)):
                    os.remove(lp(tmp))
            except Exception:
                pass
            req.close_after = True
            raise
        except Exception as e:
            try:
                if os.path.exists(lp(tmp)):
                    os.remove(lp(tmp))
            except Exception:
                pass
            fail("upload failed: %s" % e, 500)
            return
        try:
            mtime_raw = req.q("mtime", "")
            if mtime_raw:
                try:
                    mt = float(mtime_raw)
                    if 0 < mt <= 4102444800:
                        os.utime(lp(tmp), (mt, mt))
                except Exception:
                    pass
            os.replace(lp(tmp), lp(dest))
        except OSError as e:
            try:
                if os.path.exists(lp(tmp)):
                    os.remove(lp(tmp))
            except Exception:
                pass
            fail("could not finalize upload: %s" % e, 500)
            return
        req.respond_json({"ok": True, "uid": uid, "rel": rel, "size": size})

    def _api_voice_upload(self, req):
        def fail(msg, status=400):
            req.close_after = True
            try:
                req.respond_json({"error": msg}, status)
            except Exception:
                pass
        peer_ref = req.q("peer")
        name = req.q("name", "")
        mime = req.q("mime", "")
        dur_raw = req.q("duration", "0")
        try:
            peer = self.resolve_peer(peer_ref)
        except ValueError as e:
            fail(str(e))
            return
        try:
            duration = float(dur_raw or 0)
        except Exception:
            duration = 0.0
        duration = max(0.0, min(duration, 86400.0))
        cl = req.header("content-length", "").strip()
        if not re.match(r"^[0-9]+$", cl or ""):
            fail("Content-Length header is required")
            return
        size = int(cl)
        if size <= 0 or size > MAX_VOICE_BYTES:
            fail("voice message is empty or too large (max %s)" % human(MAX_VOICE_BYTES), 413)
            return
        tmp = os.path.join(self.staging_dir, "voice-%s.upload" % os.urandom(8).hex())
        try:
            total = self._stream_body_to_file(req, tmp, size, MAX_VOICE_BYTES)
        except ValueError as e:
            try:
                if os.path.exists(lp(tmp)):
                    os.remove(lp(tmp))
            except Exception:
                pass
            fail(str(e), 413 if "too large" in str(e).lower() else 400)
            return
        except (ConnectionClosed, ConnTimeout):
            try:
                if os.path.exists(lp(tmp)):
                    os.remove(lp(tmp))
            except Exception:
                pass
            req.close_after = True
            raise
        except Exception as e:
            try:
                if os.path.exists(lp(tmp)):
                    os.remove(lp(tmp))
            except Exception:
                pass
            fail("voice upload failed: %s" % e, 500)
            return
        if not name:
            ext = mimetypes.guess_extension(mime.split(";")[0].strip()) or ".webm"
            name = "voice-" + time.strftime("%Y%m%d-%H%M%S") + ext
        try:
            msg = self.begin_voice_message(peer["fp"], tmp, display_name=name,
                                           mime=mime or None, duration=duration)
        except Exception as e:
            fail(str(e), 400)
            return
        finally:
            try:
                if os.path.exists(lp(tmp)):
                    os.remove(lp(tmp))
            except Exception:
                pass
        req.respond_json({"ok": True, "message": msg, "peer": peer["fp"], "size": total})

    # --- SSE event stream -------------------------------------------------
    @staticmethod
    def _sse_encode(event, data):
        return ("event: %s\ndata: %s\n\n" % (
            event, json.dumps(data, ensure_ascii=False, separators=(",", ":")))).encode("utf-8")

    def _gui_events(self, req):
        client = GuiClient()
        self.add_gui_client(client)
        try:
            req.start_stream(200, "text/event-stream; charset=utf-8", {
                "Cache-Control": "no-cache, no-transform",
                "X-Accel-Buffering": "no",
                "X-Content-Type-Options": "nosniff",
            })
            try:
                req.conn.settimeout(HTTP_IDLE)
            except Exception:
                pass
            req.conn.sendall(self._sse_encode("snapshot", self.gui_snapshot()))
            while self.running and not req.conn.closed:
                if client.overflow and client.q.empty():
                    client.overflow = False
                    req.conn.sendall(self._sse_encode("resync", {}))
                    continue
                try:
                    event, data = client.q.get(timeout=HTTP_SSE_PING)
                except queue.Empty:
                    req.conn.sendall(b": ping\n\n")
                    continue
                if client.overflow:
                    while True:
                        try:
                            client.q.get_nowait()
                        except queue.Empty:
                            break
                    client.overflow = False
                    req.conn.sendall(self._sse_encode("resync", {}))
                    continue
                req.conn.sendall(self._sse_encode(event, data))
        except (ConnectionClosed, ConnTimeout, OSError, ValueError):
            pass
        finally:
            self.remove_gui_client(client)

    # --- media streaming with Range --------------------------------------
    @staticmethod
    def _parse_byte_range(header, size):
        if not header:
            return None
        h = header.strip()
        if not h.lower().startswith("bytes="):
            return False
        spec = h[6:].strip()
        if not spec or "," in spec or size <= 0:
            return False
        left, sep, right = spec.partition("-")
        if not sep:
            return False
        left = left.strip()
        right = right.strip()
        try:
            if left == "":
                if not right.isdigit():
                    return False
                suffix = int(right)
                if suffix <= 0:
                    return False
                start = max(0, size - suffix)
                end = size - 1
            else:
                if not left.isdigit():
                    return False
                start = int(left)
                if right == "":
                    end = size - 1
                else:
                    if not right.isdigit():
                        return False
                    end = int(right)
                if start >= size or end < start:
                    return False
                end = min(end, size - 1)
        except Exception:
            return False
        return (start, end)

    def _gui_media(self, req, fid):
        if req.method not in ("GET", "HEAD"):
            req.close_after = True
            req.respond_json({"error": "method not allowed"}, 405)
            return
        fid = fid.strip("/")
        if not re.match(r"^[0-9a-fA-F]{8,64}$", fid):
            req.respond_json({"error": "not found"}, 404)
            return
        lf = self.store.get_local_file(fid)
        if not lf:
            req.respond_json({"error": "not found"}, 404)
            return
        root = os.path.realpath(self.download_dir)
        path = os.path.realpath(lf["path"])
        try:
            inside = os.path.commonpath([path, root]) == root
        except Exception:
            inside = False
        if not inside:
            req.respond_json({"error": "forbidden"}, 403)
            return
        if not os.path.isfile(lp(path)):
            req.respond_json({"error": "file is no longer available"}, 404)
            return
        try:
            size = os.path.getsize(lp(path))
        except OSError:
            req.respond_json({"error": "not found"}, 404)
            return
        rng = self._parse_byte_range(req.header("range", ""), size)
        if rng is False:
            req.respond(416, b"", None, {"Content-Range": "bytes */%d" % size})
            return
        if rng is None:
            start, end = 0, size - 1
            status = 200
        else:
            start, end = rng
            status = 206
        length = max(0, end - start + 1) if size > 0 else 0
        mime = str(lf.get("mime") or guess_mime(lf.get("name") or path))
        if not re.match(r"^[\w.+-]+/[\w.+-]+$", mime):
            mime = guess_mime(lf.get("name") or path)
        fname = os.path.basename(str(lf.get("name") or os.path.basename(path)))
        fname_ascii = re.sub(r'[^A-Za-z0-9._ ()-]', "_", fname).replace('"', "_") or "file"
        quoted = urllib.parse.quote(fname, safe="")
        lines = ["HTTP/1.1 %d %s" % (status, _HTTP_REASONS.get(status, "OK")),
                 "Content-Type: %s" % mime,
                 "Content-Length: %d" % length,
                 "Accept-Ranges: bytes",
                 "Content-Disposition: inline; filename=\"%s\"; filename*=UTF-8''%s" % (fname_ascii, quoted),
                 "Cache-Control: private, max-age=600",
                 "X-Content-Type-Options: nosniff",
                 "Connection: close"]
        if status == 206:
            lines.append("Content-Range: bytes %d-%d/%d" % (start, max(end, start), size))
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        req.responded = True
        req.hijacked = True
        req.close_after = True
        try:
            req.conn.settimeout(HTTP_IDLE)
        except Exception:
            pass
        req.conn.sendall(head)
        if req.method == "HEAD" or length <= 0:
            return
        try:
            with open(lp(path), "rb") as f:
                f.seek(start)
                left = length
                while left > 0:
                    chunk = f.read(min(512 * 1024, left))
                    if not chunk:
                        break
                    req.conn.sendall(chunk)
                    left -= len(chunk)
        except (ConnectionClosed, ConnTimeout, OSError):
            return


    # --- embedded browser GUI page -----------------------------------------
    def _gui_page(self):
        html = get_gui_html()
        return html.replace("__BASE__", "/g/%s/" % self.gui_token)

    # --- misc helpers used by the terminal UI / diagnostics ----------------
    def cli_transfers(self, active_only=True):
        out = []
        for meta in self.store.list_transfers(active_only=active_only):
            item = self.sanitize_transfer(meta)
            peer = self.store.get_peer(meta.get("fp"))
            item["peer_name"] = peer["name"] if peer else (meta.get("fp") or "")[:8]
            out.append(item)
        return out

    def cli_pending_offers(self):
        out = []
        for meta in self.store.list_transfers(active_only=True):
            if meta.get("dir") == "in" and meta.get("status") == "offer":
                item = self.sanitize_transfer(meta)
                peer = self.store.get_peer(meta.get("fp"))
                item["peer_name"] = peer["name"] if peer else (meta.get("fp") or "")[:8]
                out.append(item)
        return out


# ===========================================================================
# Optional companion modules: loading, metadata, SHENC v2 streaming + self-test
# ===========================================================================
import importlib.util
import shlex
import subprocess

# ===========================================================================
# Optional companion modules (never required)
# ===========================================================================
OPTIONAL_MODULE_SPECS = (
    ("dictation", ("dictation.py", "dictaion.py")),
    ("mic", ("mic.py",)),
    ("camera", ("camera.py",)),
    ("calls", ("audio_or_video_calls.py", "audio_video_calls.py",
               "audio or video calls.py", "calls.py")),
)
_MODULE_LOAD_COUNTER = 0
_GUI_HTML_CACHE = None


def get_gui_html():
    """Decode the embedded single-page GUI (compressed to keep the .py small)."""
    global _GUI_HTML_CACHE
    if _GUI_HTML_CACHE is None:
        raw = zlib.decompress(base64.b64decode("".join(_GUI_HTML_B64)))
        _GUI_HTML_CACHE = raw.decode("utf-8")
    return _GUI_HTML_CACHE


def _optional_module_dirs(app=None):
    dirs = []
    env = os.environ.get("SAFE_MESSENGER_MODULES", "")
    for part in env.split(os.pathsep):
        part = part.strip()
        if not part:
            continue
        part = os.path.abspath(os.path.expanduser(part))
        dirs.append(part if os.path.isdir(lp(part)) else os.path.dirname(part))
    if app is not None:
        try:
            for part in (getattr(app.args, "modules_dir", None) or []):
                part = os.path.abspath(os.path.expanduser(str(part)))
                dirs.append(part if os.path.isdir(lp(part)) else os.path.dirname(part))
            dirs.append(os.path.join(app.home, "modules"))
        except Exception:
            pass
    dirs.append(SCRIPT_DIR)
    try:
        dirs.append(os.getcwd())
    except Exception:
        pass
    out = []
    seen = set()
    for d in dirs:
        if not d:
            continue
        key = os.path.normcase(os.path.abspath(d))
        if key in seen:
            continue
        seen.add(key)
        out.append(d)
    return out


def _load_optional_module(key, names, dirs, app=None):
    global _MODULE_LOAD_COUNTER
    info = {"key": key, "loaded": False, "available": False, "status": "missing",
            "reason": "", "path": "", "version": "", "backend": "", "module": None}
    path = None
    for d in dirs:
        for nm in names:
            cand = os.path.join(d, nm)
            if os.path.isfile(lp(cand)):
                path = os.path.abspath(cand)
                break
        if path:
            break
    if path is None:
        info["reason"] = "optional module not found (looked for %s)" % (" / ".join(names))
        return info
    info["path"] = path
    _MODULE_LOAD_COUNTER += 1
    modname = "_safe_messenger_ext_%s_%d" % (key, _MODULE_LOAD_COUNTER)
    try:
        spec = importlib.util.spec_from_file_location(modname, path)
        if spec is None or spec.loader is None:
            raise ImportError("cannot create import spec")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[modname] = mod
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop(modname, None)
            raise
    except SystemExit as e:
        info["status"] = "error"
        info["reason"] = "module called sys.exit(%s) while loading" % e
        return info
    except Exception as e:
        info["status"] = "error"
        info["reason"] = "import failed: %s: %s" % (e.__class__.__name__, e)
        return info
    info["loaded"] = True
    info["module"] = mod
    backend = ""
    version = ""
    for attr in ("BACKEND", "backend", "ENGINE", "engine"):
        v = getattr(mod, attr, None)
        if callable(v):
            try:
                v = v()
            except Exception:
                v = None
        if v:
            backend = str(v)
            break
    for attr in ("VERSION", "__version__", "version"):
        v = getattr(mod, attr, None)
        if v:
            version = str(v)
            break
    avail = True
    reason = ""
    status = "ready"
    fn = getattr(mod, "available", None)
    if callable(fn):
        try:
            res = fn()
        except Exception as e:
            avail = False
            reason = "available() failed: %s: %s" % (e.__class__.__name__, e)
            status = "error"
        else:
            if isinstance(res, dict):
                avail = bool(res.get("available", True))
                reason = str(res.get("reason") or "")
                if res.get("backend"):
                    backend = str(res.get("backend"))
                if res.get("version"):
                    version = str(res.get("version"))
                if res.get("status"):
                    status = str(res.get("status"))
            elif isinstance(res, (tuple, list)):
                if res:
                    avail = bool(res[0])
                if len(res) > 1:
                    reason = str(res[1] or "")
            else:
                avail = bool(res)
    elif isinstance(fn, bool):
        avail = fn
    info["available"] = bool(avail)
    info["backend"] = backend
    info["version"] = version
    info["reason"] = reason
    if status == "ready" and not avail:
        status = "unavailable"
    info["status"] = status
    if not reason and not avail:
        info["reason"] = "module reports it is unavailable"
    if app is not None:
        try:
            app.log("optional module %s: %s (%s)" % (key, info["status"], path))
        except Exception:
            pass
    return info


def load_optional_modules(app=None):
    """Load dictation/mic/camera/calls modules if present. Never raises:
    each entry records loaded/available/status/reason/path/version/backend."""
    dirs = _optional_module_dirs(app)
    out = {}
    for key, names in OPTIONAL_MODULE_SPECS:
        try:
            out[key] = _load_optional_module(key, names, dirs, app)
        except BaseException as e:
            out[key] = {"key": key, "loaded": False, "available": False, "status": "error",
                        "reason": "loader error: %s: %s" % (e.__class__.__name__, e),
                        "path": "", "version": "", "backend": "", "module": None}
    return out


# ===========================================================================
# SHENC v2 streaming file encryption (compatible with encrypt.sh 2.0)
# ===========================================================================
def _shenc_stream_params(password, iterations):
    iterations = int(iterations)
    if not (100000 <= iterations <= 50000000):
        raise ValueError("iterations must be between 100000 and 50000000")
    if iterations == 2000000:
        magic = b"SHENC002"
        prf = "sha512"
    else:
        magic = b"SHENC003"
        prf = "sha256"
    salt_hex = os.urandom(8).hex()
    enc_pass, mac_key, chk = _shenc_ctx(password, salt_hex, iterations, prf, 2)
    hdr = (magic.decode("ascii") + ("%08x" % iterations) + salt_hex + chk).encode("ascii")
    return magic, prf, salt_hex, enc_pass, mac_key, hdr


def shenc_encrypt_stream(in_f, out_f, password, iterations=2000000):
    """Encrypt a binary file object to another in SHENC v2 format (streaming)."""
    magic, prf, salt_hex, enc_pass, mac_key, hdr64 = _shenc_stream_params(password, iterations)
    h = hmac.new(mac_key, digestmod=hashlib.sha256)
    out_f.write(hdr64 + b"\n")
    h.update(hdr64 + b"\n")
    file_salt = os.urandom(8)
    prefix = b"Salted__" + file_salt
    out_f.write(prefix)
    h.update(prefix)
    dk = hashlib.pbkdf2_hmac(prf, enc_pass, file_salt, 2048, 48)
    key, iv = dk[:32], dk[32:48]
    carry = b""
    if _HAVE_CRYPTOGRAPHY and _CryptoCipher is not None:
        enc = _CryptoCipher(_CryptoAlgorithms.AES(key), _CryptoModes.CBC(iv)).encryptor()
        while True:
            chunk = in_f.read(1024 * 1024)
            if not chunk:
                break
            data = carry + chunk
            cut = len(data) - (len(data) % 16)
            if cut:
                ct = enc.update(data[:cut])
                if ct:
                    out_f.write(ct)
                    h.update(ct)
            carry = data[cut:]
        pad = 16 - len(carry)
        tail = carry + bytes([pad]) * pad
        ct = enc.update(tail) + enc.finalize()
        if ct:
            out_f.write(ct)
            h.update(ct)
    else:
        w = _aes256_key_schedule(key)
        prev = iv
        buf = bytearray()

        def emit(data):
            nonlocal prev
            out = bytearray()
            for i in range(0, len(data), 16):
                blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
                c = _aes256_encrypt_block(blk, w)
                out += c
                prev = c
            ct = bytes(out)
            out_f.write(ct)
            h.update(ct)

        while True:
            chunk = in_f.read(1024 * 1024)
            if not chunk:
                break
            data = carry + chunk
            cut = len(data) - (len(data) % 16)
            if cut:
                emit(data[:cut])
            carry = data[cut:]
        pad = 16 - len(carry)
        emit(carry + bytes([pad]) * pad)
    out_f.write(h.hexdigest().encode("ascii"))


def shenc_decrypt_stream(in_f, out_f, password):
    """Verify and decrypt a SHENC file object in streaming mode.
    Raises ShencBadPassword / ShencCorrupt without writing plaintext on failure."""
    try:
        in_f.seek(0, os.SEEK_END)
        size = in_f.tell()
    except Exception:
        raise ShencCorrupt("input is not seekable")
    if size < _SHENC_MIN:
        raise ShencCorrupt("file is too short")
    in_f.seek(0)
    header = in_f.read(65)
    if len(header) != 65 or header[64:65] != b"\n":
        raise ShencCorrupt("bad header")
    magic, prf, ver, file_iter, iterations, salt_hex, chk = _shenc_parse_header(header[:64])
    enc_pass, mac_key, my_chk = _shenc_ctx(password, salt_hex, iterations, prf, ver)
    if not hmac.compare_digest(chk, my_chk):
        raise ShencBadPassword("wrong password")
    body_size = size - 65 - 64
    if body_size < 32 or (body_size - 16) % 16 != 0:
        raise ShencCorrupt("bad ciphertext size")
    # Pass 1: verify the HMAC over header + body before touching output.
    in_f.seek(0)
    h = hmac.new(mac_key, digestmod=hashlib.sha256)
    left = 65 + body_size
    while left > 0:
        chunk = in_f.read(min(1024 * 1024, left))
        if not chunk:
            raise ShencCorrupt("unexpected end of file")
        h.update(chunk)
        left -= len(chunk)
    stored = in_f.read(64)
    if len(stored) != 64 or not hmac.compare_digest(h.hexdigest().encode("ascii"), stored):
        raise ShencCorrupt("integrity check failed (file is damaged or was modified)")
    in_f.seek(65)
    prefix = in_f.read(16)
    if len(prefix) != 16 or prefix[:8] != b"Salted__":
        raise ShencCorrupt("bad ciphertext body")
    file_salt = prefix[8:16]
    ct_len = body_size - 16
    dk = hashlib.pbkdf2_hmac(prf, enc_pass, file_salt, file_iter, 48)
    key, iv = dk[:32], dk[32:48]
    hold = b""
    if _HAVE_CRYPTOGRAPHY and _CryptoCipher is not None:
        dec = _CryptoCipher(_CryptoAlgorithms.AES(key), _CryptoModes.CBC(iv)).decryptor()
        left = ct_len
        while left > 0:
            chunk = in_f.read(min(1024 * 1024, left))
            if not chunk:
                raise ShencCorrupt("unexpected end of ciphertext")
            left -= len(chunk)
            pt = dec.update(chunk)
            if pt:
                data = hold + pt
                if len(data) > 16:
                    out_f.write(data[:-16])
                hold = data[-16:]
        pt = dec.finalize()
        if pt:
            data = hold + pt
            if len(data) > 16:
                out_f.write(data[:-16])
            hold = data[-16:]
    else:
        w = _aes256_key_schedule(key)
        prev = iv
        left = ct_len
        while left > 0:
            blk = in_f.read(min(1024 * 1024, left))
            if not blk or len(blk) % 16:
                raise ShencCorrupt("bad ciphertext")
            left -= len(blk)
            out = bytearray()
            for i in range(0, len(blk), 16):
                cblk = blk[i:i + 16]
                d = _aes256_decrypt_block(cblk, w)
                out += bytes(a ^ b for a, b in zip(d, prev))
                prev = cblk
            data = hold + bytes(out)
            if len(data) > 16:
                out_f.write(data[:-16])
            hold = data[-16:]
    if len(hold) != 16:
        raise ShencCorrupt("decryption failed")
    pad = hold[-1]
    if pad < 1 or pad > 16 or hold[-pad:] != bytes([pad]) * pad:
        raise ShencCorrupt("decryption failed (bad padding)")
    if pad < 16:
        out_f.write(hold[:-pad])


def _shenc_looks_encrypted(path):
    try:
        with open(lp(path), "rb") as f:
            head = f.read(8)
        return head in _SHENC_MAGIC
    except Exception:
        return False


def _shenc_valid_header(path):
    try:
        with open(lp(path), "rb") as f:
            head = f.read(64)
        if len(head) != 64:
            return False
        _shenc_parse_header(head)
        return True
    except Exception:
        return False


def _shenc_process_file(path, mode, password, iterations=2000000):
    """Encrypt/decrypt one file in place (atomic temp + rename, preserves mode/mtime).
    Returns a status string or raises ShencError/OSError."""
    path = os.path.abspath(path)
    st = os.lstat(lp(path))
    if stat.S_ISLNK(st.st_mode):
        return "skipped-symlink"
    if not stat.S_ISREG(st.st_mode):
        return "skipped-special"
    if st.st_nlink > 1:
        return "skipped-hardlink"
    if mode == "encrypt":
        if _shenc_looks_encrypted(path):
            if _shenc_valid_header(path):
                return "already"
            raise ShencCorrupt("starts like an encrypted file but the header is damaged")
    else:
        if not _shenc_looks_encrypted(path):
            return "notenc"
        if not _shenc_valid_header(path):
            raise ShencCorrupt("encrypted-file header is damaged")
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".shenc-tmp.", dir=d)
    try:
        with open(lp(path), "rb") as fin, os.fdopen(fd, "wb") as fout:
            if mode == "encrypt":
                shenc_encrypt_stream(fin, fout, password, iterations)
            else:
                shenc_decrypt_stream(fin, fout, password)
            fout.flush()
            try:
                os.fsync(fout.fileno())
            except Exception:
                pass
        try:
            os.chmod(tmp, stat.S_IMODE(st.st_mode))
        except Exception:
            pass
        try:
            os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        except Exception:
            try:
                os.utime(tmp, (st.st_atime, st.st_mtime))
            except Exception:
                pass
        os.replace(tmp, path)
        return "ok"
    except BaseException:
        try:
            os.remove(tmp)
        except Exception:
            pass
        raise


# ===========================================================================
# Self-test
# ===========================================================================
def run_self_test(out=None):
    out = out or (lambda s="": say(s))
    failures = []

    def check(name, fn):
        try:
            detail = fn()
            if detail is True or detail is None:
                out("[ok]   %s" % name)
            else:
                out("[ok]   %s (%s)" % (name, detail))
        except Exception as e:
            failures.append(name)
            out("[FAIL] %s: %s: %s" % (name, e.__class__.__name__, e))

    out("%s %s self-test (Python %s, %s)" % (
        APP_NAME, APP_VERSION, platform.python_version(), platform.platform()))
    out("acceleration: cryptography=%s, AES-GCM=%s, AEAD order=%s" % (
        _HAVE_CRYPTOGRAPHY, _HAVE_CRYPTOGRAPHY, ",".join(_AEAD_ORDER)))

    def t_x25519():
        a, b = os.urandom(32), os.urandom(32)
        sa = x25519_shared_fast(a, x25519_public(b))
        sb = x25519_shared_fast(b, x25519_public(a))
        if sa != sb or sa == b"\x00" * 32:
            raise AssertionError("shared secrets differ")
        return True

    def t_ed25519():
        seed = os.urandom(32)
        pub = ed25519_public(seed)
        msg = b"safe-mesenger self-test " + os.urandom(16)
        sig = ed25519_sign(seed, msg)
        if not ed25519_verify(pub, msg, sig):
            raise AssertionError("valid signature rejected")
        bad = bytearray(sig)
        bad[0] ^= 1
        if ed25519_verify(pub, msg, bytes(bad)):
            raise AssertionError("tampered signature accepted")
        return True

    def t_mlkem():
        ek, dk = _KML_KEM_768.keygen()
        ss1, ct = _KML_KEM_768.encaps(ek)
        ss2 = _KML_KEM_768.decaps(dk, ct)
        if ss1 != ss2 or len(ss1) != 32 or len(ct) != 1088:
            raise AssertionError("ML-KEM shared secret mismatch")
        return True

    def t_aead():
        key = os.urandom(32)
        nonce = os.urandom(12)
        aad = b"frame-header"
        msg = b"hello encrypted world" * 20
        for kind in _AEAD_ORDER:
            a = AEAD(kind, key)
            ct = a.encrypt(nonce, msg, aad)
            if a.decrypt(nonce, ct, aad) != msg:
                raise AssertionError("%s round-trip failed" % kind)
            tampered = bytearray(ct)
            tampered[-1] ^= 1
            try:
                a.decrypt(nonce, bytes(tampered), aad)
                raise AssertionError("%s accepted tampered ciphertext" % kind)
            except ValueError:
                pass
            try:
                a.decrypt(nonce, ct, b"other-aad")
                raise AssertionError("%s accepted wrong AAD" % kind)
            except ValueError:
                pass
        return ",".join(_AEAD_ORDER)

    def t_handshake():
        class TI(object):
            pass
        def mk(name):
            t = TI()
            t.name = name
            t.ed_seed = os.urandom(32)
            t.id_pub = ed25519_public(t.ed_seed)
            t.x_priv = os.urandom(32)
            t.x_pub = x25519_public(t.x_priv)
            t.kem_seed = os.urandom(64)
            t.kem_ek, _kd = _KML_KEM_768.key_derive(t.kem_seed)
            t.instance_id = os.urandom(16).hex()
            t.bundle = t.id_pub + t.x_pub + t.kem_ek
            t.fp = hashlib.sha256(b"SM-ID-v1" + t.bundle).hexdigest()[:32]
            return t
        a, b = mk("selftest-a"), mk("selftest-b")
        s1, s2 = socket.socketpair()
        c1, c2 = SockConn(s1, kind="tcp"), SockConn(s2, kind="tcp")
        result = {}

        def responder():
            try:
                result["r"] = handshake_perform(c2, b, True, 4444, timeout=10.0)
            except Exception as e:
                result["rerr"] = e
            finally:
                try:
                    c2.close()
                except Exception:
                    pass
        th = threading.Thread(target=responder, name="sm-selftest-hs")
        th.daemon = True
        th.start()
        ctx_i, info_i, _ = handshake_perform(c1, a, False, 0, timeout=10.0)
        th.join(10.0)
        try:
            c1.close()
        except Exception:
            pass
        if "rerr" in result:
            raise result["rerr"]
        if "r" not in result:
            raise AssertionError("responder did not finish")
        ctx_r, info_r, _ = result["r"]
        if info_i["fp"] != b.fp or info_r["fp"] != a.fp:
            raise AssertionError("fingerprint mismatch")
        if ctx_i["th"] != ctx_r["th"]:
            raise AssertionError("transcript hash mismatch")
        if ctx_i["kind"] != ctx_r["kind"] or ctx_i["tx_key"] != ctx_r["rx_key"] or ctx_i["rx_key"] != ctx_r["tx_key"]:
            raise AssertionError("session keys mismatch")
        s_i = compute_safety_number(a.bundle, b.bundle)[0]
        s_r = compute_safety_number(b.bundle, a.bundle)[0]
        if s_i != s_r or len(s_i) < 30:
            raise AssertionError("safety numbers differ")
        return "hybrid X25519+ML-KEM, %s" % ctx_i["kind"]

    def t_shenc():
        data = b"SHENC self-test payload\x00\xff" * 100
        blob = shenc_encrypt_bytes(data, "correct horse", iterations=200000)
        if not blob.startswith(b"SHENC003"):
            raise AssertionError("unexpected SHENC magic")
        if shenc_decrypt_bytes(blob, "correct horse") != data:
            raise AssertionError("round-trip failed")
        try:
            shenc_decrypt_bytes(blob, "wrong password")
            raise AssertionError("wrong password accepted")
        except ShencBadPassword:
            pass
        tampered = bytearray(blob)
        tampered[70] ^= 1
        try:
            shenc_decrypt_bytes(bytes(tampered), "correct horse")
            raise AssertionError("tampered ciphertext accepted")
        except ShencCorrupt:
            pass
        # streaming path must produce an equivalent, decryptable file
        import io
        src = b"streaming shenc payload " * 5000 + os.urandom(137)
        b1 = io.BytesIO()
        shenc_encrypt_stream(io.BytesIO(src), b1, "stream pw", iterations=200000)
        b1.seek(0)
        out = io.BytesIO()
        shenc_decrypt_stream(b1, out, "stream pw")
        if out.getvalue() != src:
            raise AssertionError("streaming round-trip failed")
        try:
            b1.seek(0)
            shenc_decrypt_stream(b1, io.BytesIO(), "bad pw")
            raise AssertionError("streaming wrong password accepted")
        except ShencBadPassword:
            pass
        return "SHENC002/003 format"

    def t_paths():
        for bad in ("../x", "/etc/passwd", "C:\\Windows\\x", "a/../../b", "", ".", "a/\x00b"):
            try:
                safe_relpath(bad)
                raise AssertionError("accepted unsafe path %r" % (bad,))
            except ValueError:
                pass
        if safe_relpath(".hidden/./sub//f.txt") != ".hidden/sub/f.txt":
            raise AssertionError("safe_relpath normalization failed")
        folder_offer = {"bid": "0123456789abcdef", "kind": "folder", "name": "Empty",
                        "entries": []}
        clean = validate_offer(folder_offer)
        if clean["files"] != 0 or clean["kind"] != "folder":
            raise AssertionError("empty folder offer rejected")
        try:
            validate_offer({"bid": "0123456789abcdef", "kind": "file", "name": "x", "entries": []})
            raise AssertionError("empty file offer accepted")
        except ValueError:
            pass
        try:
            validate_offer({"bid": "0123456789abcdef", "kind": "folder", "name": "x",
                            "entries": [{"tid": 1, "rel": "../evil", "type": "file", "size": 1}]})
            raise AssertionError("traversal offer accepted")
        except ValueError:
            pass
        return True

    def t_modules():
        mods = load_optional_modules(None)
        for key in ("dictation", "mic", "camera", "calls"):
            if key not in mods or "status" not in mods[key]:
                raise AssertionError("missing module report for %s" % key)
        return ", ".join("%s=%s" % (k, mods[k]["status"]) for k in ("dictation", "mic", "camera", "calls"))

    check("X25519 key agreement", t_x25519)
    check("Ed25519 sign/verify", t_ed25519)
    check("ML-KEM-768 key encapsulation", t_mlkem)
    check("AEAD encrypt/decrypt/authentication", t_aead)
    check("Hybrid handshake + safety number", t_handshake)
    check("SHENC v2 encrypt/decrypt (encrypt.sh format)", t_shenc)
    check("Path safety + offer validation", t_paths)
    check("Optional module loader", t_modules)
    if failures:
        out("SELF-TEST FAILED: %d check(s) failed: %s" % (len(failures), ", ".join(failures)))
        return False
    out("All self-tests passed.")
    return True


# ===========================================================================
# Terminal UI (works alongside the browser GUI or with --no-gui)
# ===========================================================================
CLI_HELP = """Commands (type them at the sm> prompt):
  help | ?                     show this help
  status                       device, addresses, GUI URL, modules, active chat
  features | modules           optional module / feature availability
  peers                        list peers (fingerprint, online, unread, verified)
  targets                      list saved peer addresses / dialers
  connect <address>            add and dial a peer address (tcp://, https://, ...)
  target enable|disable|remove <address>
  disconnect <peer>            close the current connection to a peer
  use <peer> | chat <peer>     select the active chat (name, fingerprint or prefix)
  rename <newname>             rename this device
  send <text>                  send text to the active chat
  send @<peer> <text>          send text to a specific peer
  files <path> [path...]       send files/folders to the active chat
  files @<peer> <path> [...]   send files/folders to a specific peer
  voice <audio-file>           send an audio file as a voice message
  record [seconds]             record and send a voice message using mic.py
  transcribe <message-id>      dictation for a received/sent voice message
  history [peer] [limit]       show recent messages (default active peer, 30)
  pending | offers             list pending incoming offers
  accept <bid>                 accept an incoming file/folder offer (asks twice)
  decline <bid>                decline an incoming offer
  cancel <bid>                 cancel an active transfer (incoming or outgoing)
  transfers                    show active transfers and progress
  safety [peer]                show safety number / verification state
  verify <peer> | unverify <peer>
  block <peer> | unblock <peer>
  call [audio|video] [peer]    invite a peer to an E2E-signalled WebRTC call
  answer                       accept an incoming call
  decline-call | hangup        decline an incoming call / end the active call
  callstatus                   show current call state
  quit | exit                  stop SafeMessenger

Tips: '@peer' works with any peer name/fingerprint/prefix. Relative paths are
resolved from the current directory. Ctrl+C interrupts the prompt / exits.
"""


def _cli_time(ts):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except Exception:
        return "?"


def _cli_split_paths(text):
    try:
        parts = shlex.split(text or "", posix=(not IS_WINDOWS))
    except ValueError as e:
        raise ValueError("bad quoting: %s" % e)
    out = []
    for p in parts:
        if len(p) >= 2 and p[0] == p[-1] and p[0] in ("'", '"'):
            p = p[1:-1]
        if p:
            out.append(os.path.expanduser(p))
    return out


def _cli_progress_line(t):
    total = int(t.get("total_size") or 0)
    done = int(t.get("done_bytes") or 0)
    if total > 0:
        pct = max(0.0, min(100.0, done * 100.0 / total))
        pcts = "%5.1f%%" % pct
        size_s = "%s / %s" % (human(done), human(total))
    else:
        pcts = "  -  "
        size_s = "%s" % human(max(done, total))
    extra = []
    if t.get("files_total"):
        extra.append("%d/%d files" % (int(t.get("files_done") or 0), int(t.get("files_total") or 0)))
    if t.get("dirs_total"):
        extra.append("%d dirs" % int(t.get("dirs_total") or 0))
    if t.get("rate"):
        extra.append("%s/s" % human(t.get("rate")))
    if t.get("eta") is not None:
        try:
            extra.append("eta %s" % fmt_eta(t.get("eta")))
        except Exception:
            pass
    if t.get("saved_to"):
        extra.append("saved to %s" % t.get("saved_to"))
    if t.get("error"):
        extra.append("error: %s" % t.get("error"))
    return "%-12s %-3s %-6s %-16s %s %s  %s%s" % (
        t.get("bid", "")[:8], "in" if t.get("dir") == "in" else "out",
        t.get("kind", "?"), (t.get("name") or "")[:16], pcts, size_s,
        " | ".join(extra), ("  peer=" + str(t.get("peer_name") or "")) if t.get("peer_name") else "")


class Cli(object):
    def __init__(self, app):
        self.app = app
        self.active = None
        self._stop = False

    # --- helpers -----------------------------------------------------------
    def say(self, text=""):
        say(text)

    def peer(self, ref=None, required=True):
        if ref:
            return self.app.resolve_peer(ref)
        if self.active:
            p = self.app.store.get_peer(self.active)
            if p:
                return p
            self.active = None
        if required:
            raise ValueError("no active chat — use 'use <peer>' first (see 'peers')")
        return None

    def _split_peer_rest(self, rest, need_rest=True):
        rest = (rest or "").strip()
        if rest.startswith("@"):
            tok, _, tail = rest.partition(" ")
            if len(tok) < 2:
                raise ValueError("missing peer after '@'")
            p = self.app.resolve_peer(tok[1:])
            tail = tail.strip()
            if need_rest and not tail:
                raise ValueError("missing argument after @%s" % tok[1:])
            return p, tail
        p = self.peer(required=True)
        if need_rest and not rest:
            raise ValueError("missing text/path argument")
        return p, rest

    def _ask(self, prompt):
        try:
            return input(prompt)
        except EOFError:
            return ""

    def _resolve_offer(self, bid):
        bid = (bid or "").strip().split()[0] if (bid or "").strip() else ""
        if not bid:
            raise ValueError("missing batch id (see 'pending')")
        meta = self.app.store.load_transfer(bid) if len(bid) >= 8 else None
        if meta is None:
            meta = self.app._decide_bid(bid)
        if meta.get("dir") != "in" or meta.get("status") != "offer":
            raise ValueError("offer is no longer pending")
        return meta

    def _show_offer(self, meta):
        peer = self.app.store.get_peer(meta.get("fp"))
        pname = peer["name"] if peer else (meta.get("fp") or "")[:8]
        entries = meta.get("entries") or []
        files = [e for e in entries if e.get("type") == "file"]
        dirs = [e for e in entries if e.get("type") == "dir"]
        self.say("Incoming %s offer from %s" % (meta.get("kind"), pname))
        self.say("  batch : %s" % meta.get("bid"))
        self.say("  name  : %s%s" % (meta.get("name"), ("  (%s)" % meta.get("note")) if meta.get("note") else ""))
        self.say("  size  : %s in %d file(s), %d folder(s)" % (
            human(meta.get("total_size") or 0), len(files), len(dirs)))
        for e in entries[:12]:
            self.say("    %s %-50s %s" % ("DIR " if e.get("type") == "dir" else "FILE",
                                          (e.get("rel") or "")[:50],
                                          "" if e.get("type") == "dir" else human(e.get("size") or 0)))
        if len(entries) > 12:
            self.say("    ... and %d more entries" % (len(entries) - 12))

    def _fmt_msg(self, m):
        ts = _cli_time(m.get("ts"))
        d = "->" if m.get("dir") == "out" else "<-"
        kind = m.get("kind", "?")
        status = m.get("status", "")
        meta = m.get("meta") or {}
        if kind == "text":
            body = (m.get("text") or "").replace("\r", "").replace("\n", " / ")
        elif kind == "voice":
            dur = float(meta.get("duration") or 0)
            tr = meta.get("transcript")
            body = "[voice %.1fs] %s%s" % (dur, meta.get("name") or "voice",
                                            (" — text: " + tr) if tr else "")
        elif kind in ("file", "folder"):
            tr = m.get("transfer") or {}
            extra = []
            if meta.get("name"):
                extra.append(str(meta["name"]))
            if meta.get("files") is not None:
                extra.append("%s file(s)" % meta.get("files"))
            if meta.get("size"):
                extra.append(human(meta.get("size")))
            if meta.get("note"):
                extra.append("note: %s" % meta.get("note"))
            if meta.get("saved_to"):
                extra.append("saved: %s" % meta.get("saved_to"))
            if meta.get("error"):
                extra.append("error: %s" % meta.get("error"))
            if tr and tr.get("status"):
                extra.append("transfer=" + str(tr.get("status")))
            body = "[%s] %s" % (kind, meta.get("name") or "")
            if extra:
                body += " (" + ", ".join(str(x) for x in extra) + ")"
        else:
            body = "[%s]" % kind
        return "%s %s %-6s %-10s %s  (%s)" % (ts, d, kind, status, body, m.get("id", ""))

    # --- display -----------------------------------------------------------
    def show_help(self):
        self.say(CLI_HELP)

    def show_status(self):
        app = self.app
        port = app.listen_port or app.args.port
        self.say("Device : %s  (%s)" % (app.identity.name, app.identity.fp))
        self.say("Listen : %s:%d   GUI: %s" % ("0.0.0.0", port, app.gui_entry_url() if app.gui_enabled else "disabled"))
        self.say("Home   : %s" % app.home)
        self.say("Saved  : %s" % app.download_dir)
        p = self.peer(required=False)
        self.say("Chat   : %s" % ("%s (%s)" % (p["name"], p["fp"][:8]) if p else "none — use 'use <peer>'"))
        mods = app.features_public()["modules"]
        self.say("Modules: " + ", ".join("%s=%s" % (k, mods[k]["status"]) for k in ("dictation", "mic", "camera", "calls")))
        try:
            peers = app.peers_public()
            online = sum(1 for x in peers if x.get("online"))
            self.say("Peers  : %d known, %d online, %d active transfer(s)" % (
                len(peers), online, len(app.cli_transfers())))
        except Exception as e:
            self.say("Peers  : (error: %s)" % e)
        targets = app.self_gui_urls()
        if len(targets) > 1:
            self.say("GUI URLs (keep the token private; open on this device):")
            for u in targets:
                self.say("  " + u)

    def show_features(self):
        app = self.app
        f = app.features_public()
        for key in ("dictation", "mic", "camera", "calls"):
            m = f["modules"][key]
            self.say("%-9s loaded=%-5s available=%-5s status=%-11s backend=%s%s" % (
                key, m["loaded"], m["available"], m["status"], m.get("backend") or "-",
                ("  (" + m["reason"] + ")") if m.get("reason") else ""))
            if m.get("path"):
                self.say("          path: %s" % m["path"])
        self.say("voice messages: enabled (max %s, auto-accepted)" % human(f.get("voice_max_bytes") or MAX_VOICE_BYTES))
        self.say("calls: %s" % ("ready — E2E signalling + WebRTC media in the browser GUI"
                                if f.get("calls_available") else "unavailable — see calls status above"))
        self.say("GUI: %s" % ("enabled — " + app.gui_entry_url() if app.gui_enabled else "disabled (--no-gui)"))

    def show_peers(self):
        peers = self.app.peers_public()
        if not peers:
            self.say("No peers yet. Share your address and add theirs with: connect <address>")
            return
        for p in peers:
            flags = []
            if p.get("online"):
                flags.append("online")
            if p.get("verified"):
                flags.append("verified")
            if p.get("blocked"):
                flags.append("BLOCKED")
            if p.get("alert"):
                flags.append("ALERT: " + str(p.get("alert")))
            name = p.get("name") or "?"
            self.say("%-20s %s  unread=%d  [%s]%s" % (
                name[:20], p["fp"], int(p.get("unread") or 0), ", ".join(flags) or "offline",
                ("  fp=" + p["fp"]) if name != p["fp"] else ""))
            addrs = p.get("addresses") or []
            if addrs:
                self.say("    addresses: " + ", ".join(addrs))

    def show_targets(self):
        rows = self.app.addresses_public()
        if not rows:
            self.say("No saved targets. Use: connect <address>")
            return
        for r in rows:
            state = []
            if r.get("enabled"):
                state.append("enabled")
            else:
                state.append("disabled")
            if r.get("online"):
                state.append("ONLINE")
            if r.get("dialing"):
                state.append("dialing")
            if r.get("auto"):
                state.append("auto")
            if r.get("last_error"):
                state.append("last error: " + str(r["last_error"]))
            self.say("%-36s fp=%s  [%s]" % (r["target"], (r.get("fp") or "-")[:12], ", ".join(state)))

    def show_transfers(self, pending_only=False):
        if pending_only:
            offers = self.app.cli_pending_offers()
            if not offers:
                self.say("No pending incoming offers.")
                return
            for t in offers:
                self.say(_cli_progress_line(t))
            self.say("Use 'accept <bid>' (double confirmation) or 'decline <bid>'.")
            return
        rows = self.app.cli_transfers()
        if not rows:
            self.say("No active transfers.")
            return
        for t in rows:
            self.say(_cli_progress_line(t))

    # --- commands ----------------------------------------------------------
    def cmd_accept(self, rest):
        meta = self._resolve_offer(rest)
        self._show_offer(meta)
        kind = meta.get("kind")
        if kind in ("file", "folder"):
            what = "folder" if kind == "folder" else "file"
            a1 = self._ask("Accept this %s from %s? [y/N] " % (
                what, (self.app.store.get_peer(meta.get("fp")) or {}).get("name", "peer"))).strip().lower()
            if a1 not in ("y", "yes"):
                self.say("Not accepted.")
                return
            a2 = self._ask("Double-check: type YES to confirm saving it to %s: " % self.app.download_dir).strip()
            if a2.lower() != "yes":
                self.say("Not accepted (confirmation did not match).")
                return
        self.app.decide_offer(meta["bid"], True)
        self.say("Accepted %r — receiving into %s" % (meta.get("name"), self.app.download_dir))

    def cmd_decline(self, rest):
        meta = self._resolve_offer(rest)
        self.app.decide_offer(meta["bid"], False)
        self.say("Declined %r." % meta.get("name"))

    def cmd_call(self, rest):
        toks = shlex.split(rest or "") if rest else []
        video = False
        if toks and toks[0].lower() in ("audio", "video"):
            video = toks[0].lower() == "video"
            toks = toks[1:]
        ref = " ".join(toks).strip() if toks else None
        p = self.peer(ref, required=True)
        c = self.app.start_call(p["fp"], video=video)
        self.say("Calling %s (%s)… ringing. Media runs in the browser GUI; use 'answer'/'decline-call'/'hangup' here as needed." % (
            p["name"], "video" if c.get("video") else "audio"))

    def cmd_call_simple(self, action):
        with self.app.call_lock:
            st = dict(self.app.call_state) if self.app.call_state else None
        if not st:
            if action == "decline":
                raise ValueError("no incoming call to decline")
            if action == "accept":
                raise ValueError("no incoming call to answer")
            raise ValueError("no active call")
        p = self.app.resolve_peer(st["peer"])
        if action == "accept":
            if st["direction"] != "in" or st["state"] != "ringing":
                raise ValueError("no incoming ringing call to answer")
            self.app.call_action(p["fp"], "accept", call_id=st["call_id"])
            self.say("Call with %s accepted — join the media in the browser GUI." % p["name"])
        elif action == "decline":
            if st["direction"] != "in" or st["state"] != "ringing":
                raise ValueError("the current call is not an incoming ringing call")
            self.app.call_action(p["fp"], "decline", call_id=st["call_id"])
            self.say("Call declined.")
        else:
            self.app.call_action(p["fp"], "hangup", call_id=st["call_id"])
            self.say("Call ended.")

    def cmd_record(self, rest):
        p = self.peer(required=True)
        secs = None
        if rest.strip():
            try:
                secs = float(rest.strip().split()[0])
            except ValueError:
                raise ValueError("usage: record [seconds]")
            if secs <= 0 or secs > 900:
                raise ValueError("seconds must be between 0 and 900")
        m = self.app.modules.get("mic") or {}
        if not m.get("loaded") or not m.get("available") or m.get("module") is None:
            raise RuntimeError("microphone recorder unavailable: %s" % (
                m.get("reason") or "optional mic.py module is not loaded/available"))
        mod = m["module"]
        fn = getattr(mod, "record", None)
        if not callable(fn):
            raise RuntimeError("mic.py has no record(path, duration) function")
        tmp = os.path.join(self.app.staging_dir, "rec-%s.wav" % os.urandom(6).hex())
        try:
            if secs is not None:
                self.say("Recording %.1f s for %s…" % (secs, p["name"]))
            else:
                self.say("Recording for %s — press Enter (in the terminal running the recorder) to stop…" % p["name"])
            t0 = time.time()
            res = fn(tmp, secs)
            dur = time.time() - t0
            if isinstance(res, dict):
                tmp = res.get("path") or tmp
                if res.get("duration"):
                    dur = float(res["duration"])
                if res.get("error"):
                    raise RuntimeError(str(res["error"]))
            if not os.path.isfile(lp(tmp)):
                raise RuntimeError("recording failed: no audio file was produced")
            msg = self.app.begin_voice_message(p["fp"], tmp, display_name="voice-%s.wav" % time.strftime("%Y%m%d-%H%M%S"),
                                               mime="audio/wav", duration=dur)
            self.say("Voice message queued/sent to %s." % p["name"])
            return msg
        finally:
            try:
                if os.path.isfile(lp(tmp)):
                    os.remove(lp(tmp))
            except Exception:
                pass

    def show_history(self, rest):
        toks = rest.split() if rest else []
        p = self.peer(required=False)
        limit = 30
        if toks:
            if toks[0].isdigit():
                limit = int(toks[0])
            else:
                p = self.app.resolve_peer(toks[0])
                if len(toks) > 1 and toks[1].isdigit():
                    limit = int(toks[1])
        if not p:
            raise ValueError("no active chat — use 'use <peer>' or 'history <peer> [limit]'")
        limit = max(1, min(limit, 500))
        msgs = self.app.history(p["fp"], limit=limit)
        if not msgs:
            self.say("No messages with %s yet." % p["name"])
            return
        for m in msgs:
            self.say(self._fmt_msg(m))

    def dispatch(self, line):
        raw = (line or "").strip()
        if not raw:
            return
        head = raw.split(None, 1)
        cmd = head[0].lower()
        rest = head[1].strip() if len(head) > 1 else ""
        app = self.app

        if cmd in ("help", "?", "commands"):
            self.show_help()
        elif cmd in ("quit", "exit", "q"):
            self._stop = True
        elif cmd == "status":
            self.show_status()
        elif cmd in ("features", "modules"):
            self.show_features()
        elif cmd == "peers":
            self.show_peers()
        elif cmd == "targets":
            self.show_targets()
        elif cmd in ("connect", "add"):
            if not rest:
                raise ValueError("usage: connect <address>")
            app.add_target(rest, enabled=True, persist=True)
            self.say("Target saved and dialing: %s" % rest)
        elif cmd == "disconnect":
            if not rest:
                raise ValueError("usage: disconnect <peer>")
            p = app.resolve_peer(rest)
            app.disconnect_peer(p["fp"])
            self.say("Disconnected from %s." % p["name"])
        elif cmd == "target":
            toks = rest.split(None, 1)
            if len(toks) < 2 or toks[0].lower() not in ("enable", "disable", "remove", "rm"):
                raise ValueError("usage: target enable|disable|remove <address>")
            act, target = toks[0].lower(), toks[1].strip()
            if act == "enable":
                app.set_target_enabled(target, True)
            elif act == "disable":
                app.set_target_enabled(target, False)
            else:
                app.remove_target(target)
            self.say("Target %s: %s" % (act, target))
        elif cmd in ("use", "chat"):
            if not rest:
                raise ValueError("usage: use <peer>")
            p = app.resolve_peer(rest)
            self.active = p["fp"]
            self.say("Active chat: %s (%s)%s" % (
                p["name"], p["fp"][:8], "  [offline]" if not any(x["fp"] == p["fp"] and x["online"] for x in app.peers_public()) else ""))
        elif cmd in ("me", "whoami"):
            self.say("%s  fp=%s  port=%s" % (app.identity.name, app.identity.fp, app.listen_port or app.args.port))
        elif cmd == "rename":
            if not rest:
                raise ValueError("usage: rename <new name>")
            app.identity.set_name(rest)
            app.publish("self", {"name": app.identity.name, "fp": app.identity.fp})
            self.say("Renamed to %s." % app.identity.name)
        elif cmd in ("send", "msg", "text", "say"):
            p, text = self._split_peer_rest(rest, need_rest=True)
            msg = app.send_text(p["fp"], text)
            self.say("Message to %s: %s" % (p["name"], msg.get("status", "queued")))
        elif cmd in ("files", "file", "folder", "upload", "sendfile"):
            p, tail = self._split_peer_rest(rest, need_rest=True)
            paths = _cli_split_paths(tail)
            if not paths:
                raise ValueError("usage: files <path> [path...]")
            msgs = app.begin_outgoing_paths(p["fp"], paths)
            for m in msgs:
                meta = m.get("meta") or {}
                self.say("Offered %s %r (%s, %s file(s)) to %s [%s]" % (
                    m.get("kind"), meta.get("name"), human(meta.get("size") or 0),
                    meta.get("files", 0), p["name"], m.get("status")))
        elif cmd == "voice":
            p, tail = self._split_peer_rest(rest, need_rest=True)
            path = _cli_split_paths(tail)
            if not path:
                raise ValueError("usage: voice <audio-file>")
            msg = app.begin_voice_message(p["fp"], path[0])
            self.say("Voice message queued/sent to %s." % p["name"])
        elif cmd == "record":
            self.cmd_record(rest)
        elif cmd in ("transcribe", "dictation"):
            if not rest:
                raise ValueError("usage: transcribe <message-id>")
            msg = app.transcribe_message(rest.split()[0])
            tr = (msg.get("meta") or {}).get("transcript") or ""
            self.say("Transcript (%s): %s" % ((msg.get("meta") or {}).get("transcript_backend") or "dictation", tr))
        elif cmd in ("pending", "offers"):
            self.show_transfers(pending_only=True)
        elif cmd == "accept":
            self.cmd_accept(rest)
        elif cmd == "decline":
            self.cmd_decline(rest)
        elif cmd == "cancel":
            if not rest:
                raise ValueError("usage: cancel <bid>")
            meta = app.cancel_transfer(rest.split()[0])
            self.say("Cancelled %r." % (meta or {}).get("name"))
        elif cmd == "transfers":
            self.show_transfers()
        elif cmd == "history":
            self.show_history(rest)
        elif cmd == "safety":
            p = self.peer(rest.split()[0] if rest else None, required=True)
            num, digest = compute_safety_number(app.identity.bundle, p["bundle"])
            self.say("Peer    : %s  fp=%s" % (p["name"], p["fp"]))
            self.say("Verified: %s%s" % ("yes" if p.get("verified") else "no",
                                          ("  ALERT: " + p["alert"]) if p.get("alert") else ""))
            self.say("Safety number (compare both devices):")
            for line in num.split("\n"):
                self.say("  " + line)
            self.say("  digest: " + digest[:64])
        elif cmd in ("verify", "unverify", "block", "unblock"):
            if not rest:
                raise ValueError("usage: %s <peer>" % cmd)
            p = app.resolve_peer(rest)
            action = {"verify": "verify", "unverify": "unverify", "block": "block", "unblock": "unblock"}[cmd]
            app._api_peer_action({"peer": p["fp"], "action": action})
            self.say("%s: %s" % (cmd, p["name"]))
        elif cmd == "call":
            self.cmd_call(rest)
        elif cmd == "answer":
            self.cmd_call_simple("accept")
        elif cmd in ("decline-call", "declinecall", "reject"):
            self.cmd_call_simple("decline")
        elif cmd == "hangup":
            self.cmd_call_simple("hangup")
        elif cmd in ("callstatus", "call-status"):
            c = app.call_public()
            if not c:
                self.say("No active call.")
            else:
                self.say("Call %s with %s (%s, %s, %s)" % (
                    c["call_id"], c["peer_name"], c["direction"], "video" if c["video"] else "audio", c["state"]))
        else:
            self.say("Unknown command %r — type 'help' for the command list." % cmd)

    def run(self):
        self.say("SafeMessenger CLI ready. Type 'help' for commands.")
        while self.app.running and not self._stop:
            try:
                line = input("\nsm> ")
            except EOFError:
                self.say("")
                break
            except KeyboardInterrupt:
                self.say("")
                break
            try:
                self.dispatch(line)
            except KeyboardInterrupt:
                self.say("\n(cancelled)")
            except Exception as e:
                self.say("error: %s" % (str(e) or e.__class__.__name__))


# ===========================================================================
# CLI helpers: SHENC in-place encrypt/decrypt, dictation diagnostics
# ===========================================================================
def _running_script_path():
    try:
        return os.path.abspath(__file__)
    except Exception:
        try:
            return os.path.abspath(sys.argv[0])
        except Exception:
            return ""


def _shenc_collect_files(paths):
    files = []
    skipped = []
    errors = []
    self_path = _running_script_path()
    for raw in paths:
        p = os.path.abspath(os.path.expanduser(str(raw)))
        if not os.path.exists(lp(p)):
            errors.append("%s: not found" % raw)
            continue
        if os.path.islink(lp(p)):
            skipped.append("%s: symlink (not followed)" % raw)
            continue
        if os.path.isfile(lp(p)):
            if p == self_path:
                skipped.append("%s: running script (never encrypted)" % raw)
                continue
            files.append(p)
            continue
        if os.path.isdir(lp(p)):
            stack = [p]
            while stack:
                d = stack.pop()
                try:
                    entries = list(os.scandir(lp(d)))
                except OSError as e:
                    errors.append("%s: %s" % (d, e))
                    continue
                entries.sort(key=lambda de: de.name)
                for de in entries:
                    fp = os.path.abspath(de.path)
                    try:
                        if de.is_symlink():
                            skipped.append("%s: symlink (not followed)" % fp)
                        elif de.is_dir(follow_symlinks=False):
                            stack.append(fp)
                        elif de.is_file(follow_symlinks=False):
                            if fp == self_path:
                                skipped.append("%s: running script (never encrypted)" % fp)
                            else:
                                files.append(fp)
                    except OSError as e:
                        errors.append("%s: %s" % (fp, e))
            continue
        errors.append("%s: not a regular file or folder" % raw)
    return files, skipped, errors


def shenc_cli(args):
    mode = "encrypt" if args.encrypt else "decrypt"
    paths = list(args.encrypt or args.decrypt or [])
    self_path = _running_script_path()
    for raw in paths:
        try:
            ap = os.path.realpath(os.path.abspath(os.path.expanduser(str(raw))))
            if os.path.isfile(lp(ap)) and ap == os.path.realpath(self_path) and mode == "encrypt":
                say("Refusing: %s is the running safe-mesenger.py script itself." % raw)
                return 2
        except Exception:
            pass
    env_name = getattr(args, "password_env", None) or "SAFE_MESSENGER_PASSWORD"
    pw = os.environ.get(env_name, "")
    if not pw and getattr(args, "password_stdin", False):
        try:
            pw = sys.stdin.readline().rstrip("\r\n")
        except Exception:
            pw = ""
    if not pw:
        if not sys.stdin.isatty():
            say("Error: password required. Set the %s environment variable or pass --password-stdin." % env_name)
            return 2
        try:
            pw = getpass.getpass("Password: ")
            if mode == "encrypt":
                pw2 = getpass.getpass("Repeat password: ")
                if pw != pw2:
                    say("Error: passwords do not match. Nothing was changed.")
                    return 2
        except (EOFError, KeyboardInterrupt):
            say("\nCancelled.")
            return 130
    if not pw:
        say("Error: password cannot be empty.")
        return 2
    if mode == "encrypt":
        try:
            _shenc_stream_params(pw, int(args.shenc_iterations))
        except Exception as e:
            say("Error: %s" % e)
            return 2
    files, skipped, errors = _shenc_collect_files(paths)
    for s in skipped:
        say("skip: " + s)
    for e in errors:
        say("error: " + e)
    if not files:
        say("No files to %s." % mode)
        return 1 if errors else 0
    if mode == "encrypt":
        say("Encrypting %d file(s) in place (SHENC v2, AES-256-CBC + HMAC-SHA256, %d iterations)." % (
            len(files), int(args.shenc_iterations)))
        say("WARNING: in-place encryption; there is no backup copy. Keep your password safe.")
    else:
        say("Decrypting %d file(s) in place (SHENC v2)." % len(files))
    try:
        max_workers = max(1, min(int(getattr(args, "jobs", None) or 3), 8, len(files), os.cpu_count() or 1))
    except Exception:
        max_workers = 1
    abort = threading.Event()
    counts = {}
    failures = 0

    def work(path):
        if abort.is_set():
            return path, "aborted", ""
        try:
            st = _shenc_process_file(path, mode, pw, int(args.shenc_iterations))
            return path, st, ""
        except ShencBadPassword as e:
            abort.set()
            return path, "badpw", str(e)
        except Exception as e:
            return path, "failed", "%s: %s" % (e.__class__.__name__, e)

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="shenc")
    try:
        futs = [pool.submit(work, p) for p in files]
        for fut in concurrent.futures.as_completed(futs):
            path, st, err = fut.result()
            counts[st] = counts.get(st, 0) + 1
            if st == "ok":
                say("  ok       %s" % path)
            elif st in ("already", "notenc", "skipped-symlink", "skipped-special",
                        "skipped-hardlink", "aborted"):
                pass
            else:
                failures += 1
                say("  %-8s %s%s" % (st, path, (" — " + err) if err else ""))
                if st == "badpw":
                    say("Wrong password — no files were changed by this run after the failure.")
    except KeyboardInterrupt:
        abort.set()
        say("\nInterrupted; finishing current files…")
        failures += 1
    finally:
        pool.shutdown(wait=True)
    summary = ["%s=%d" % (k, counts[k]) for k in sorted(counts)]
    say("Summary: " + (", ".join(summary) if summary else "nothing done"))
    if failures:
        return 1
    return 0


def setup_dictation_diagnostics(args):
    class _Stub(object):
        pass
    stub = _Stub()
    stub.args = args
    stub.home = os.path.abspath(os.path.expanduser(
        args.home or os.environ.get("SAFE_MESSENGER_HOME") or os.path.join(SCRIPT_DIR, ".safe-menger")))
    mods = load_optional_modules(stub)
    say("Optional modules searched in: " + ", ".join(_optional_module_dirs(stub)))
    for key in ("dictation", "mic", "camera", "calls"):
        m = mods[key]
        say("%-9s status=%-11s loaded=%-5s available=%-5s backend=%s" % (
            key, m["status"], m["loaded"], m["available"], m.get("backend") or "-"))
        if m.get("path"):
            say("          path: %s" % m["path"])
        if m.get("reason"):
            say("          reason: %s" % m["reason"])
    if mods["dictation"].get("loaded") and callable(getattr(mods["dictation"].get("module"), "setup_instructions", None)):
        try:
            say("")
            say(mods["dictation"]["module"].setup_instructions())
        except Exception:
            pass
    say("")
    say("Dictation setup hints (pick one; offline-local backends):")
    say("  * pip install faster-whisper      (recommended; CTranslate2 Whisper, CPU/GPU)")
    say("  * pip install openai-whisper      (reference Whisper implementation)")
    say("  * pip install vosk                (set VOSK_MODEL_PATH to a downloaded model folder)")
    say("  * or install the 'whisper' CLI (openai-whisper) and keep it on PATH")
    say("  * set WHISPER_MODEL=tiny|base|small|medium|large (default: base)")
    say("  * or drop your own dictation.py exposing transcribe(path) -> dict/str")
    say("    next to safe-mesenger.py (or in SAFE_MESSENGER_MODULES / --modules-dir).")
    return 0


# ===========================================================================
# Argument parser and startup
# ===========================================================================
def _env_int(name, default):
    try:
        val = os.environ.get(name)
        return int(val) if val not in (None, "") else default
    except Exception:
        return default


def _env_float(name, default):
    try:
        val = os.environ.get(name)
        return float(val) if val not in (None, "") else default
    except Exception:
        return default


def build_parser():
    epilog = """CLI shell (--cli): type 'help' inside the app for the complete list.
  Core: status, features, peers, targets, connect <address>, disconnect <peer>,
        use <peer>, rename <name>, safety [peer], verify/unverify <peer>,
        block/unblock <peer>, quit.
  Messages: send <text>, send @<peer> <text>, voice <audio-file>,
        record [seconds], transcribe <message-id>, history [peer] [limit].
  Files: files <path...>, files @<peer> <path...>, pending, accept <bid>
        (asks twice), decline <bid>, cancel <bid>, transfers.
  Calls: call [audio|video] [peer], answer, decline-call, hangup, callstatus.

Optional companion modules (same folder as safe-mesenger.py, or a directory in
SAFE_MESSENGER_MODULES / --modules-dir):
  dictation.py (or dictaion.py), mic.py, camera.py, audio_or_video_calls.py.
Missing or broken modules never stop the app; see 'features' or --setup-dictation.
"""
    p = argparse.ArgumentParser(
        prog="safe-mesenger.py",
        description="SafeMessenger — end-to-end encrypted messaging, voice messages, "
                    "audio/video calls and resumable file/folder sharing with a CLI "
                    "and a local browser GUI.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version="%(prog)s " + APP_VERSION)
    p.add_argument("--port", type=int, default=_env_int("SAFE_MESSENGER_PORT", DEFAULT_PORT),
                   help="listen port (default: %(default)s; all transports + GUI share it)")
    p.add_argument("--home", metavar="DIR", default=None,
                   help="data home (identity, encrypted DB, partials, TLS cert); "
                        "default: $SAFE_MESSENGER_HOME or .safe-menger next to the script")
    p.add_argument("--dir", metavar="DIR", default=None,
                   help="download/save folder (default: <home>/downloads)")
    p.add_argument("--name", metavar="NAME", default=None,
                   help="device display name (stored in the identity)")
    p.add_argument("--peer", metavar="ADDRESS", action="append", default=[],
                   help="peer address to dial (repeatable): host:port, tcp://, tls://, "
                        "http://, https://, ws://, wss://")
    p.add_argument("--grace", type=float, default=_env_float("SAFE_MESSENGER_GRACE", DEFAULT_GRACE),
                   metavar="SECONDS", help="reconnect grace before pausing transfers "
                                           "(default: %(default)s = 5 minutes)")
    p.add_argument("--jobs", type=int, default=_env_int("SAFE_MESSENGER_JOBS", DEFAULT_STREAMS),
                   metavar="N", help="parallel streams per transfer (default: %(default)s)")
    p.add_argument("--cli", action="store_true",
                   help="interactive terminal UI (does not auto-open a browser; the GUI "
                        "server still runs unless --no-gui is also given)")
    p.add_argument("--no-open", "--no-browser", dest="no_open", action="store_true",
                   help="do not open the browser automatically")
    p.add_argument("--no-gui", action="store_true",
                   help="disable the browser GUI/API server (implies --cli)")
    p.add_argument("--strict-port", action="store_true",
                   help="fail instead of trying port+1..port+24 when the port is busy")
    p.add_argument("--verbose", action="store_true", help="verbose diagnostic logging")
    p.add_argument("--modules-dir", metavar="DIR", action="append", default=[],
                   help="extra directory to search for optional modules (repeatable)")
    p.add_argument("--self-test", action="store_true",
                   help="run crypto/handshake/SHENC/path/module self-tests and exit")
    p.add_argument("--setup-dictation", action="store_true",
                   help="show optional dictation/mic/camera/calls module status and setup hints")
    p.add_argument("--encrypt", nargs="+", metavar="PATH", default=None,
                   help="in-place SHENC v2 encryption of file(s)/folder(s) (encrypt.sh compatible), then exit")
    p.add_argument("--decrypt", nargs="+", metavar="PATH", default=None,
                   help="in-place SHENC v2 decryption of file(s)/folder(s) (encrypt.sh compatible), then exit")
    p.add_argument("--password-env", metavar="VAR", default="SAFE_MESSENGER_PASSWORD",
                   help="environment variable holding the SHENC password (default: %(default)s)")
    p.add_argument("--password-stdin", action="store_true",
                   help="read the SHENC password from the first line of stdin")
    p.add_argument("--shenc-iterations", type=int, default=2000000, metavar="N",
                   help="PBKDF2 iterations for --encrypt (default: %(default)s; "
                        "2000000 = SHENC002/SHA-512, other values = SHENC003/SHA-256)")
    return p


def _print_startup(app, args):
    port = app.listen_port or args.port
    say("=" * 70)
    say(" %s %s — private encrypted messenger & file sharing" % (APP_NAME, APP_VERSION))
    say("=" * 70)
    say(" This device : %s" % app.identity.name)
    say(" Fingerprint : %s" % app.identity.fp)
    say(" Listening   : port %d  (auto-detects TCP, TLS, HTTP, HTTPS, WebSocket, long-poll, GUI)" % port)
    targets = []
    for ip in app.local_ips():
        host = "[%s]" % ip if ":" in ip else ip
        targets.append("%s:%d" % (host, port))
    if targets:
        say(" Peer address: " + "  or  ".join(targets[:4]))
        say("               (or share tcp://host:port / https://host:port / http://host:port)")
    else:
        say(" Peer address: <this device's IP>:%d" % port)
    if app.gui_enabled:
        say(" Browser GUI : %s" % app.gui_entry_url())
        extra = [u for u in app.self_gui_urls() if not u.startswith("http://127.0.0.1:")]
        if extra:
            say(" LAN GUI URL : %s" % extra[0])
            say("               (the GUI token is private to you; give peers only the peer address)")
    else:
        say(" Browser GUI : disabled (--no-gui)")
    say(" Downloads   : %s" % app.download_dir)
    mods = app.features_public()["modules"]
    say(" Modules     : " + ", ".join("%s=%s" % (k, mods[k]["status"])
                                      for k in ("dictation", "mic", "camera", "calls")))
    for key in ("dictation", "mic", "camera", "calls"):
        if mods[key]["status"] not in ("ready", "missing"):
            say("   %s: %s" % (key, mods[key]["reason"]))
    if args.cli:
        say(" Terminal UI : ready — type 'help' for commands (Ctrl+C quits)")
    else:
        say(" Browser GUI opens automatically; press Ctrl+C here to stop.")
    say("=" * 70)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.encrypt and args.decrypt:
        parser.error("use either --encrypt or --decrypt, not both")
    if args.encrypt or args.decrypt:
        return shenc_cli(args)
    if args.self_test:
        return 0 if run_self_test() else 1
    if args.setup_dictation:
        return setup_dictation_diagnostics(args)

    if not (0 <= int(args.port) <= 65535):
        parser.error("--port must be between 0 and 65535")
    if args.jobs is None:
        args.jobs = DEFAULT_STREAMS
    args.jobs = max(1, min(int(args.jobs), 64))
    if args.grace is None:
        args.grace = DEFAULT_GRACE
    if float(args.grace) < 0:
        parser.error("--grace cannot be negative")
    if args.no_gui and not args.cli:
        args.cli = True
    if not hasattr(args, "modules_dir") or args.modules_dir is None:
        args.modules_dir = []

    try:
        app = App(args)
    except Exception as e:
        say("Error: could not initialize SafeMessenger: %s" % (e,))
        if args.verbose:
            say(traceback.format_exc())
        return 1
    try:
        app.start()
    except Exception as e:
        say("Error: could not start listener: %s" % (e,))
        if args.verbose:
            say(traceback.format_exc())
        try:
            app.stop()
        except Exception:
            pass
        return 1
    _print_startup(app, args)

    if app.gui_enabled and not args.no_open and not args.cli:
        def _open_browser():
            try:
                webbrowser.open(app.gui_entry_url(), new=2)
            except Exception:
                pass
        threading.Thread(target=_open_browser, name="sm-open-browser", daemon=True).start()

    try:
        if args.cli:
            Cli(app).run()
        else:
            while app.running:
                app.shutdown_event.wait(0.5)
    except KeyboardInterrupt:
        say("\nStopping SafeMessenger…")
    finally:
        try:
            app.stop()
        except Exception:
            pass
        if args.cli or args.verbose:
            say("Bye.")
    return 0

# Embedded browser GUI (zlib+base64; edit .research/gui_*.html then rebuild)
_GUI_HTML_B64 = (
    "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"
    "9Odv/hvKQ3Sa"
)





if __name__ == "__main__":
    sys.exit(main())
