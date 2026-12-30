"""Camera snapshot companion module for safe-mesenger.py.

Optional: safe-mesenger.py never requires this file.  The browser GUI uses the
browser's own camera for video calls; this module adds local camera snapshots
for scripts/terminals (and is reported by 'features' / --setup-dictation).

Contract used by safe-mesenger.py
---------------------------------
    VERSION              str
    backend()            -> backend name (str)
    available()          -> dict {available, status, backend, version, reason}
    status()             -> dict with details
    devices()            -> list of camera devices
    capture(path=None)   -> dict {path, backend, size, device}

Backends:
  1. SAFE_MESSENGER_CAMERA_CMD (or SM_CAMERA_CMD): custom command template.
     {path} and {device} are replaced; if {path} is absent, the path is appended.
  2. ffmpeg (v4l2 on Linux, avfoundation on macOS) with a camera device.
  3. fswebcam on Linux with a camera device.
  4. imagesnap on macOS.

Environment:
  SAFE_MESSENGER_CAMERA_DEVICE  camera device (default: /dev/video0 or /dev/video*)
  SAFE_MESSENGER_CAMERA_CMD     custom capture command template
"""

import glob
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

VERSION = "1.0"


def _which(name):
    try:
        return shutil.which(name) or ""
    except Exception:
        return ""


def _custom_cmd():
    for key in ("SAFE_MESSENGER_CAMERA_CMD", "SM_CAMERA_CMD"):
        val = (os.environ.get(key) or "").strip()
        if val:
            return val
    return ""


def devices():
    raw = (os.environ.get("SAFE_MESSENGER_CAMERA_DEVICE") or "").strip()
    if raw:
        return [os.path.abspath(os.path.expanduser(raw))]
    if sys.platform.startswith("linux"):
        try:
            return sorted(glob.glob("/dev/video*"))
        except Exception:
            return []
    if sys.platform == "darwin":
        # macOS indexes cameras 0..n; report the default index.
        return ["0"]
    return []


def _default_device():
    devs = devices()
    if not devs:
        return ""
    if sys.platform == "darwin":
        return "0"
    return devs[0]


def _detect():
    """Return (backend, available, reason, detail)."""
    cmd = _custom_cmd()
    if cmd:
        try:
            toks = shlex.split(cmd)
        except Exception as e:
            return "command", False, "bad SAFE_MESSENGER_CAMERA_CMD: %s" % e, {}
        if not toks:
            return "command", False, "SAFE_MESSENGER_CAMERA_CMD is empty", {}
        return "command", True, "", {"command": cmd}

    dev = _default_device()
    ffmpeg = _which("ffmpeg")
    fswebcam = _which("fswebcam")
    imagesnap = _which("imagesnap")
    if sys.platform == "darwin":
        if imagesnap:
            return "imagesnap", True, "", {"binary": imagesnap, "device": dev}
        if ffmpeg:
            return "ffmpeg", True, "", {"binary": ffmpeg, "device": dev, "input": "avfoundation"}
        return "", False, "no camera tool found (install imagesnap or ffmpeg)", {}
    if not dev or not os.path.exists(dev):
        return "", False, ("no camera device found (set SAFE_MESSENGER_CAMERA_DEVICE, "
                           "SAFE_MESSENGER_CAMERA_CMD, or connect a webcam)"), {}
    if ffmpeg:
        return "ffmpeg", True, "", {"binary": ffmpeg, "device": dev, "input": "v4l2"}
    if fswebcam:
        return "fswebcam", True, "", {"binary": fswebcam, "device": dev}
    return "", False, "camera device present but neither ffmpeg nor fswebcam is installed", {}


def backend():
    try:
        return _detect()[0] or "none"
    except Exception:
        return "none"


def available():
    try:
        name, ok, reason, _detail = _detect()
    except Exception as e:
        return {"available": False, "status": "error", "backend": "none",
                "version": VERSION, "reason": "camera detection failed: %s" % e}
    return {
        "available": bool(ok),
        "status": "ready" if ok else "unavailable",
        "backend": name or "none",
        "version": VERSION,
        "reason": reason,
    }


def status():
    name, ok, reason, detail = _detect()
    info = available()
    info["detail"] = detail
    info["devices"] = devices()
    return info


def capture(path=None):
    """Capture one snapshot.  Returns dict {path, backend, size, device}."""
    name, ok, reason, detail = _detect()
    if not ok:
        raise RuntimeError(reason or "camera unavailable")
    tmp_created = False
    if path is None:
        fd, path = tempfile.mkstemp(prefix="sm-camera-", suffix=".jpg")
        os.close(fd)
        tmp_created = True
    if not isinstance(path, str) or not path:
        raise ValueError("capture path must be a string or None")
    ap = os.path.abspath(os.path.expanduser(path))
    d = os.path.dirname(ap)
    if d:
        try:
            os.makedirs(d, exist_ok=True)
        except Exception:
            pass
    try:
        if os.path.exists(ap):
            os.remove(ap)
    except Exception:
        pass
    dev = detail.get("device", "") or _default_device()
    if name == "command":
        toks = shlex.split(_custom_cmd())
        has_ph = any(("{path}" in t or "{device}" in t) for t in toks)
        argv = [t.replace("{path}", ap).replace("{device}", dev) for t in toks]
        if not any("{path}" in t for t in toks):
            argv.append(ap)
        if not has_ph and dev:
            pass
    elif name == "ffmpeg":
        exe = _which("ffmpeg")
        if sys.platform == "darwin":
            argv = [exe, "-y", "-loglevel", "error", "-f", "avfoundation", "-i", dev,
                    "-frames:v", "1", ap]
        else:
            argv = [exe, "-y", "-loglevel", "error", "-f", "v4l2", "-i", dev,
                    "-frames:v", "1", "-q:v", "3", ap]
    elif name == "fswebcam":
        exe = _which("fswebcam")
        argv = [exe, "-q", "--no-banner", "-d", dev, ap]
    elif name == "imagesnap":
        exe = _which("imagesnap")
        argv = [exe, "-q", ap]
    else:
        raise RuntimeError("unknown camera backend %r" % name)
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = proc.communicate(timeout=45)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.communicate(timeout=3)
        except Exception:
            pass
        raise RuntimeError("camera capture timed out")
    err_s = err.decode("utf-8", "replace") if isinstance(err, bytes) else str(err or "")
    if proc.returncode != 0:
        try:
            if os.path.exists(ap):
                os.remove(ap)
        except Exception:
            pass
        msg = " ".join(err_s.split())[-500:]
        raise RuntimeError("camera capture failed (status %s)%s" % (
            proc.returncode, (": " + msg) if msg else ""))
    if not os.path.isfile(ap) or os.path.getsize(ap) <= 0:
        try:
            if tmp_created and os.path.exists(ap):
                os.remove(ap)
        except Exception:
            pass
        raise RuntimeError("camera capture produced no image")
    return {"path": ap, "backend": name, "size": os.path.getsize(ap), "device": dev}
