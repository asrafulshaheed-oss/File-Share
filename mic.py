"""Microphone recorder companion module for safe-mesenger.py.

Optional: safe-mesenger.py never requires this file.  It powers the CLI
"record [seconds]" command, which records a voice message locally and sends it
through the same end-to-end encrypted voice-message path as the GUI.

Contract used by safe-mesenger.py
---------------------------------
    VERSION                  str
    backend()                -> backend name (str)
    available()              -> dict {available, status, backend, version, reason}
    status()                 -> dict with details
    record(path, seconds=None) -> dict {path, duration, backend, size}
        seconds: float > 0 to record a fixed length, or None to record until
        the user presses Enter in the terminal running the app.
    devices()                -> list of capture-device descriptions

Backends:
  1. SAFE_MESSENGER_RECORD_CMD (or SM_RECORD_CMD): custom command template.
     {path} and {seconds} are replaced; if {path} is absent, the path is appended.
     When seconds is None, {seconds} becomes an empty string.
     Example: SAFE_MESSENGER_RECORD_CMD="arecord -q -f cd -t wav {path}"
  2. arecord (ALSA utils) on Linux, when a capture device is present
     (set SAFE_MESSENGER_MIC_DEVICE=plughw:1,0 / default / hw:0 to choose one).
  3. ffmpeg capture from PulseAudio/PipeWire (format "pulse") or ALSA ("alsa");
     override with SAFE_MESSENGER_MIC_FORMAT and SAFE_MESSENGER_MIC_DEVICE.
     On macOS ffmpeg uses avfoundation (device default ":0").

Environment:
  SAFE_MESSENGER_MIC_DEVICE  ALSA/Pulse device name (default "default")
  SAFE_MESSENGER_MIC_FORMAT  ffmpeg input format (pulse|alsa|avfoundation)
  SAFE_MESSENGER_RECORD_CMD  custom recorder command template
"""

import os
import select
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
    for key in ("SAFE_MESSENGER_RECORD_CMD", "SM_RECORD_CMD", "SAFE_MESSENGER_MIC_CMD"):
        val = (os.environ.get(key) or "").strip()
        if val:
            return val
    return ""


def _pulse_socket():
    try:
        uid = os.getuid()
        for cand in ("/run/user/%d/pulse/native" % uid, "%s/pulse/native" % os.environ.get("XDG_RUNTIME_DIR", "")):
            if cand and os.path.exists(cand):
                return cand
    except Exception:
        pass
    return ""


def _alsa_cards():
    """Return (has_card, descriptions) from /proc/asound/cards if available."""
    cards = []
    try:
        with open("/proc/asound/cards", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
                if line and not line.startswith(" ") and not line.startswith("---"):
                    cards.append(line.strip())
    except Exception:
        pass
    return cards


def _arecord_devices():
    exe = _which("arecord")
    if not exe:
        return []
    out = []
    try:
        proc = subprocess.Popen([exe, "-l"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            so, _se = proc.communicate(timeout=4)
        except TypeError:
            so, _se = proc.communicate()
        except subprocess.TimeoutExpired:
            proc.kill()
            so, _se = b"", b""
        if isinstance(so, bytes):
            so = so.decode("utf-8", "replace")
        for line in (so or "").splitlines():
            line = line.strip()
            if line.startswith("card "):
                out.append(line)
    except Exception:
        pass
    return out


def _has_capture_device():
    if (os.environ.get("SAFE_MESSENGER_MIC_DEVICE") or "").strip():
        return True
    if sys.platform == "darwin":
        return True
    if (os.environ.get("PULSE_SERVER") or "").strip() or _pulse_socket():
        return True
    if _alsa_cards():
        return True
    if _arecord_devices():
        return True
    return False


def _ffmpeg_format():
    fmt = (os.environ.get("SAFE_MESSENGER_MIC_FORMAT") or "").strip().lower()
    if fmt:
        return fmt
    if sys.platform == "darwin":
        return "avfoundation"
    if (os.environ.get("PULSE_SERVER") or "").strip() or _pulse_socket():
        return "pulse"
    return "alsa"


def _detect():
    """Return (backend, available, reason, detail)."""
    cmd = _custom_cmd()
    if cmd:
        try:
            toks = shlex.split(cmd)
        except Exception as e:
            return "command", False, "bad SAFE_MESSENGER_RECORD_CMD: %s" % e, {}
        if not toks:
            return "command", False, "SAFE_MESSENGER_RECORD_CMD is empty", {}
        return "command", True, "", {"command": cmd}

    arecord = _which("arecord")
    ffmpeg = _which("ffmpeg")
    has_dev = _has_capture_device()

    if not has_dev:
        return "", False, ("no microphone capture device detected (set SAFE_MESSENGER_MIC_DEVICE, "
                           "SAFE_MESSENGER_RECORD_CMD, or plug in a microphone)"), {}

    if arecord and sys.platform != "darwin":
        dev = (os.environ.get("SAFE_MESSENGER_MIC_DEVICE") or "").strip()
        if _arecord_devices() or dev:
            return "arecord", True, "", {"binary": arecord, "device": dev or "default"}
    if ffmpeg:
        return "ffmpeg", True, "", {"binary": ffmpeg, "format": _ffmpeg_format(),
                                   "device": (os.environ.get("SAFE_MESSENGER_MIC_DEVICE") or "default")}
    if arecord:
        return "arecord", True, "", {"binary": arecord, "device": "default"}
    return "", False, ("no audio recorder found; install arecord (alsa-utils) or ffmpeg"), {}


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
                "version": VERSION, "reason": "mic detection failed: %s" % e}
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


def devices():
    devs = []
    for line in _arecord_devices():
        devs.append(line)
    for idx, card in enumerate(_alsa_cards()):
        if not any(("card %d" % idx) in d for d in devs):
            devs.append(card)
    raw = (os.environ.get("SAFE_MESSENGER_MIC_DEVICE") or "").strip()
    if raw and not any(raw in d for d in devs):
        devs.append("configured: %s" % raw)
    return devs


def _argv_for(name, path, seconds):
    if name == "command":
        cmd = _custom_cmd()
        toks = shlex.split(cmd)
        sec_s = "" if seconds is None else ("%g" % float(seconds))
        has_ph = any(("{path}" in t or "{seconds}" in t) for t in toks)
        argv = []
        for t in toks:
            t2 = t.replace("{path}", path).replace("{seconds}", sec_s)
            if t2 != "" or t in ("{seconds}",):
                argv.append(t2)
        if not any("{path}" in t for t in toks):
            argv.append(path)
        if not has_ph:
            pass
        return argv
    dev_env = (os.environ.get("SAFE_MESSENGER_MIC_DEVICE") or "").strip()
    if name == "arecord":
        exe = _which("arecord")
        if not exe:
            raise RuntimeError("arecord not found")
        argv = [exe, "-q", "-f", "S16_LE", "-r", "16000", "-c", "1", "-t", "wav"]
        if dev_env:
            argv += ["-D", dev_env]
        if seconds is not None:
            argv += ["-d", "%d" % max(1, int(round(seconds)))]
        argv.append(path)
        return argv
    if name == "ffmpeg":
        exe = _which("ffmpeg")
        if not exe:
            raise RuntimeError("ffmpeg not found")
        fmt = _ffmpeg_format()
        if fmt == "avfoundation":
            dev = dev_env or ":0"
        else:
            dev = dev_env or "default"
        argv = [exe, "-y", "-loglevel", "error", "-f", fmt, "-i", dev,
                "-ac", "1", "-ar", "16000"]
        if seconds is not None:
            argv += ["-t", "%g" % float(seconds)]
        argv.append(path)
        return argv
    raise RuntimeError("unknown microphone backend %r" % name)


def _stop_on_enter(proc):
    """Wait for Enter/EOF on stdin (or process exit) and terminate the recorder."""
    try:
        fd = sys.stdin.fileno() if sys.stdin is not None else None
    except Exception:
        fd = None
    while proc.poll() is None:
        if fd is not None:
            try:
                r, _w, _x = select.select([fd], [], [], 0.2)
            except Exception:
                r = []
                time.sleep(0.2)
            if r:
                try:
                    sys.stdin.readline()
                except Exception:
                    pass
                break
        else:
            time.sleep(0.2)
    if proc.poll() is None:
        try:
            proc.terminate()
        except Exception:
            pass
        time.sleep(0.3)
        if proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass


def record(path, seconds=None):
    """Record audio to path.  Returns dict {path, duration, backend, size}."""
    if not isinstance(path, str) or not path:
        raise ValueError("record path is required")
    if seconds is not None:
        try:
            seconds = float(seconds)
        except Exception:
            raise ValueError("seconds must be a number or None")
        if seconds <= 0 or seconds > 3600:
            raise ValueError("seconds must be between 0 and 3600")
    name, ok, reason, _detail = _detect()
    if not ok:
        raise RuntimeError(reason or "microphone unavailable")
    ap = os.path.abspath(os.path.expanduser(path))
    d = os.path.dirname(ap)
    if d:
        try:
            os.makedirs(d, exist_ok=True)
        except Exception:
            pass
    argv = _argv_for(name, ap, seconds)
    started = time.time()
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if seconds is None:
        import threading
        t = threading.Thread(target=_stop_on_enter, args=(proc,), daemon=True)
        t.start()
        try:
            out, err = proc.communicate()
        except KeyboardInterrupt:
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.communicate(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            raise
    else:
        timeout = float(seconds) + 30.0
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.communicate(timeout=3)
            except Exception:
                pass
            try:
                if os.path.exists(ap):
                    os.remove(ap)
            except Exception:
                pass
            raise RuntimeError("recorder timed out after %ss" % timeout)
    elapsed = time.time() - started
    err_s = err.decode("utf-8", "replace") if isinstance(err, bytes) else str(err or "")
    rc = proc.returncode
    size = os.path.getsize(ap) if os.path.isfile(ap) else 0
    if rc != 0 or size <= 0:
        try:
            if os.path.exists(ap):
                os.remove(ap)
        except Exception:
            pass
        msg = " ".join(err_s.split())[-500:]
        if rc != 0:
            raise RuntimeError("recorder failed (status %s)%s" % (rc, (": " + msg) if msg else ""))
        raise RuntimeError("recorder produced no audio%s" % ((": " + msg) if msg else ""))
    if name != "command":
        # A WAV header alone is 44 bytes; treat header-only captures as empty.
        if size <= 44:
            try:
                os.remove(ap)
            except Exception:
                pass
            raise RuntimeError("recorder captured no audio (only a WAV header)")
    else:
        if size <= 0:
            raise RuntimeError("recorder produced no audio")
    dur = elapsed
    if seconds is not None:
        dur = min(float(seconds), max(0.01, elapsed))
    return {"path": ap, "duration": round(max(0.01, dur), 3), "backend": name, "size": size}
