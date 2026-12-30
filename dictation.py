"""Local dictation companion module for safe-mesenger.py.

Optional: safe-mesenger.py never requires this file.  When present next to
safe-mesenger.py (or in SAFE_MESSENGER_MODULES / --modules-dir), it enables
transcribing received voice messages entirely on this device.

Contract used by safe-mesenger.py
---------------------------------
    VERSION           str
    backend()         -> backend name (str)
    available()       -> dict {available, status, backend, version, reason}
    status()          -> same dict plus details
    transcribe(path)  -> dict {text, backend, error?, language?}
    setup_instructions() -> str (shown by --setup-dictation)

Backends are local/offline (no cloud APIs) and tried in this order:
  1. SAFE_MESSENGER_DICTATION_CMD (or DICTATION_CMD): custom command template.
     Use {audio} (or {path}) for the audio file; otherwise the path is appended.
     Example: SAFE_MESSENGER_DICTATION_CMD="my-stt --model small {audio}"
  2. TinyASR (TelegramMessenger/TinyASR INT4 Zipformer, Rust/C library via
     ctypes): build with `cargo build --release --features c-api` in a
     `tinyasr/` checkout next to this file and put a `.tzf.gz` model pack in
     `tinyasr/models/` (see setup_instructions). ~30-38 MiB per language pack,
     multithreaded, streaming/bounded-memory decode.
  3. faster-whisper Python package (CTranslate2 Whisper): pip install faster-whisper
  4. openai-whisper Python package: pip install openai-whisper
  5. whisper.cpp CLI (whisper-cli) with WHISPER_MODEL_PATH=/path/ggml-base.bin
  6. openai-whisper CLI ("whisper") on PATH
  7. Vosk offline recognizer: pip install vosk + VOSK_MODEL_PATH=/path/to/model

Environment:
  TINYASR_MODEL_PATH   .tzf/.tzf.gz model file (or dir containing one)
  TINYASR_LIB_PATH     libtinyasr shared library (.so/.dll/.dylib)
  TINYASR_DIR          tinyasr checkout root (default: ./tinyasr next to this file)
  TINYASR_LANGUAGE     language code, e.g. en, bn, ru (default: en if the model
                       has it, else bn, else the model's first language)
  TINYASR_BEAM         beam width (default: 4; 1 = greedy/fastest)
  TINYASR_THREADS      inference threads (default: min(4, CPUs))
  WHISPER_MODEL        tiny|base|small|medium|large (default: base)
  WHISPER_DEVICE       auto|cpu|cuda (faster-whisper; default: auto)
  WHISPER_COMPUTE_TYPE int8|int8_float16|float16|float32 (default: int8)
  WHISPER_LANGUAGE     optional language code (auto-detected if unset)
  WHISPER_MODEL_PATH   whisper.cpp model file (or a directory containing one)
  WHISPER_CPP_BIN      whisper.cpp binary (default: whisper-cli on PATH)
  VOSK_MODEL_PATH      directory with a downloaded Vosk model
  DICTATION_TIMEOUT    seconds (default: 900)
"""

import ctypes
import ctypes.util
import gzip
import importlib.util
import json
import os
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import wave

VERSION = "1.1"

_WHISPER_CLI_NAMES = ("whisper-cli", "whisper-cpp")
_WHISPER_CPP_DEFAULT_MODEL_FILES = (
    "ggml-base.bin", "ggml-tiny.bin", "ggml-small.bin", "ggml-medium.bin",
)


def _which(name):
    try:
        return shutil.which(name) or ""
    except Exception:
        return ""


def _custom_cmd():
    for key in ("SAFE_MESSENGER_DICTATION_CMD", "DICTATION_CMD", "SM_DICTATION_CMD"):
        val = (os.environ.get(key) or "").strip()
        if val:
            return val
    return ""


def _module_installed(name):
    try:
        return importlib.util.find_spec(name) is not None
    except Exception:
        return False


def _whisper_cpp_model():
    raw = (os.environ.get("WHISPER_MODEL_PATH") or "").strip()
    if raw:
        p = os.path.abspath(os.path.expanduser(raw))
        if os.path.isfile(p):
            return p
        if os.path.isdir(p):
            for nm in _WHISPER_CPP_DEFAULT_MODEL_FILES:
                cand = os.path.join(p, nm)
                if os.path.isfile(cand):
                    return cand
            try:
                for nm in sorted(os.listdir(p)):
                    if nm.startswith("ggml-") and nm.endswith(".bin"):
                        return os.path.join(p, nm)
            except Exception:
                pass
        return ""
    # No explicit path: look next to this module for a ggml model.
    here = os.path.dirname(os.path.abspath(__file__))
    for nm in _WHISPER_CPP_DEFAULT_MODEL_FILES:
        cand = os.path.join(here, nm)
        if os.path.isfile(cand):
            return cand
    return ""


def _vosk_model():
    raw = (os.environ.get("VOSK_MODEL_PATH") or "").strip()
    if not raw:
        return ""
    p = os.path.abspath(os.path.expanduser(raw))
    if os.path.isdir(p) and os.path.isfile(os.path.join(p, "conf", "model.conf")):
        return p
    if os.path.isdir(p):
        # Allow pointing at a directory of models: pick the first complete one.
        try:
            for nm in sorted(os.listdir(p)):
                sub = os.path.join(p, nm)
                if os.path.isfile(os.path.join(sub, "conf", "model.conf")):
                    return sub
        except Exception:
            pass
    return ""


def _detect(skip=()):
    """Return (backend, available, reason, detail). `skip` names backends to bypass."""
    skip = set(skip or ())
    cmd = _custom_cmd()
    if cmd and "command" not in skip:
        try:
            toks = shlex.split(cmd)
        except Exception as e:
            return "command", False, "bad SAFE_MESSENGER_DICTATION_CMD: %s" % e, {}
        if not toks:
            return "command", False, "SAFE_MESSENGER_DICTATION_CMD is empty", {}
        return "command", True, "", {"command": cmd}

    if "tinyasr" not in skip:
        try:
            ok, _reason, detail = _tinyasr_ready()
        except Exception as e:
            ok, detail = False, {}
            _reason = "tinyasr detection failed: %s" % e
        if ok:
            return "tinyasr", True, "", detail

    if _module_installed("faster_whisper"):
        return "faster-whisper", True, "", {"model": os.environ.get("WHISPER_MODEL", "base")}
    if _module_installed("whisper"):
        return "openai-whisper", True, "", {"model": os.environ.get("WHISPER_MODEL", "base")}

    cpp = (os.environ.get("WHISPER_CPP_BIN") or "").strip()
    if not cpp:
        for nm in _WHISPER_CLI_NAMES:
            cpp = _which(nm)
            if cpp:
                break
    cpp_model = _whisper_cpp_model()
    if cpp and cpp_model:
        return "whisper.cpp", True, "", {"binary": cpp, "model": cpp_model}

    cli = _which("whisper")
    if cli:
        return "whisper-cli", True, "", {"binary": cli, "model": os.environ.get("WHISPER_MODEL", "base")}

    vosk_model = _vosk_model()
    if _module_installed("vosk") and vosk_model:
        return "vosk", True, "", {"model": vosk_model}

    bits = []
    if "tinyasr" not in skip:
        try:
            _ok_t, _reason_t, _detail_t = _tinyasr_ready()
            if _reason_t:
                bits.append(_reason_t)
        except Exception:
            pass
    if cpp and not cpp_model:
        bits.append("whisper.cpp found but WHISPER_MODEL_PATH is not set")
    if _module_installed("vosk") and not vosk_model:
        bits.append("vosk installed but VOSK_MODEL_PATH is not set")
    if not bits:
        bits.append("no local speech engine installed")
    return "", False, ("no dictation backend available (%s); run --setup-dictation" % "; ".join(bits)), {}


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
                "version": VERSION, "reason": "dictation detection failed: %s" % e}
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
    info["custom_command"] = bool(_custom_cmd())
    info["timeout"] = _timeout()
    return info


def _timeout():
    try:
        t = float(os.environ.get("DICTATION_TIMEOUT", "900"))
    except Exception:
        t = 900.0
    return max(5.0, min(t, 7200.0))


def _clean_text(text):
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    text = str(text or "")
    lines = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = line.strip()
        if line:
            lines.append(line)
    return " ".join(lines).strip()


def _run_capture(argv, timeout=None):
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except Exception:
            pass
        try:
            out, err = proc.communicate(timeout=5)
        except Exception:
            out, err = b"", b""
        return -1, _clean_text(out), "timed out after %ss" % timeout
    out_s = out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out or "")
    err_s = err.decode("utf-8", "replace") if isinstance(err, bytes) else str(err or "")
    return proc.returncode, out_s, err_s


def _transcribe_command(cmd, path, timeout):
    try:
        toks = shlex.split(cmd)
    except Exception as e:
        return {"text": "", "backend": "command", "error": "bad command: %s" % e}
    has_ph = any(("{audio}" in t or "{path}" in t) for t in toks)
    argv = [t.replace("{audio}", path).replace("{path}", path) for t in toks]
    if not has_ph:
        argv.append(path)
    rc, out, err = _run_capture(argv, timeout=timeout)
    if rc != 0:
        msg = _clean_text(err)[-600:] or ("command exited with status %s" % rc)
        return {"text": "", "backend": "command", "error": msg}
    text = _clean_text(out)
    if not text:
        return {"text": "", "backend": "command", "error": "command produced no text"}
    return {"text": text, "backend": "command"}


# ---------------------------------------------------------------------------
# TinyASR backend (TelegramMessenger/TinyASR, Rust/C API via ctypes)
# ---------------------------------------------------------------------------
_TINYASR_LOCK = threading.Lock()
_TINYASR_LIB = None
_TINYASR_LIB_ERR = ""
_TINYASR_MODELS = {}  # plain model path -> (models_ptr, [languages]); process-lifetime, loaded once
_TINYASR_CHUNK_SAMPLES = 16000 * 5  # push 5 s of 16 kHz audio at a time: O(1) audio RAM


def _tinyasr_root():
    raw = (os.environ.get("TINYASR_DIR") or "").strip()
    if raw:
        return os.path.abspath(os.path.expanduser(raw))
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "tinyasr")


def _tinyasr_lib_candidates():
    out = []
    raw = (os.environ.get("TINYASR_LIB_PATH") or "").strip()
    if raw:
        out.append(os.path.abspath(os.path.expanduser(raw)))
    root = _tinyasr_root()
    names = ("libtinyasr.so", "libtinyasr.dylib", "tinyasr.dll", "libtinyasr.dll")
    for sub in (os.path.join(root, "target", "release"), root,
                os.path.join(os.path.dirname(os.path.abspath(__file__)),)):
        for nm in names:
            out.append(os.path.join(sub, nm))
    found = ctypes.util.find_library("tinyasr") if hasattr(ctypes, "util") else None
    if found:
        out.append(found)
    return out


def _tinyasr_lib():
    """Load libtinyasr once (cached). Raises RuntimeError with a clear reason."""
    global _TINYASR_LIB, _TINYASR_LIB_ERR
    if _TINYASR_LIB is not None:
        return _TINYASR_LIB
    with _TINYASR_LOCK:
        if _TINYASR_LIB is not None:
            return _TINYASR_LIB
        tried = []
        for cand in _tinyasr_lib_candidates():
            if cand and os.path.isfile(cand):
                tried.append(cand)
                try:
                    lib = ctypes.CDLL(cand)
                except Exception as e:
                    _TINYASR_LIB_ERR = "cannot load %s: %s" % (cand, e)
                    continue
                lib.tinyasr_version.restype = ctypes.c_uint32
                lib.tinyasr_version.argtypes = []
                if lib.tinyasr_version() < 8:
                    _TINYASR_LIB_ERR = "%s: tinyasr API too old" % cand
                    continue
                lib.tinyasr_load_file.restype = ctypes.c_void_p
                lib.tinyasr_load_file.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                                                   ctypes.c_char_p, ctypes.c_size_t]
                lib.tinyasr_set_para_file.restype = ctypes.c_int
                lib.tinyasr_set_para_file.argtypes = [ctypes.c_void_p, ctypes.c_char_p,
                                                      ctypes.c_char_p, ctypes.c_size_t]
                lib.tinyasr_set_threads.restype = None
                lib.tinyasr_set_threads.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
                lib.tinyasr_lang_count.restype = ctypes.c_uint32
                lib.tinyasr_lang_count.argtypes = [ctypes.c_void_p]
                lib.tinyasr_lang.restype = ctypes.c_char_p
                lib.tinyasr_lang.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
                lib.tinyasr_file_new.restype = ctypes.c_void_p
                lib.tinyasr_file_new.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32,
                                                 ctypes.c_char_p, ctypes.c_size_t]
                lib.tinyasr_file_push.restype = None
                lib.tinyasr_file_push.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_float),
                                                  ctypes.c_size_t]
                lib.tinyasr_file_finish.restype = None
                lib.tinyasr_file_finish.argtypes = [ctypes.c_void_p]
                lib.tinyasr_file_next.restype = ctypes.c_char_p
                lib.tinyasr_file_next.argtypes = [ctypes.c_void_p]
                lib.tinyasr_file_free.restype = None
                lib.tinyasr_file_free.argtypes = [ctypes.c_void_p]
                lib.tinyasr_free.restype = None
                lib.tinyasr_free.argtypes = [ctypes.c_void_p]
                _TINYASR_LIB = lib
                _TINYASR_LIB_ERR = ""
                return lib
        if not _TINYASR_LIB_ERR:
            _TINYASR_LIB_ERR = ("libtinyasr not found (looked in tinyasr/target/release/); "
                                "build it with cargo --features c-api, see setup_instructions()")
        raise RuntimeError(_TINYASR_LIB_ERR)


def _tinyasr_model_candidates(lang=""):
    """Ordered .tzf/.tzf.gz paths to try for `lang` (env path wins)."""
    out = []
    raw = (os.environ.get("TINYASR_MODEL_PATH") or "").strip()
    search_dirs = []
    if raw:
        p = os.path.abspath(os.path.expanduser(raw))
        if os.path.isfile(p):
            out.append(p)
        elif os.path.isdir(p):
            search_dirs.append(p)
    search_dirs += [os.path.join(_tinyasr_root(), "models"), _tinyasr_root(),
                    os.path.dirname(os.path.abspath(__file__))]
    lang = (lang or "").lower()
    seen = set(out)
    for d in search_dirs:
        try:
            names = sorted(os.listdir(d))
        except Exception:
            continue
        packs = [nm for nm in names if nm.endswith(".tzf") or nm.endswith(".tzf.gz")]

        def _rank(nm, _lang=lang):
            low = nm.lower()
            if _lang == "en" and low.startswith("en"):
                return 0
            if _lang and ("-" + _lang + "-" in low or low.endswith("-" + _lang + ".tzf.gz")
                          or low.startswith(_lang + "-") or low.startswith(_lang + ".")):
                return 1
            if low.startswith("en"):
                return 2
            return 3

        for nm in sorted(packs, key=lambda n: (_rank(n), n)):
            p = os.path.join(d, nm)
            if p not in seen:
                seen.add(p)
                out.append(p)
    return out


def _tinyasr_sidecar(model_path, stem):
    """Find e.g. silero_vad.onnx[.gz] / tinypar.tpar[.gz] next to the model."""
    dirs = [os.path.dirname(os.path.abspath(model_path)),
            os.path.join(_tinyasr_root(), "models")]
    for d in dirs:
        for cand in (os.path.join(d, stem), os.path.join(d, stem + ".gz")):
            if os.path.isfile(cand):
                return cand
    return ""


def _ensure_plain(path):
    """Gunzip `path` to a sibling cache file if needed (streaming, O(1) RAM)."""
    if not path.endswith(".gz"):
        return path
    plain = path[:-3]
    if os.path.isfile(plain) and os.path.getmtime(plain) >= os.path.getmtime(path):
        return plain
    tmp = plain + ".tmp"
    with gzip.open(path, "rb") as fin, open(tmp, "wb") as fout:
        shutil.copyfileobj(fin, fout, 1024 * 1024)
    os.replace(tmp, plain)
    return plain


def _tinyasr_ready():
    """Cheap readiness check for _detect(): library file + model + VAD present."""
    lang = (os.environ.get("TINYASR_LANGUAGE") or os.environ.get("WHISPER_LANGUAGE") or "").strip()
    models = _tinyasr_model_candidates(lang)
    if not models:
        return False, "tinyasr: no .tzf model pack found (see setup_instructions)", {}
    lib_path = ""
    for cand in _tinyasr_lib_candidates():
        if cand and os.path.isfile(cand):
            lib_path = cand
            break
    if not lib_path:
        return False, "tinyasr: libtinyasr shared library not built (see setup_instructions)", {}
    vad = _tinyasr_sidecar(models[0], "silero_vad.onnx")
    if not vad:
        return False, "tinyasr: silero_vad.onnx[.gz] missing next to the model", {"model": models[0], "lib": lib_path}
    err = ""
    try:
        _tinyasr_lib()
    except Exception as e:
        err = str(e)
    if err:
        return False, "tinyasr: %s" % err, {"model": models[0], "lib": lib_path}
    return True, "", {"model": models[0], "lib": lib_path, "vad": vad,
                      "para": _tinyasr_sidecar(models[0], "tinypar.tpar")}


def _tinyasr_load_model(lib, model_path):
    """Load (once, cached for the process lifetime) a model; returns (ptr, langs)."""
    plain = _ensure_plain(model_path)
    vad = _tinyasr_sidecar(model_path, "silero_vad.onnx")
    if not vad:
        raise RuntimeError("tinyasr load failed: silero_vad.onnx[.gz] not found next to model")
    vad_plain = _ensure_plain(vad)
    errbuf = ctypes.create_string_buffer(512)
    asr_b = os.fsencode(plain)
    vad_b = os.fsencode(vad_plain)
    ptr = lib.tinyasr_load_file(asr_b, vad_b, errbuf, 512)
    if not ptr:
        raise RuntimeError("tinyasr load failed: %s" % errbuf.value.decode("utf-8", "replace"))
    try:
        threads = int(os.environ.get("TINYASR_THREADS") or 0)
    except Exception:
        threads = 0
    if threads <= 0:
        threads = max(1, min(4, os.cpu_count() or 1))
    lib.tinyasr_set_threads(ptr, threads)
    para = _tinyasr_sidecar(model_path, "tinypar.tpar")
    if para:
        perr = ctypes.create_string_buffer(512)
        lib.tinyasr_set_para_file(ptr, os.fsencode(_ensure_plain(para)), perr, 512)
    langs = []
    for i in range(lib.tinyasr_lang_count(ptr)):
        code = lib.tinyasr_lang(ptr, i)
        if code:
            langs.append(code.decode("utf-8", "replace"))
    return ptr, langs


def _tinyasr_pick_lang(langs, requested):
    if not langs:
        return ""
    if requested:
        for code in langs:
            if code.lower() == requested.lower():
                return code
        for code in langs:  # plain code matches a variant ("uz" -> "uz-Latn")
            if code.lower().split("-")[0] == requested.lower():
                return code
        return ""
    for pref in ("en", "bn"):
        for code in langs:
            if code.lower() == pref:
                return code
    return langs[0]


def _tinyasr_push_pcm(lib, fptr, raw_f32, pieces, deadline):
    """Push f32le bytes in bounded chunks, draining finished pieces."""
    usable = len(raw_f32) - (len(raw_f32) % 4)
    n = usable // 4
    view = memoryview(raw_f32)[:usable]
    off = 0
    while off < n:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("tinyasr: transcription timed out")
        take = min(_TINYASR_CHUNK_SAMPLES, n - off)
        arr = (ctypes.c_float * take).from_buffer_copy(view[off * 4:(off + take) * 4])
        lib.tinyasr_file_push(fptr, arr, take)
        off += take
        while True:
            piece = lib.tinyasr_file_next(fptr)
            if not piece:
                break
            pieces.append(piece.decode("utf-8", "replace"))


def _transcribe_tinyasr(path, timeout):
    started = time.monotonic()
    deadline = started + timeout if timeout else None
    try:
        lib = _tinyasr_lib()
    except Exception as e:
        return {"text": "", "backend": "tinyasr", "error": "tinyasr load failed: %s" % e}
    requested = (os.environ.get("TINYASR_LANGUAGE") or os.environ.get("WHISPER_LANGUAGE") or "").strip()
    try:
        beam = int(os.environ.get("TINYASR_BEAM") or 4)
    except Exception:
        beam = 4
    beam = max(0, min(beam, 32))
    chosen = None  # (models_ptr, lang)
    last_err = ""
    for cand in _tinyasr_model_candidates(requested):
        with _TINYASR_LOCK:
            entry = _TINYASR_MODELS.get(cand)
            if entry is None:
                try:
                    entry = _tinyasr_load_model(lib, cand)
                except Exception as e:
                    last_err = str(e)
                    continue
                _TINYASR_MODELS[cand] = entry
        lang = _tinyasr_pick_lang(entry[1], requested)
        if lang:
            chosen = (entry[0], lang)
            break
        last_err = "tinyasr load failed: language %r not in model %s (%s)" % (
            requested, os.path.basename(cand), ",".join(entry[1]))
    if chosen is None:
        return {"text": "", "backend": "tinyasr",
                "error": last_err or "tinyasr load failed: no usable model pack"}
    models_ptr, lang = chosen
    errbuf = ctypes.create_string_buffer(512)
    fptr = lib.tinyasr_file_new(models_ptr, lang.encode("utf-8"), beam, errbuf, 512)
    if not fptr:
        return {"text": "", "backend": "tinyasr",
                "error": "tinyasr load failed: %s" % errbuf.value.decode("utf-8", "replace")}
    pieces = []
    proc = None
    try:
        fed = False
        # Fast path: 16 kHz mono s16 WAV needs no subprocess at all.
        try:
            with wave.open(path, "rb") as wf:
                if (wf.getframerate() == 16000 and wf.getnchannels() == 1
                        and wf.getsampwidth() == 2):
                    while True:
                        data = wf.readframes(16000 * 5)
                        if not data:
                            break
                        _tinyasr_push_pcm(lib, fptr, _s16le_to_f32le(data), pieces, deadline)
                        fed = True
        except (wave.Error, EOFError):
            pass
        if not fed:
            ffmpeg = _which("ffmpeg")
            if not ffmpeg:
                return {"text": "", "backend": "tinyasr",
                        "error": "tinyasr: audio is not 16 kHz mono WAV and ffmpeg was not found to convert it"}
            proc = subprocess.Popen([ffmpeg, "-v", "error", "-i", path, "-ac", "1",
                                     "-ar", "16000", "-f", "f32le", "-"],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            buf = bytearray()
            while True:
                if deadline is not None and time.monotonic() > deadline:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    return {"text": "", "backend": "tinyasr", "error": "tinyasr: transcription timed out"}
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) >= _TINYASR_CHUNK_SAMPLES * 4:
                    whole = len(buf) - (len(buf) % 4)
                    _tinyasr_push_pcm(lib, fptr, bytes(buf[:whole]), pieces, deadline)
                    del buf[:whole]
                    fed = True
            if buf:
                _tinyasr_push_pcm(lib, fptr, bytes(buf), pieces, deadline)
                fed = True
            rc = proc.wait()
            if rc != 0 and not pieces:
                err_s = ""
                try:
                    err_s = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
                except Exception:
                    pass
                return {"text": "", "backend": "tinyasr",
                        "error": "tinyasr: ffmpeg decode failed: %s" % _clean_text(err_s)[-300:]}
        lib.tinyasr_file_finish(fptr)
        while True:
            piece = lib.tinyasr_file_next(fptr)
            if not piece:
                break
            pieces.append(piece.decode("utf-8", "replace"))
    except TimeoutError as e:
        return {"text": "", "backend": "tinyasr", "error": str(e)}
    except Exception as e:
        return {"text": "", "backend": "tinyasr", "error": "tinyasr: %s: %s" % (e.__class__.__name__, e)}
    finally:
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass
        try:
            lib.tinyasr_file_free(fptr)
        except Exception:
            pass
    texts = []
    for piece in pieces:
        try:
            arr = json.loads(piece)
        except Exception:
            arr = None
        if isinstance(arr, list):
            for item in arr:
                if isinstance(item, dict) and item.get("text"):
                    texts.append(str(item["text"]))
        elif arr is None and piece.strip():
            texts.append(piece.strip())
    text = _clean_text(" ".join(texts))
    res = {"text": text, "backend": "tinyasr", "language": lang}
    if not text:
        res["error"] = "tinyasr returned no text (silent or unsupported audio?)"
    return res


def _s16le_to_f32le(data):
    """Convert s16le PCM bytes to f32le bytes with a vectorized-ish stride trick."""
    n = len(data) // 2
    if n == 0:
        return b""
    ints = struct.unpack("<%dh" % n, data[:n * 2])
    return struct.pack("<%df" % n, *[v / 32768.0 for v in ints])


def _transcribe_faster_whisper(path, timeout):
    from faster_whisper import WhisperModel
    model_name = os.environ.get("WHISPER_MODEL", "base")
    device = os.environ.get("WHISPER_DEVICE", "auto")
    compute = os.environ.get("WHISPER_COMPUTE_TYPE", "int8")
    model = WhisperModel(model_name, device=device, compute_type=compute)
    kwargs = {"beam_size": 5}
    lang = (os.environ.get("WHISPER_LANGUAGE") or "").strip()
    if lang:
        kwargs["language"] = lang
    segments, info = model.transcribe(path, **kwargs)
    parts = []
    for seg in segments:
        txt = (getattr(seg, "text", "") or "").strip()
        if txt:
            parts.append(txt)
    text = _clean_text(" ".join(parts))
    res = {"text": text, "backend": "faster-whisper"}
    language = getattr(info, "language", None)
    if language:
        res["language"] = str(language)
    if not text:
        res["error"] = "faster-whisper returned no text"
    return res


def _transcribe_openai_whisper(path, timeout):
    import whisper as _whisper
    model_name = os.environ.get("WHISPER_MODEL", "base")
    model = _whisper.load_model(model_name)
    kwargs = {}
    lang = (os.environ.get("WHISPER_LANGUAGE") or "").strip()
    if lang:
        kwargs["language"] = lang
    result = model.transcribe(path, **kwargs)
    text = _clean_text((result or {}).get("text", ""))
    res = {"text": text, "backend": "openai-whisper"}
    if isinstance(result, dict) and result.get("language"):
        res["language"] = str(result["language"])
    if not text:
        res["error"] = "openai-whisper returned no text"
    return res


def _transcribe_whisper_cli(path, timeout):
    exe = _which("whisper")
    if not exe:
        return {"text": "", "backend": "whisper-cli", "error": "whisper CLI not found"}
    tmpdir = tempfile.mkdtemp(prefix="sm-dict-")
    try:
        model = os.environ.get("WHISPER_MODEL", "base")
        argv = [exe, path, "--model", model, "--output_format", "txt",
                "--output_dir", tmpdir, "--fp16", "False", "--verbose", "False"]
        lang = (os.environ.get("WHISPER_LANGUAGE") or "").strip()
        if lang:
            argv += ["--language", lang]
        rc, out, err = _run_capture(argv, timeout=timeout)
        if rc != 0:
            msg = _clean_text(err)[-600:] or ("whisper exited with status %s" % rc)
            return {"text": "", "backend": "whisper-cli", "error": msg}
        stem = os.path.splitext(os.path.basename(path))[0]
        txt_path = os.path.join(tmpdir, stem + ".txt")
        text = ""
        if os.path.isfile(txt_path):
            try:
                with open(txt_path, "r", encoding="utf-8", errors="replace") as f:
                    text = _clean_text(f.read())
            except Exception:
                text = ""
        if not text:
            text = _clean_text(out)
        if not text:
            return {"text": "", "backend": "whisper-cli", "error": "whisper produced no text"}
        return {"text": text, "backend": "whisper-cli", "model": model}
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _transcribe_whisper_cpp(path, timeout):
    cpp = (os.environ.get("WHISPER_CPP_BIN") or "").strip()
    if not cpp:
        for nm in _WHISPER_CLI_NAMES:
            cpp = _which(nm)
            if cpp:
                break
    model = _whisper_cpp_model()
    if not cpp or not model:
        return {"text": "", "backend": "whisper.cpp", "error": "whisper.cpp binary or model missing"}
    argv = [cpp, "-m", model, "-f", path, "-nt"]
    lang = (os.environ.get("WHISPER_LANGUAGE") or "").strip()
    if lang:
        argv += ["-l", lang]
    rc, out, err = _run_capture(argv, timeout=timeout)
    if rc != 0:
        msg = _clean_text(err)[-600:] or ("whisper.cpp exited with status %s" % rc)
        return {"text": "", "backend": "whisper.cpp", "error": msg}
    # whisper.cpp prints progress/system lines on stderr; stdout is the transcript.
    text = _clean_text(out)
    if not text:
        return {"text": "", "backend": "whisper.cpp", "error": "whisper.cpp produced no text"}
    return {"text": text, "backend": "whisper.cpp"}


def _transcribe_vosk(path, timeout):
    try:
        import vosk
    except Exception as e:
        return {"text": "", "backend": "vosk", "error": "vosk is not importable: %s" % e}
    model_dir = _vosk_model()
    if not model_dir:
        return {"text": "", "backend": "vosk", "error": "VOSK_MODEL_PATH is not set to a Vosk model"}
    tmp_wav = None
    wav_path = path
    try:
        # Vosk expects 16 kHz mono 16-bit PCM WAV.
        try:
            with wave.open(path, "rb") as wf:
                rate = wf.getframerate()
                ch = wf.getnchannels()
                width = wf.getsampwidth()
        except Exception:
            rate, ch, width = 0, 0, 0
        if rate != 16000 or ch != 1 or width != 2:
            ffmpeg = _which("ffmpeg")
            if not ffmpeg:
                return {"text": "", "backend": "vosk",
                        "error": "audio must be 16 kHz mono 16-bit WAV (or install ffmpeg to convert)"}
            fd, tmp_wav = tempfile.mkstemp(prefix="sm-vosk-", suffix=".wav")
            os.close(fd)
            rc, _out, err = _run_capture(
                [ffmpeg, "-y", "-loglevel", "error", "-i", path, "-ac", "1", "-ar", "16000",
                 "-sample_fmt", "s16", tmp_wav], timeout=min(120.0, timeout))
            if rc != 0:
                return {"text": "", "backend": "vosk", "error": "ffmpeg conversion failed: %s" % _clean_text(err)[-300:]}
            wav_path = tmp_wav
        model = vosk.Model(model_dir)
        rec = vosk.KaldiRecognizer(model, 16000)
        parts = []
        with wave.open(wav_path, "rb") as wf:
            while True:
                data = wf.readframes(4000)
                if not data:
                    break
                if rec.AcceptWaveform(data):
                    try:
                        txt = json.loads(rec.Result()).get("text", "")
                    except Exception:
                        txt = ""
                    if txt:
                        parts.append(txt)
            try:
                txt = json.loads(rec.FinalResult()).get("text", "")
            except Exception:
                txt = ""
            if txt:
                parts.append(txt)
        text = _clean_text(" ".join(parts))
        if not text:
            return {"text": "", "backend": "vosk", "error": "vosk returned no text"}
        return {"text": text, "backend": "vosk"}
    except Exception as e:
        return {"text": "", "backend": "vosk", "error": "%s: %s" % (e.__class__.__name__, e)}
    finally:
        if tmp_wav:
            try:
                os.remove(tmp_wav)
            except Exception:
                pass


def transcribe(path):
    """Transcribe a local audio file. Returns {text, backend[, language][, error]}."""
    started = time.time()
    if not isinstance(path, str) or not path:
        return {"text": "", "backend": "none", "error": "missing audio path"}
    ap = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(ap):
        return {"text": "", "backend": "none", "error": "audio file not found"}
    timeout = _timeout()
    try:
        name, ok, reason, _detail = _detect()
    except Exception as e:
        return {"text": "", "backend": "none", "error": "dictation detection failed: %s" % e}
    if not ok:
        return {"text": "", "backend": name or "none", "error": reason}
    def _run(nm):
        if nm == "command":
            return _transcribe_command(_custom_cmd(), ap, timeout)
        if nm == "tinyasr":
            return _transcribe_tinyasr(ap, timeout)
        if nm == "faster-whisper":
            return _transcribe_faster_whisper(ap, timeout)
        if nm == "openai-whisper":
            return _transcribe_openai_whisper(ap, timeout)
        if nm == "whisper-cli":
            return _transcribe_whisper_cli(ap, timeout)
        if nm == "whisper.cpp":
            return _transcribe_whisper_cpp(ap, timeout)
        if nm == "vosk":
            return _transcribe_vosk(ap, timeout)
        return {"text": "", "backend": nm or "none", "error": "unknown dictation backend"}

    try:
        res = _run(name)
    except Exception as e:
        res = {"text": "", "backend": name, "error": "%s: %s" % (e.__class__.__name__, e)}
    # A broken TinyASR install (library/model will not load) must not block the
    # other engines: fall through to the next available backend once.
    if (name == "tinyasr" and not (res.get("text") or "")
            and str(res.get("error") or "").startswith("tinyasr load failed")):
        try:
            name2, ok2, _r2, _d2 = _detect(skip=("tinyasr",))
        except Exception:
            name2, ok2 = "", False
        if ok2 and name2:
            try:
                res2 = _run(name2)
            except Exception as e:
                res2 = {"text": "", "backend": name2, "error": "%s: %s" % (e.__class__.__name__, e)}
            if isinstance(res2, dict) and (res2.get("text") or not res.get("error")):
                res, name = res2, name2
    if not isinstance(res, dict):
        res = {"text": _clean_text(res), "backend": name}
    res.setdefault("backend", name)
    res.setdefault("text", "")
    res["text"] = _clean_text(res.get("text", ""))
    if res.get("error") and res.get("text"):
        # Partial result: keep both, the caller prefers the text when present.
        pass
    res["elapsed"] = round(time.time() - started, 3)
    return res


def setup_instructions():
    return "\n".join([
        "Dictation module %s (local/offline backends) is installed." % VERSION,
        "Pick one backend, then reopen the app and check 'features' or --setup-dictation:",
        "  tinyasr        : git clone --depth 1 --filter=blob:none --sparse https://github.com/dkaraush/tinyasr.git tinyasr",
        "                   cd tinyasr && git sparse-checkout set include src && cargo build --release --features c-api",
        "                   Linux: gcc -shared -Wl,--whole-archive target/release/libtinyasr.a -o target/release/libtinyasr.so -lpthread -ldl -lm",
        "                   download a pack from https://huggingface.co/TelegramMessenger/TinyASR/tree/main/models",
        "                   e.g. models/en-ru-uk.tzf.gz (+ silero_vad.onnx.gz, tinypar.tpar.gz) into tinyasr/models/",
        "                   TINYASR_LANGUAGE=en|bn|ru|... (default: en), TINYASR_BEAM=4, TINYASR_THREADS=4",
        "  faster-whisper : pip install faster-whisper   (WHISPER_MODEL=base by default)",
        "  openai-whisper : pip install openai-whisper   (needs ffmpeg on PATH)",
        "  whisper.cpp    : install whisper-cli + set WHISPER_MODEL_PATH=/path/ggml-base.bin",
        "  whisper CLI    : pip install openai-whisper   (whisper must be on PATH)",
        "  vosk           : pip install vosk + set VOSK_MODEL_PATH=/path/to/vosk-model",
        "  custom command : SAFE_MESSENGER_DICTATION_CMD='my-stt {audio}'",
        "No internet is used by this module except when a backend downloads its model.",
    ])
