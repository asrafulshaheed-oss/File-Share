"""Compatibility alias for dictation.py (the typo name accepted by safe-mesenger.py).

safe-mesenger.py looks for dictation.py first and then dictaion.py.  If you only
have this file, keep dictation.py next to it; this shim re-exports the real
module's public functions.
"""

import importlib.util
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
_PATH = os.path.join(_HERE, "dictation.py")
_spec = importlib.util.spec_from_file_location("_safe_messenger_dictation_impl", _PATH)
if _spec is None or _spec.loader is None:
    raise ImportError("dictation.py must sit next to dictaion.py")
_impl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_impl)

for _name in ("VERSION", "backend", "available", "status", "transcribe", "setup_instructions"):
    globals()[_name] = getattr(_impl, _name)
