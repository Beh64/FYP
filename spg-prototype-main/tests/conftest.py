"""Tests use their own throwaway keys and databases, never the demo ones."""
import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="spg-test-")
os.environ["SPG_KEYS"] = str(Path(_tmp) / "keys")
os.environ["SPG_DATA"] = str(Path(_tmp) / "data")
os.environ.setdefault("SPG_ACQUIRER_TIMEOUT", "1")   # a "late" test card answers after 3 s instead of 12 s
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
