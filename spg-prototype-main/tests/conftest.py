"""Tests use their own throwaway keys and databases, never the demo ones."""
import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="spg-test-")
os.environ["SPG_KEYS"] = str(Path(_tmp) / "keys")
os.environ["SPG_DATA"] = str(Path(_tmp) / "data")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
