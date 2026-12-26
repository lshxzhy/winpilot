import hashlib
import os
from pathlib import Path

NS = bool(os.getenv("WINPILOT_MCP_TEST_NAMESPACE"))
ROOT = Path(os.getenv("LOCALAPPDATA") or Path.home() / "AppData/Local") / "winpilot-mcp" / "v1"
HOME = Path(os.getenv("WINPILOT_DATA_DIR") or ROOT).resolve()

SUFFIX = "." + hashlib.sha256(os.fsencode(HOME)).hexdigest()[:16]
