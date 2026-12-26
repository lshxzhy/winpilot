"""Offline installation checks. Does not connect to a desktop session."""

import argparse
import json
import sys
from importlib.util import find_spec
from winpilot.native.bridge import verify
from winpilot._version import __version__


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    checks = {
        "version": __version__,
        "python": sys.version_info >= (3, 12) and sys.maxsize > 2**32,
        "browser": find_spec("playwright") is not None,
    }
    try:
        checks["native"] = len(verify()["sha256"]) == 3
    except (ValueError, OSError, KeyError, TypeError):
        checks["native"] = False
    checks["ok"] = checks["python"] and checks["native"]
    print(json.dumps(checks) if args.json else "\n".join(f"{k}: {v}" for k, v in checks.items()))
    return 0 if checks["ok"] else 1
