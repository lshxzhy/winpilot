"""Install in a checkout-local virtual environment and build native helpers."""

import os
from pathlib import Path
import subprocess
import sys
import venv


def main():
    if sys.platform != "win32" or sys.version_info < (3, 12) or sys.maxsize <= 2**32:
        raise SystemExit("Use Windows x64 and 64-bit Python 3.12 or later.")
    windows = Path(os.environ["WINDIR"])
    if not (windows / "Microsoft.NET/Framework64/v4.0.30319/csc.exe").is_file():
        raise SystemExit("The .NET Framework 4.x C# compiler is required.")
    root = Path(__file__).resolve().parents[1]
    if sys.prefix == sys.base_prefix:
        env = root / ".venv"
        venv.create(env, with_pip=True)
        python = env / "Scripts/python.exe"
    else:
        python = Path(sys.executable)
    if os.getenv("WINPILOT_DATA_DIR"):
        os.environ["WINPILOT_DATA_DIR"] = str(Path(os.environ["WINPILOT_DATA_DIR"]).resolve())
    subprocess.run([python, "-m", "pip", "install", "-e", ".[browser]"], cwd=root, check=True)
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", root / "scripts/build_native.ps1"],
        cwd=root,
        check=True,
    )
    subprocess.run([python, "-m", "winpilot.cli.doctor"], check=True)


if __name__ == "__main__":
    main()
