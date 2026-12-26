"""Inventory only installed browsers. Do not read or clone the user's profile."""

import json
import os
import re
from pathlib import Path
import subprocess
import threading
import time
import winreg


from winpilot.web.static import Blocked

from winpilot.core.endpoints import ROOT as INSTALL

BROWSERS = {
    "msedge": ("Microsoft\\Edge", "msedge.exe", "Microsoft Corporation"),
    "chrome": ("Google\\Chrome", "chrome.exe", "Google LLC"),
}
_SIG_LOCK = threading.Lock()
_SIG_CACHE = {}
_SIG_INFLIGHT = {}
_SIG_TTL_S = 60.0


def _sig_key(path):
    try:
        st = path.stat()
        return (str(path), st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def _run_signature_query(path):
    ps = (
        Path(os.environ.get("SystemRoot") or os.environ.get("WINDIR") or Path("/Windows").resolve())
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    cmd = """$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8;
    $s=Get-AuthenticodeSignature -LiteralPath $env:WINPILOT_MCP_BINARY;
    @{version=(Get-Item -LiteralPath $env:WINPILOT_MCP_BINARY).VersionInfo.ProductVersion;
    signature=$s.Status.ToString(); signer=$s.SignerCertificate.Subject}|ConvertTo-Json -Compress"""
    out = subprocess.check_output(
        [ps, "-NoProfile", "-NonInteractive", "-Command", cmd],
        env=os.environ | {"WINPILOT_MCP_BINARY": str(path), "PSModulePath": str(ps.parent / "Modules")},
        timeout=25,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    text = out.decode("utf-8-sig").strip()
    if text.startswith("{"):
        return json.loads(text), True
    return {"version": "", "signature": "Valid" if text else "UnknownError", "signer": text}, False


def read_signature(path):
    key = _sig_key(path)
    if key is None:
        signed, _ = _run_signature_query(path)
        return signed
    now = time.monotonic()
    with _SIG_LOCK:
        cached = _SIG_CACHE.get(key)
        if cached is not None:
            expires, val = cached
            if now < expires:
                return dict(val)
            del _SIG_CACHE[key]
        entry = _SIG_INFLIGHT.get(key)
        if entry is None:
            entry = (threading.Event(), [None], [None])
            _SIG_INFLIGHT[key] = entry
            leader = True
        else:
            leader = False
    if not leader:
        done, val_box, err_box = entry
        done.wait()
        if err_box[0] is not None:
            raise err_box[0]
        return dict(val_box[0])
    done, val_box, err_box = entry
    try:
        signed, structured = _run_signature_query(path)
        val_box[0] = signed
        # Cache only verified structured Valid results whose file stat did not change mid-check;
        # never cache transient or non-Valid outcomes (e.g. UnknownError).
        if (
            structured
            and signed.get("signature") == "Valid"
            and signed.get("signer")
            and _sig_key(path) == key
        ):
            with _SIG_LOCK:
                if len(_SIG_CACHE) >= 64:
                    _SIG_CACHE.clear()
                _SIG_CACHE[key] = (time.monotonic() + _SIG_TTL_S, dict(signed))
        return dict(signed)
    except BaseException as exc:
        err_box[0] = exc
        raise
    finally:
        with _SIG_LOCK:
            if _SIG_INFLIGHT.get(key) is entry:
                del _SIG_INFLIGHT[key]
        done.set()


_read_signature = read_signature


def publisher_matches(subject, publisher):
    # Split only at unquoted, unescaped RDN boundaries. Do not accept a CN
    # embedded in the quoted value of a different attribute or a duplicate CN.
    if not subject:
        return False
    parts = re.findall(r'(?:[^,"\\]|\\.|"(?:[^"]|"")*")+', subject)
    names = [
        value.strip()
        for part in parts
        for key, _, value in [part.partition("=")]
        if key.strip().upper() == "CN"
    ]
    return names == [publisher] or names == [f'"{publisher}"']


def inventory(channel):
    vendor, binary, publisher = BROWSERS[channel]
    policies = {}
    for hive, prefix in ((winreg.HKEY_LOCAL_MACHINE, "machine"), (winreg.HKEY_CURRENT_USER, "user")):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, "SOFTWARE\\Policies\\" + vendor, 0, winreg.KEY_READ | view) as key:
                    for name in (
                        "RemoteDebuggingAllowed",
                        "DeveloperToolsAvailability",
                        "DeveloperToolsDisabled",
                        "UserDataDir",
                        "HeadlessMode",
                        "ScreenCaptureAllowed",
                        "StartupBoostEnabled",
                        "BrowserSignin",
                    ):
                        try:
                            value, _ = winreg.QueryValueEx(key, name)
                        except FileNotFoundError:
                            continue
                        policies[f"{prefix}.{view}.{name}"] = "configured" if name == "UserDataDir" else value
            except FileNotFoundError:
                pass
    denied = any(
        (k.endswith("RemoteDebuggingAllowed") and v != 1)
        or (k.endswith("DeveloperToolsAvailability") and v == 2)
        or (k.endswith("DeveloperToolsDisabled") and v)
        or k.endswith("UserDataDir")
        for k, v in policies.items()
    )
    info = dict(channel=channel, policies=policies, installed=False, denied=denied)
    # Match Playwright's Windows channel search order.
    for root in (
        os.environ.get("PROGRAMFILES") or Path("/Program Files").resolve(),
        os.environ.get("PROGRAMFILES(X86)") or Path("/Program Files (x86)").resolve(),
        INSTALL.parent.parent,
    ):
        path = Path(root) / vendor / "Application" / binary
        if not path.is_file():
            continue
        signed = _read_signature(path)
        trusted = signed["signature"] == "Valid" and publisher_matches(signed["signer"], publisher)
        return info | signed | dict(installed=True, trusted=trusted, path=str(path))
    return info


def approved(info):
    if not info["installed"] or not info["trusted"] or info["denied"]:
        raise Blocked("BROWSER_POLICY", "Check installation, signature and browser policy.")
    return info["path"]
