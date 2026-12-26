"""Cold start only on ERROR_FILE_NOT_FOUND, never on a lost response."""

from contextlib import closing
import sys
import subprocess
import time

import pywintypes
import win32event as event

from winpilot.contract.schema import tick
from winpilot.core.pipe import BASE, ME, connect, security

from winpilot.core.endpoints import HOME, SUFFIX

MUTEX = rf"Local\winpilot-mcp.Bootstrap.{ME[2]}.{ME[1]}" + SUFFIX


def launch():
    log = HOME / "state/winpilot-mcp.daemon.log"
    log.parent.mkdir(exist_ok=True, parents=True)
    # No console, no inherited MCP stdio, no arguments or browser data in logs.
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = subprocess.SW_HIDE
    with log.open("ab") as out:
        return subprocess.Popen(
            [sys.executable, "-I", "-B", "-m", "winpilot.core.daemon"],
            cwd=HOME,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=out,
            close_fds=True,
            startupinfo=startup,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )


def ready(deadline):
    if ME[3]:
        raise PermissionError
    end = min(deadline, tick() + 5000)
    with closing(event.CreateMutex(security(), False, MUTEX)) as lock:
        if event.WaitForSingleObject(lock, max(0, end - tick())) not in (
            event.WAIT_OBJECT_0,
            event.WAIT_ABANDONED,
        ):
            raise TimeoutError
        child = None
        try:
            while tick() < end:
                try:
                    return connect(BASE, end)
                except pywintypes.error as e:
                    if e.winerror != 2:
                        raise
                if child is None:
                    child = launch()
                elif child.poll() is not None:
                    raise OSError("START_FAILED")
                time.sleep(0.012)
            raise TimeoutError
        finally:
            event.ReleaseMutex(lock)
            if child and child.poll() is None:
                # Let subprocess reap the detached process on exit, not on the MCP call path.
                import threading

                threading.Thread(target=child.wait, daemon=True).start()
