"""Private, on-demand WGC worker. No pixel files, no network endpoints."""

import atexit
import json
import subprocess
import threading
import time
import uuid

import win32event

from winpilot.contract.schema import LIMIT, decode
from winpilot.core.pipe import security


class _Child:
    def __init__(self):
        from winpilot.core.workers import executable

        key = uuid.uuid4().hex
        name = "Local\\winpilot-mcp.Frames." + key
        self.stop = win32event.CreateEvent(security(), True, False, name)
        self.ack = win32event.CreateEvent(security(), True, False, name + ".cleared")
        self.proc = subprocess.Popen(
            [executable("Observe"), "--daemon", "--event", key],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

    def rpc(self, packet):
        # One outstanding read. Buffered blocking reads keep a 4 KiB anonymous
        # pipe draining at full speed. A deadline kills a wedged UIA provider.
        p = self.proc
        timer = threading.Timer(4, p.kill)
        timer.daemon = True
        timer.start()
        try:
            p.stdin.write(json.dumps(packet, separators=(",", ":")).encode() + b"\n")
            p.stdin.flush()
            line = p.stdout.readline(LIMIT + 2)
            if not line.endswith(b"\n"):
                raise BrokenPipeError("FRAME_UNAVAILABLE")
            return decode(line[:-1])
        finally:
            timer.cancel()
            timer.join(timeout=1.0)

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(0.25)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()
            self.proc.wait(0.5)
        self.proc.stdout.close()


class FramePool:
    def __init__(self):
        self._rpc = threading.Lock()
        self._state = threading.Lock()
        self._child = None
        self._epoch = 0
        self.frozen = False
        self.failed = False

    def interrupt(self):
        """Close the Python outlet first. Never queue behind capture, spawn or UIA."""
        start = time.perf_counter()
        with self._state:
            self.frozen = True
            self._epoch += 1
            child = self._child
            if child and child.proc.poll() is None:
                win32event.SetEvent(child.stop)
            else:
                child = None
            return start, self._epoch, child

    def finish(self, ticket, *, resume=False):
        start, epoch, child = ticket
        ok = True
        if child:
            remaining = max(0, int((start + 0.050 - time.perf_counter()) * 1000))
            ok = win32event.WaitForSingleObject(child.ack, remaining) == win32event.WAIT_OBJECT_0
            if not ok:
                child.proc.kill()
        with self._state:
            self.failed |= not ok
            if epoch == self._epoch and resume and not self.failed:
                self.frozen = False
            return not self.failed

    def freeze(self):
        return self.finish(self.interrupt())

    def thaw(self):
        """Only the trusted owner may resume after a confirmed purge."""
        with self._state:
            if self.failed or (
                self._child
                and self._child.proc.poll() is None
                and win32event.WaitForSingleObject(self._child.ack, 0) != 0
            ):
                raise ValueError("NOT_CLEARED")
            self.frozen = False

    def _check(self, epoch):
        if self.frozen or epoch != self._epoch:
            raise ValueError("SENSITIVE")

    def _request(self, packet):
        epoch = self._epoch
        self._check(epoch)
        with self._rpc:
            self._check(epoch)
            child = self._child
            if child and (
                child.proc.poll() is not None or win32event.WaitForSingleObject(child.stop, 0) == 0
            ):
                child.close()
                child = self._child = None
            if child is None:
                child = _Child()
                with self._state:
                    self._child = child
                    if epoch != self._epoch:
                        win32event.SetEvent(child.stop)
                    self._check(epoch)
            try:
                result = child.rpc(packet)
            except Exception as exc:
                # Any interrupted exchange may have unread bytes. Detach before
                # teardown, even when closing the damaged transport also fails.
                with self._state:
                    self._child = None
                child.close()
                self._check(epoch)
                if isinstance(exc, (OSError, ValueError)):
                    raise ValueError("FRAME_UNAVAILABLE") from exc
                raise
            self._check(epoch)
            if result.get("ok") is not True:
                raise ValueError(result.get("code", "FRAME_UNAVAILABLE"))
            return result

    def capture(self, target, regions=None, since_100ns=0, *, proof=None, op_id=None):
        """Return one source timestamp and 1–8 ordered unscaled BGRA crop hashes/previews."""
        from winpilot.core.workers import IDENTITY

        epoch = self._epoch
        if type(since_100ns) is not int or not 0 <= since_100ns < 2**63:
            raise ValueError("SINCE")
        if regions is not None and not (
            isinstance(regions, (list, tuple))
            and 1 <= len(regions) <= 8
            and all(
                isinstance(r, (list, tuple))
                and len(r) == 4
                and all(type(x) is int and 0 <= x < 2**31 for x in r)
                and r[2]
                and r[3]
                for r in regions
            )
        ):
            raise ValueError("REGION")
        if proof is not None and (
            proof not in ("source", "pointer", "digest")
            or since_100ns
            or (regions is None) != (proof == "source")
        ):
            raise ValueError("MODE")
        packet = {k: target[k] for k in IDENTITY}
        if op_id is not None:
            packet["op_id"] = op_id
        if proof is not None:
            packet["proof"] = proof
        obj = self._request(dict(packet, op="frame", regions=regions, since_100ns=since_100ns))
        if any(obj.get(k) != packet[k] for k in IDENTITY):
            raise ValueError("TARGET_CHANGED")
        obj.pop("title", None)
        stamp = obj["source_100ns"]
        if type(stamp) is not int or stamp <= since_100ns:
            raise ValueError("NO_NEW_FRAME")
        expected = [] if proof == "source" else regions or [[0, 0, obj["width"], obj["height"]]]
        if len(obj["regions"]) != len(expected):
            raise ValueError("REGION")
        for box, part in zip(expected, obj["regions"]):
            if part["source_100ns"] != stamp or part["region"] != list(box):
                raise ValueError("FRAME_UNAVAILABLE")
            if proof:
                if set(part) != {"region", "region_sha256", "source_100ns"}:
                    raise ValueError("FRAME_UNAVAILABLE")
            else:
                part["preview"] = tuple(part["preview"])
        # Timers are diagnostic metadata, never part of the view signature.
        if op_id is None:
            for key in ("timing_ms", "op_id", "stream"):
                obj.pop(key, None)
        elif obj.get("op_id") != op_id:
            raise ValueError("FRAME_UNAVAILABLE")
        if proof != "source":
            obj.pop("unchanged", None)
        obj.pop("ok")
        obj["uia"] = []
        self._check(epoch)
        return obj

    def close(self):
        with self._rpc:
            if self._child:
                self._child.close()
                self._child = None


pool = FramePool()
atexit.register(pool.close)
