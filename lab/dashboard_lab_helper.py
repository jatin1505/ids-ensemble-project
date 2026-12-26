#!/usr/bin/python3
"""Root-owned, fixed-command helper for the local isolated IDS lab."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

LAB_DIR = Path("/usr/local/lib/ids-ensemble/lab")
CAPTURE_SCRIPT = LAB_DIR / "live_feed.sh"
PID_FILE = Path("/run/ids-ensemble-live-feed.pid")
LOG_FILE = Path("/run/ids-ensemble-live-feed.log")
FIFO = Path("/tmp/ids-live.fifo")
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def _run_script(name: str, timeout: int) -> None:
    script = LAB_DIR / name
    result = subprocess.run(
        ["/usr/bin/bash", str(script)],
        cwd="/",
        env={"PATH": PATH, "HOME": "/root", "OFFLOADS": "off"},
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        check=False,
    )
    if result.stdout:
        print(result.stdout, end="")
    if result.returncode:
        raise RuntimeError(f"{name} exited with status {result.returncode}")


def _capture_pid() -> int | None:
    try:
        pid = int(PID_FILE.read_text().strip())
    except (FileNotFoundError, ValueError):
        return None
    try:
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
    except FileNotFoundError:
        PID_FILE.unlink(missing_ok=True)
        return None
    if len(argv) < 2 or argv[1].decode(errors="replace") != str(CAPTURE_SCRIPT):
        PID_FILE.unlink(missing_ok=True)
        return None
    return pid


def _namespace_up(name: str) -> bool:
    return subprocess.run(
        ["ip", "netns", "exec", name, "true"],
        env={"PATH": PATH},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0


def _stop_capture() -> bool:
    pid = _capture_pid()
    if pid is None:
        return False
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        PID_FILE.unlink(missing_ok=True)
        return False
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        if _capture_pid() is None:
            break
        time.sleep(0.1)
    else:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    PID_FILE.unlink(missing_ok=True)
    try:
        if FIFO.is_fifo():
            FIFO.unlink()
    except FileNotFoundError:
        pass
    return True


def _status() -> dict:
    return {
        "lab_up": _namespace_up("lab-s") and _namespace_up("lab-t"),
        "capture_running": _capture_pid() is not None,
    }


def _start_capture() -> None:
    if not (_namespace_up("lab-s") and _namespace_up("lab-t")):
        raise RuntimeError("Start the isolated lab before starting packet capture.")
    if _capture_pid() is not None:
        raise RuntimeError("Packet capture is already running.")
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("wb", buffering=0) as log:
        os.chmod(LOG_FILE, 0o600)
        process = subprocess.Popen(
            ["/usr/bin/bash", str(CAPTURE_SCRIPT)],
            cwd="/",
            env={
                "PATH": PATH,
                "HOME": "/root",
                "SUDO_USER": os.environ.get("SUDO_USER", ""),
                "NS": "lab-s",
                "IFACE": "veth-s",
                "IDS_FIFO": str(FIFO),
            },
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    temporary_pid = PID_FILE.with_suffix(".tmp")
    temporary_pid.write_text(f"{process.pid}\n")
    temporary_pid.chmod(0o600)
    temporary_pid.replace(PID_FILE)

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if process.poll() is not None:
            detail = LOG_FILE.read_text(errors="replace")[-2000:]
            PID_FILE.unlink(missing_ok=True)
            if FIFO.is_fifo():
                FIFO.unlink(missing_ok=True)
            raise RuntimeError(f"Capture process exited early: {detail}")
        if FIFO.is_fifo():
            return
        time.sleep(0.05)
    _stop_capture()
    raise RuntimeError("Capture did not create its FIFO before the startup deadline.")


def main() -> int:
    actions = {
        "status",
        "lab-up",
        "lab-down",
        "capture-start",
        "capture-stop",
    }
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        print("Usage: ids-ensemble-labctl {status|lab-up|lab-down|capture-start|capture-stop}", file=sys.stderr)
        return 2
    action = sys.argv[1]
    try:
        if action == "status":
            print(json.dumps(_status()))
        elif action == "lab-up":
            _run_script("lab_up.sh", timeout=90)
        elif action == "lab-down":
            _stop_capture()
            _run_script("lab_down.sh", timeout=30)
        elif action == "capture-start":
            _start_capture()
        else:
            _stop_capture()
        return 0
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
