#!/usr/bin/env python3
# scripts/pull_model.py
"""Pull the VibeScan model into a local Ollama. Standard library only.

Usage: pull_model.py [--url http://127.0.0.1:11434] [--tier auto|7b|1.5b] [--timeout SECONDS]

Chooses the model tier from total RAM (>= 15 GiB -> qwen2.5-coder:7b, else qwen2.5-coder:1.5b),
streams POST /api/pull printing one progress line per change, and prints `MODEL=<tag>` as the
last line on success.

Exit codes: 0 ok, 2 Ollama unreachable, 3 the pull reported an error, the stream stalled or was
interrupted, or it never reported success (re-running resumes a partial download).
"""

from __future__ import annotations

import argparse
import ctypes
import http.client
import json
import platform
import subprocess
import sys
import urllib.error
import urllib.request

MODEL_7B = "qwen2.5-coder:7b"
MODEL_SMALL = "qwen2.5-coder:1.5b"
GIB = 1024**3
TIER_THRESHOLD_BYTES = 15 * GIB
DEFAULT_URL = "http://127.0.0.1:11434"
# Every call goes to 127.0.0.1 / localhost: an empty ProxyHandler bypasses system, registry and
# environment proxies (HTTP_PROXY and friends), which would otherwise swallow loopback traffic.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class PullError(Exception):
    """Ollama answered but the pull failed."""


class PullInterrupted(PullError):
    """Ollama answered, but the progress stream stalled or the connection dropped mid-pull."""


class OllamaUnreachable(Exception):
    """No Ollama answered at the given URL."""


def parse_meminfo(text: str) -> int:
    for line in text.splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) * 1024
    return 0


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_uint32),
        ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


def _windows_ram_bytes() -> int:
    try:
        status = _MemoryStatusEx()
        status.dwLength = ctypes.sizeof(_MemoryStatusEx)
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        if kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.ullTotalPhys)
    except (AttributeError, OSError):
        pass
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return int(proc.stdout.strip() or 0)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return 0


def total_ram_bytes() -> int:
    """Total physical RAM in bytes, or 0 when it cannot be determined."""
    system = platform.system()
    if system == "Linux":
        try:
            with open("/proc/meminfo", encoding="ascii", errors="replace") as fh:
                return parse_meminfo(fh.read())
        except OSError:
            return 0
    if system == "Darwin":
        try:
            proc = subprocess.run(
                ["sysctl", "-n", "hw.memsize"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return int(proc.stdout.strip() or 0)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return 0
    if system == "Windows":
        return _windows_ram_bytes()
    return 0


def choose_tier(total_bytes: int, requested: str = "auto") -> str:
    if requested == "7b":
        return MODEL_7B
    if requested == "1.5b":
        return MODEL_SMALL
    return MODEL_7B if total_bytes >= TIER_THRESHOLD_BYTES else MODEL_SMALL


def _format_event(event: dict) -> str:
    status = str(event.get("status", ""))
    total = event.get("total")
    completed = event.get("completed")
    if isinstance(total, int) and total > 0 and isinstance(completed, int):
        pct = min(100, completed * 100 // total)
        return f"{status} {pct:3d}% ({completed // (1024 * 1024)} / {total // (1024 * 1024)} MiB)"
    return status


def pull(url: str, tag: str, *, timeout: float, out=sys.stdout) -> None:
    """Stream POST /api/pull; raise PullError on an error line or a missing success."""
    body = json.dumps({"model": tag, "stream": True}).encode()
    req = urllib.request.Request(
        f"{url}/api/pull",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    last_line = ""
    saw_success = False
    try:
        resp = _OPENER.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise PullError(f"HTTP {exc.code} from {url}/api/pull: {detail}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise OllamaUnreachable(f"cannot reach Ollama at {url}: {exc}") from exc
    try:
        with resp:
            for raw in resp:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    event = json.loads(raw)
                except ValueError:  # JSONDecodeError and UnicodeDecodeError
                    continue
                if not isinstance(event, dict):
                    continue
                if "error" in event:
                    raise PullError(str(event["error"]))
                line = _format_event(event)
                if line and line != last_line:
                    print(f"[pull] {line}", file=out, flush=True)
                    last_line = line
                if event.get("status") == "success":
                    saw_success = True
    except (OSError, TimeoutError, http.client.HTTPException) as exc:
        raise PullInterrupted(
            f"the pull stream stalled or was interrupted ({exc}); "
            "run setup again, the download resumes where it stopped"
        ) from exc
    if not saw_success:
        raise PullError("the pull stream ended without reporting success")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pull the VibeScan model into a local Ollama (stdlib only)."
    )
    parser.add_argument("--url", default=DEFAULT_URL, help="Ollama base URL (default %(default)s)")
    parser.add_argument("--tier", choices=["auto", "7b", "1.5b"], default="auto")
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="seconds to wait for each streamed progress line",
    )
    args = parser.parse_args(argv)
    url = args.url.rstrip("/")
    total = total_ram_bytes()
    tag = choose_tier(total, args.tier)
    print(f"[pull] total RAM {total / GIB:.1f} GiB -> model {tag}", flush=True)
    try:
        pull(url, tag, timeout=args.timeout)
    except OllamaUnreachable as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 2
    except PullError as exc:
        print(f"ERROR: pull of {tag} failed: {exc}", file=sys.stderr, flush=True)
        return 3
    print(f"MODEL={tag}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
