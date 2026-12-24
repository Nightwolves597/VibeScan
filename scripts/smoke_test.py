#!/usr/bin/env python3
"""End-to-end smoke test run by setup: start the backend, upload flask-vibe, Full scan, check.

Standard library only. Exit 0 and prints SMOKE OK when the scan finds the expected categories;
exit 1 with "SMOKE FAILED at <step>: <reason>" otherwise. Always stops the server it started.
The server runs against a throw-away data directory (removed afterwards) unless --data-dir is
given, so the smoke scan never writes into the user's real data/. The real capabilities.json (from
VIBESCAN_DATA_DIR or <repo>/data) is copied into it so the gate sees what setup probed; the rules
are read from the repo (backend/rules), so nothing else is needed.

When capabilities.json says Semgrep is available and the vendored rule packs are present, the scan
must report Semgrep as "ran" having kept at least SEMGREP_MIN results; missing packs only warn.
--check-egress: the backend's scanner children get a loopback proxy sink as their only proxy, and
the run fails when anything connected to it (EGRESS OK / EGRESS FAILED after the smoke result).
Only connections that reached it by SMOKE OK count (R107): the extras run afterwards, and the
this-computer network check probes every loopback listener, this sink included; each extra's own
sink and job judge its traffic.

--network / --email run a lane's extra check after SMOKE OK (contract R91); --check-egress implies
both. A lane registers its check in EXTRA_SMOKES; an explicitly requested extra that is not
registered fails ("not in this build"), an implied one is skipped. An extra's sink starts before
the backend (its address goes into the extra's env variable), and any packet it saw fails the run.
Extras run email first and network LAST (R108): the this-computer network check connects to every
local listener, the other extras' sinks included, so each extra's sink is frozen when that extra
reports OK and later packets are reported as "not counted".
"""

import argparse
import contextlib
import http.client
import json
import os
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE = REPO_ROOT / "backend" / "tests" / "fixtures" / "projects" / "flask-vibe"
EXPECTED_CATEGORIES = ("injection", "exposure", "protocols", "payload_svg")
MIN_TOTAL = 8
SEMGREP_MIN = 5
RULES_WARN = "SMOKE WARN: Semgrep rules are missing; run setup again while online"
VENDOR_PACKS = ("default", "nodejsscan")
CHILD_PROXY_ENV = "VIBESCAN_CHILD_PROXY_FOR_TESTS"
SINK_READ_TIMEOUT_S = 2.0
SINK_FIRST_BYTES = 256
SINK_REFUSAL = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
HEADERS = {"X-VibeScan": "1", "Accept": "application/json"}
POLL_S = 1.0
CAPABILITIES_FILE = "capabilities.json"
# Every request goes to the local backend: never through HTTP_PROXY or the Windows registry proxy
# (its <local> bypass does not match 127.0.0.1).
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class SmokeFailure(Exception):
    def __init__(self, step: str, reason: str) -> None:
        super().__init__(f"{step}: {reason}")
        self.step = step
        self.reason = reason


EXTRA_SMOKE_NAMES = ("network", "email")
NOT_IN_BUILD = "not in this build"


@dataclass(frozen=True)
class ExtraSmoke:
    """A lane's extra smoke check (contract R91).

    `run(base_url, timeout_s)` drives the running backend and returns its result;
    `check(result, backend_port)` lists the problems (none: OK). `sink()` is a context manager
    started before the backend whose `.address` goes into the backend's `env` variable; its
    `.datagrams + .connections` must stay 0."""

    run: Callable[[str, float], object]
    check: Callable[[object, int], list[str]] | None = None
    sink: Callable[[], Any] | None = None
    env: str | None = None


# Lanes add one `EXTRA_SMOKES["<name>"] = ExtraSmoke(...)` line each (keys from EXTRA_SMOKE_NAMES).
EXTRA_SMOKES: dict[str, ExtraSmoke] = {}


def venv_python(repo_root: Path) -> Path:
    if sys.platform == "win32":
        return repo_root / "backend" / ".venv" / "Scripts" / "python.exe"
    return repo_root / "backend" / ".venv" / "bin" / "python"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def zip_dir(src: Path, dest: Path) -> Path:
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(src.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(src).as_posix())
    return dest


def build_multipart(field: str, filename: str, data: bytes) -> tuple[bytes, str]:
    boundary = "vibescan" + uuid.uuid4().hex
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
        "Content-Type: application/zip\r\n\r\n"
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    return head + data + tail, f"multipart/form-data; boundary={boundary}"


def request(
    method: str,
    url: str,
    *,
    data: bytes | None = None,
    content_type: str | None = None,
    timeout: float = 30,
) -> tuple[int, object]:
    headers = dict(HEADERS)
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with OPENER.open(req, timeout=timeout) as resp:  # noqa: S310 - loopback only
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        return status, json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        return status, raw.decode("utf-8", errors="replace")


def wait_for_health(base: str, timeout_s: float = 60, proc=None) -> dict:
    deadline = time.monotonic() + timeout_s
    last = "no answer yet"
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise SmokeFailure(
                "health", f"the backend exited with code {proc.returncode} before it answered"
            )
        try:
            status, body = request("GET", f"{base}/api/health", timeout=3)
            if status == 200 and isinstance(body, dict):
                return body
            last = f"HTTP {status}: {body}"
        except (urllib.error.URLError, OSError, TimeoutError, http.client.HTTPException) as exc:
            last = str(exc)
        time.sleep(0.5)
    raise SmokeFailure("health", f"{base}/api/health did not answer in {timeout_s:.0f} s ({last})")


def start_backend(
    python: Path, port: int, data_dir: Path | None, extra_env: dict[str, str] | None = None
) -> subprocess.Popen:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if data_dir is not None:
        env["VIBESCAN_DATA_DIR"] = str(data_dir)
    env.update(extra_env or {})
    argv = [
        str(python),
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
    ]
    kwargs: dict = {"cwd": str(REPO_ROOT / "backend"), "env": env, "stdin": subprocess.DEVNULL}
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    return subprocess.Popen(argv, **kwargs)  # noqa: S603 - fixed argv, our own venv


def stop_backend(proc) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=15)


def check_summary(summary) -> list[str]:
    if not isinstance(summary, dict) or not summary:
        return ["scan finished without a summary"]
    problems: list[str] = []
    total = int(summary.get("total") or 0)
    if total < MIN_TOTAL:
        problems.append(f"total {total} < {MIN_TOTAL} findings")
    by_category = summary.get("by_category") or {}
    for cat in EXPECTED_CATEGORIES:
        if int(by_category.get(cat) or 0) < 1:
            problems.append(f"category {cat} has no findings")
    return problems


def rules_present(repo_root: Path) -> bool:
    """True when the vendored Semgrep manifest exists and lists both packs."""
    manifest = repo_root / "backend" / "rules" / "vendor" / "manifest.json"
    try:
        packs = json.loads(manifest.read_text(encoding="utf-8"))["packs"]
        return all(pack in packs for pack in VENDOR_PACKS)
    except (OSError, ValueError, KeyError, TypeError):
        return False


def check_semgrep(
    summary: dict, expected: bool, rules_present: bool
) -> tuple[list[str], list[str]]:
    """(problems, warnings) for the Semgrep part of a finished scan's summary.

    Nothing is checked when setup found no Semgrep; missing rule packs only warn."""
    if not expected:
        return [], []
    if not rules_present:
        return [], [RULES_WARN]
    scanner = summary.get("scanner") if isinstance(summary, dict) else None
    semgrep = scanner.get("semgrep") if isinstance(scanner, dict) else None
    semgrep = semgrep if isinstance(semgrep, dict) else {}
    status = semgrep.get("status") or "missing"
    if status != "ran":
        skip_code = semgrep.get("skip_code")
        detail = f" ({skip_code})" if skip_code else ""
        errors = semgrep.get("errors")
        if isinstance(errors, list) and errors:
            detail += f": {str(errors[0])[:300]}"
        return [f"semgrep status {status}{detail}, expected ran"], []
    # Count what Semgrep kept (summary.scanner.semgrep.results_kept), not by_tool.semgrep: rows
    # Bandit also found stay Bandit-primary after the cross-tool merge, so by_tool.semgrep is 1 on
    # flask-vibe although Semgrep kept 17 results. Older summaries without it fall back to by_tool.
    kept = semgrep.get("results_kept")
    count = kept if type(kept) is int else _tool_count(summary, "semgrep")
    if count < SEMGREP_MIN:
        return [f"semgrep produced {count} finding(s), expected at least {SEMGREP_MIN}"], []
    return [], []


def _tool_count(summary: dict, tool: str) -> int:
    by_tool = summary.get("by_tool") if isinstance(summary, dict) else None
    try:
        return int((by_tool if isinstance(by_tool, dict) else {}).get(tool) or 0)
    except (TypeError, ValueError):
        return 0


def counts_line(summary: dict) -> str:
    try:
        corroborated = int(summary.get("corroborated") or 0)
    except (TypeError, ValueError):
        corroborated = 0
    bandit, semgrep = _tool_count(summary, "bandit"), _tool_count(summary, "semgrep")
    return f"[smoke] bandit={bandit} semgrep={semgrep} corroborated={corroborated}"


class _SinkHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn = self.request
        conn.settimeout(SINK_READ_TIMEOUT_S)
        data = b""
        try:
            while len(data) < SINK_FIRST_BYTES and b"\r\n" not in data:
                chunk = conn.recv(SINK_FIRST_BYTES - len(data))
                if not chunk:
                    break
                data += chunk
        except OSError:
            pass
        host, port = self.client_address[:2]
        self.server.sink._record(f"{host}:{port}", data[:SINK_FIRST_BYTES])
        try:
            conn.sendall(SINK_REFUSAL)
        except OSError:
            pass


class _SinkServer(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, sink: "ConnectSink") -> None:
        super().__init__(("127.0.0.1", 0), _SinkHandler)
        self.sink = sink

    def process_request(self, request, client_address) -> None:
        self.sink._begin()
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.sink._end()


class ConnectSink:
    """A loopback proxy that records every connection and refuses it with 403.

    Scanner children get it as their only proxy (VIBESCAN_CHILD_PROXY_FOR_TESTS), so any outbound
    attempt from their Python layers lands here instead of on the network."""

    def __init__(self) -> None:
        self.connections: list[tuple[str, bytes]] = []
        self._cutoff: int | None = None
        self._lock = threading.Lock()
        self._in_flight = 0
        self._server = _SinkServer(self)
        self.port: int = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
        )

    def _begin(self) -> None:
        with self._lock:
            self._in_flight += 1

    def _end(self) -> None:
        with self._lock:
            self._in_flight -= 1

    def _record(self, peer: str, first: bytes) -> None:
        with self._lock:
            self.connections.append((peer, first))

    def _drain(self) -> None:
        deadline = time.monotonic() + SINK_READ_TIMEOUT_S + 1
        while time.monotonic() < deadline:
            with self._lock:
                if self._in_flight <= 0:
                    return
            time.sleep(0.05)

    def freeze(self) -> None:
        """Count only the connections seen so far (R107). Called at SMOKE OK, before the extras:
        in-flight reads finish first, so a code-scan connection still being read is kept."""
        self._drain()
        with self._lock:
            self._cutoff = len(self.connections)

    def late(self) -> int:
        """How many connections arrived after freeze() (not counted as code-scan egress)."""
        with self._lock:
            return 0 if self._cutoff is None else len(self.connections) - self._cutoff

    def targets(self) -> list[str]:
        """Where each counted connection wanted to go, from its first request line."""
        with self._lock:
            connections = list(self.connections[: self._cutoff])
        return [_target(peer, first) for peer, first in connections]

    def __enter__(self) -> "ConnectSink":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> bool:
        self._server.shutdown()
        self._drain()
        self._server.server_close()
        self._thread.join(timeout=5)
        return False


def _target(peer: str, first: bytes) -> str:
    parts = first.split(b"\r\n", 1)[0].decode("latin-1").split()
    if len(parts) >= 2:
        if parts[0].upper() == "CONNECT":
            return parts[1]
        try:
            netloc = urlsplit(parts[1]).netloc
        except ValueError:
            netloc = ""
        if netloc:
            return netloc
    return peer


def run_smoke(base: str, fixture: Path, timeout_s: float) -> dict:
    with tempfile.TemporaryDirectory(prefix="vibescan-smoke-") as tmp:
        archive = zip_dir(fixture, Path(tmp) / "flask-vibe.zip")
        body, content_type = build_multipart("file", "flask-vibe.zip", archive.read_bytes())
    status, payload = request(
        "POST", f"{base}/api/uploads", data=body, content_type=content_type, timeout=120
    )
    if status != 201 or not isinstance(payload, dict) or "upload_id" not in payload:
        raise SmokeFailure("upload", f"HTTP {status}: {payload}")
    create = json.dumps(
        {
            "upload_id": payload["upload_id"],
            "mode": "full",
            "ai": {"triage": False, "review": False},
        }
    ).encode()
    status, payload = request(
        "POST", f"{base}/api/scans", data=create, content_type="application/json"
    )
    if status != 202 or not isinstance(payload, dict) or "scan_id" not in payload:
        raise SmokeFailure("create-scan", f"HTTP {status}: {payload}")
    scan_id = payload["scan_id"]
    deadline = time.monotonic() + timeout_s
    scan: dict = {}
    while time.monotonic() < deadline:
        status, scan = request("GET", f"{base}/api/scans/{scan_id}")
        if status != 200 or not isinstance(scan, dict):
            raise SmokeFailure("poll", f"HTTP {status}: {scan}")
        print(f"  scan {scan_id}: {scan.get('phase')} {scan.get('progress_pct')}%", flush=True)
        if scan.get("status") in ("done", "failed", "cancelled"):
            break
        time.sleep(POLL_S)
    else:
        raise SmokeFailure(
            "scan", f"not finished after {timeout_s:.0f} s (phase {scan.get('phase')})"
        )
    if scan.get("status") != "done":
        raise SmokeFailure("scan", f"status {scan.get('status')}: {scan.get('error')}")
    problems = check_summary(scan.get("summary"))
    if problems:
        raise SmokeFailure("summary", "; ".join(problems))
    return scan["summary"]


# -- --network (M5, contract R91) ----------------------------------------------------------------

NETWORK_FINISHED = ("done", "failed", "cancelled")
NETWORK_SEVERE = ("critical", "high")


def run_network_smoke(base: str, timeout_s: float) -> dict:
    """A this-computer network check of the running backend: the scan plus its findings."""
    status, wording = request("GET", f"{base}/api/attestations/network")
    if status != 200 or not isinstance(wording, dict) or "text_version" not in wording:
        raise ValueError(f"attestation text: HTTP {status}: {wording}")
    body = {
        "kind": "network",
        "target": {"mode": "this_machine"},
        "attestation": {
            "owned": True,
            "text_version": wording["text_version"],
            "retyped": None,
            "confirmed_public": False,
        },
    }
    status, payload = request(
        "POST", f"{base}/api/scans", data=json.dumps(body).encode(), content_type="application/json"
    )
    if status != 202 or not isinstance(payload, dict) or "scan_id" not in payload:
        raise ValueError(f"create network check: HTTP {status}: {payload}")
    scan_id = payload["scan_id"]
    deadline = time.monotonic() + timeout_s
    scan: dict = {}
    while time.monotonic() < deadline:
        status, scan = request("GET", f"{base}/api/scans/{scan_id}")
        if status != 200 or not isinstance(scan, dict):
            raise ValueError(f"poll network check: HTTP {status}: {scan}")
        print(f"  network {scan_id}: {scan.get('phase')} {scan.get('progress_pct')}%", flush=True)
        if scan.get("status") in NETWORK_FINISHED:
            break
        time.sleep(POLL_S)
    else:
        raise ValueError(f"network check not finished after {timeout_s:.0f} s")
    status, page = request("GET", f"{base}/api/scans/{scan_id}/findings?limit=500")
    if status != 200 or not isinstance(page, dict) or not isinstance(page.get("items"), list):
        raise ValueError(f"network findings: HTTP {status}: {page}")
    return {**scan, "findings": page["items"]}


def _net_rule(finding: dict) -> str:
    return str(finding.get("rule_id", "")).removeprefix("vibescan.net.")


def _net_evidence(finding: dict) -> dict:
    evidence = finding.get("evidence")
    return evidence if isinstance(evidence, dict) else {}


def check_network_result(result: dict, own_port: int) -> list[str]:
    """Problems with a this-computer check: not done; the backend's own port not listed as
    loopback-only; any critical or high finding on the backend's own port."""
    if result.get("status") != "done":
        return [f"network check {result.get('status')}: {result.get('error')}"]
    findings = [f for f in result.get("findings") or [] if isinstance(f, dict)]
    problems = []
    listed = any(
        str(entry).split(" ", 1)[0] == str(own_port)
        for f in findings
        if _net_rule(f) == "listeners_loopback"
        for entry in _net_evidence(f).get("observed") or []
    )
    if not listed:
        problems.append(f"port {own_port} is missing from the listeners_loopback row")
    for f in findings:
        if f.get("severity") in NETWORK_SEVERE and _net_evidence(f).get("port") == own_port:
            problems.append(
                f"{f.get('severity')} {_net_rule(f)} on port {own_port}: {f.get('title')}"
            )
    return problems


EXTRA_SMOKES["network"] = ExtraSmoke(run=run_network_smoke, check=check_network_result)


def _make_writable(func, path, _exc) -> None:
    """rmtree error hook: scan workspaces are made read-only, which blocks deleting their files."""
    parent = os.path.dirname(path)
    for target in (parent, path):
        try:
            os.chmod(target, stat.S_IRWXU)
        except OSError:
            pass
    func(path)


def remove_tree(path: Path) -> None:
    """Delete a data dir including read-only workspaces; never raises."""
    try:
        shutil.rmtree(path, onexc=_make_writable)
    except OSError as exc:
        print(f"[smoke] could not remove {path}: {exc}", file=sys.stderr, flush=True)


def real_data_dir() -> Path:
    """The data dir a normal run uses: VIBESCAN_DATA_DIR, else <repo>/data."""
    configured = os.environ.get("VIBESCAN_DATA_DIR")
    return Path(configured) if configured else REPO_ROOT / "data"


def seed_capabilities(source_dir: Path, dest_dir: Path) -> bool:
    """Copy setup's capabilities.json into the temporary data dir; False when there is none."""
    src = source_dir / CAPABILITIES_FILE
    try:
        if not src.is_file():
            return False
        shutil.copyfile(src, dest_dir / CAPABILITIES_FILE)
    except OSError as exc:
        print(f"[smoke] could not copy {src}: {one_line(exc)}", file=sys.stderr, flush=True)
        return False
    return True


def semgrep_expected(data_dir: Path) -> bool:
    """True when the capabilities.json in data_dir says Semgrep is available."""
    try:
        data = json.loads((data_dir / CAPABILITIES_FILE).read_text(encoding="utf-8"))
        return bool(data["semgrep"]["available"])
    except (OSError, ValueError, KeyError, TypeError):
        return False


def one_line(exc: BaseException) -> str:
    text = " ".join(str(exc).split()) or type(exc).__name__
    return text if len(text) <= 300 else text[:299] + "..."


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", default="auto", help="auto (default) or a port number")
    parser.add_argument(
        "--data-dir",
        default=None,
        help="data directory for the server (default: a temporary one, deleted afterwards)",
    )
    parser.add_argument("--timeout-s", type=float, default=600.0)
    parser.add_argument(
        "--check-egress",
        action="store_true",
        help="give scanner children a loopback proxy sink and fail when anything connects to it",
    )
    parser.add_argument(
        "--network", action="store_true", help="also run a this-computer network check (M5)"
    )
    parser.add_argument("--email", action="store_true", help="also run a pasted email check (M6)")
    return parser


def wanted_extras(args: argparse.Namespace) -> list[tuple[str, bool]]:
    """(name, explicitly requested) for every extra to run, in EXTRA_SMOKE_NAMES order."""
    return [
        (name, bool(getattr(args, name)))
        for name in EXTRA_SMOKE_NAMES
        if getattr(args, name) or args.check_egress
    ]


# R108: the network extra runs LAST, because its this-computer check connects to every local
# listener, the other extras' sinks included. A name not listed here runs first, in `wanted` order.
EXTRA_RUN_ORDER = ("email", "network")
# How long a sink's server thread gets to count a packet already sent before the sink is frozen.
SINK_SETTLE_S = 0.2


class SinkCut:
    """An extra's sink, judged at the end of its own extra (R108).

    `freeze()` runs when that extra reports OK: the packets seen so far count, later ones (another
    extra probing every listener) are `late()` and reported as not counted. Never frozen (the
    extra failed or never ran): every packet counts."""

    def __init__(self, sink: Any) -> None:
        self.sink = sink
        self._cut: int | None = None

    def _packets(self) -> int:
        return self.sink.datagrams + self.sink.connections

    def freeze(self) -> None:
        time.sleep(SINK_SETTLE_S)
        self._cut = self._packets()

    def counted(self) -> int:
        packets = self._packets()
        return packets if self._cut is None else min(packets, self._cut)

    def late(self) -> int:
        return 0 if self._cut is None else max(0, self._packets() - self._cut)


def _run_rank(item: tuple[str, bool]) -> int:
    return EXTRA_RUN_ORDER.index(item[0]) if item[0] in EXTRA_RUN_ORDER else -1


def run_extras(
    base: str,
    port: int,
    wanted: list[tuple[str, bool]],
    timeout_s: float,
    registry: Mapping[str, ExtraSmoke] | None = None,
    sinks: Mapping[str, SinkCut] | None = None,
) -> None:
    """Run each wanted extra against the backend at `base`, in EXTRA_RUN_ORDER (R108); raises
    SmokeFailure(name, reason). An extra's entry in `sinks` is frozen when that extra is OK."""
    registry = EXTRA_SMOKES if registry is None else registry
    sinks = {} if sinks is None else sinks
    for name, explicit in sorted(wanted, key=_run_rank):
        entry = registry.get(name)
        if entry is None:
            if explicit:
                raise SmokeFailure(name, NOT_IN_BUILD)
            print(f"[smoke] {name} skipped ({NOT_IN_BUILD})", flush=True)
            continue
        try:
            result = entry.run(base, timeout_s)
            problems = entry.check(result, port) if entry.check else []
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise SmokeFailure(name, one_line(exc)) from exc
        if problems:
            raise SmokeFailure(name, "; ".join(problems))
        cut = sinks.get(name)
        if cut is not None:
            cut.freeze()
        print(f"[smoke] {name} OK", flush=True)
        print(f"{name.upper()} OK", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.port != "auto" and not (args.port.isdigit() and 0 < int(args.port) < 65536):
        parser.error("--port must be 'auto' or a port number between 1 and 65535")
    port = free_port() if args.port == "auto" else int(args.port)
    wanted = wanted_extras(args)
    sinks: list[tuple[str, SinkCut]] = []
    connect = None
    with contextlib.ExitStack() as stack:
        env: dict[str, str] = {}
        try:
            for name, _explicit in wanted:
                entry = EXTRA_SMOKES.get(name)
                if entry is None or entry.sink is None:
                    continue
                sink = stack.enter_context(entry.sink())
                if entry.env:
                    env[entry.env] = sink.address
                sinks.append((name, SinkCut(sink)))
            if args.check_egress:
                connect = stack.enter_context(ConnectSink())
                env[CHILD_PROXY_ENV] = connect.url
        except OSError as exc:
            print(f"SMOKE FAILED at sink: {one_line(exc)}", flush=True)
            return 1
        code = smoke_gate(args, port, env or None, wanted, connect=connect, sinks=dict(sinks))
    for name, cut in sinks:
        late = cut.late()
        if late:
            note = f"[smoke] {name} sink: {late} packet(s) after {name.upper()} OK not counted"
            print(f"{note} (later extras)", flush=True)
        packets = cut.counted()
        if packets > 0:
            print(f"EGRESS FAILED: {packets} packet(s) to the {name} sink", flush=True)
            code = 1
    if connect is None:
        return code
    targets = connect.targets()
    late = connect.late()
    if late:
        note = f"[smoke] egress: {late} connection(s) after SMOKE OK not counted (extras)"
        print(note, flush=True)
    if not targets:
        print("EGRESS OK (0 connections)", flush=True)
        return code
    joined = ", ".join(sorted(set(targets)))
    print(f"EGRESS FAILED: {len(targets)} connection(s) to {joined}", flush=True)
    return 1


def smoke_gate(
    args: argparse.Namespace,
    port: int,
    extra_env: dict[str, str] | None,
    wanted: list[tuple[str, bool]] | tuple = (),
    connect: ConnectSink | None = None,
    sinks: Mapping[str, SinkCut] | None = None,
) -> int:
    """Start the backend, run the smoke scan, check it, then the wanted extras (R91).

    `connect` (--check-egress) is frozen at SMOKE OK, before the extras run (R107); each of
    `sinks` is frozen when its own extra reports OK (R108).
    0 on SMOKE OK and every extra OK, else 1."""
    base = f"http://127.0.0.1:{port}"
    python = venv_python(REPO_ROOT)
    temp_data = None if args.data_dir else Path(tempfile.mkdtemp(prefix="vibescan-smoke-data-"))
    data_dir = Path(args.data_dir) if args.data_dir else temp_data
    if temp_data is not None and seed_capabilities(real_data_dir(), temp_data):
        print(f"[smoke] copied {CAPABILITIES_FILE} from {real_data_dir()}", flush=True)
    print(f"[smoke] starting backend {python} on {base} (data dir {data_dir})", flush=True)
    proc = None
    try:
        try:
            extra = {"extra_env": extra_env} if extra_env else {}
            proc = start_backend(python, port, data_dir, **extra)
        except OSError as exc:
            raise SmokeFailure("start", f"could not start {python}: {one_line(exc)}") from exc
        health = wait_for_health(base, proc=proc)
        print(
            f"[smoke] health: bandit={health.get('bandit')} semgrep={health.get('semgrep')}",
            flush=True,
        )
        expected = data_dir is not None and semgrep_expected(data_dir)
        if expected:
            semgrep = health.get("semgrep")
            if not (isinstance(semgrep, dict) and semgrep.get("available")):
                raise SmokeFailure(
                    "health",
                    f"{CAPABILITIES_FILE} says semgrep is available but health says {semgrep}",
                )
        summary = run_smoke(base, FIXTURE, args.timeout_s)
        print(f"[smoke] {summary.get('total')} findings, grade {summary.get('grade')}", flush=True)
        print(counts_line(summary), flush=True)
        problems, warnings = check_semgrep(summary, expected, rules_present(REPO_ROOT))
        if problems:
            raise SmokeFailure("semgrep", "; ".join(problems))
        for warning in warnings:
            print(warning, flush=True)
        print("SMOKE OK", flush=True)
        if connect is not None:
            connect.freeze()
        try:
            run_extras(base, port, list(wanted), args.timeout_s, sinks=sinks)
        except SmokeFailure as exc:
            print(f"{exc.step.upper()} FAILED: {exc.reason}", flush=True)
            return 1
        return 0
    except SmokeFailure as exc:
        print(f"SMOKE FAILED at {exc.step}: {exc.reason}", flush=True)
        return 1
    except (OSError, ValueError, http.client.HTTPException) as exc:
        # urllib.error.URLError, ConnectionError and TimeoutError are all OSErrors; a malformed
        # reply raises ValueError or HTTPException. One line, no traceback.
        print(f"SMOKE FAILED at request: {one_line(exc)}", flush=True)
        return 1
    finally:
        if proc is not None:
            stop_backend(proc)
        if temp_data is not None:
            remove_tree(temp_data)


# --- M6 email extra (contract R91) ---------------------------------------------------------------

DNS_RESOLVER_ENV = "VIBESCAN_DNS_RESOLVER_FOR_TESTS"
EMAIL_SMOKE_DOMAINS = ["shop.dev"]
EMAIL_SMOKE_PASTED = "v=spf1 +all"
EMAIL_SMOKE_RULE = "vibescan.email.spf.all_pass"
EMAIL_SMOKE_SEVERITY = "critical"
EMAIL_LIVE_REFUSED = "dns_live_disabled"
UDP_SINK_BIND_ATTEMPTS = 20


class _CountingUdpServer(socketserver.UDPServer):
    """Counts every datagram and never answers."""

    def __init__(self, sink: "UdpSink", port: int) -> None:
        super().__init__(("127.0.0.1", port), socketserver.BaseRequestHandler)
        self.sink = sink

    def process_request(self, request, client_address) -> None:
        self.sink._count_datagram()


class _CountingTcpServer(socketserver.TCPServer):
    """Counts every accepted connection and closes it without reading or answering."""

    def __init__(self, sink: "UdpSink", port: int) -> None:
        super().__init__(("127.0.0.1", port), socketserver.BaseRequestHandler)
        self.sink = sink

    def process_request(self, request, client_address) -> None:
        self.sink._count_connection()
        self.shutdown_request(request)


class UdpSink:
    """A DNS resolver stand-in on one 127.0.0.1 port (UDP and TCP) that never answers.

    The backend gets `.address` as its only resolver (VIBESCAN_DNS_RESOLVER_FOR_TESTS), so any
    DNS packet it sends lands here; `.datagrams` and `.connections` must stay 0."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._datagrams = 0
        self._connections = 0
        self._udp, self._tcp = self._bind()
        self.port: int = self._udp.server_address[1]
        self.address = f"127.0.0.1:{self.port}"
        self._threads = [
            threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
            )
            for server in (self._udp, self._tcp)
        ]

    def _bind(self) -> tuple[_CountingUdpServer, _CountingTcpServer]:
        """A UDP socket on a free port, then a TCP socket on the same port (retried)."""
        last: OSError | None = None
        for _ in range(UDP_SINK_BIND_ATTEMPTS):
            udp = _CountingUdpServer(self, 0)
            try:
                return udp, _CountingTcpServer(self, udp.server_address[1])
            except OSError as exc:
                udp.server_close()
                last = exc
        raise OSError(f"no free UDP+TCP port pair on 127.0.0.1 ({last})")

    @property
    def datagrams(self) -> int:
        with self._lock:
            return self._datagrams

    @property
    def connections(self) -> int:
        with self._lock:
            return self._connections

    def _count_datagram(self) -> None:
        with self._lock:
            self._datagrams += 1

    def _count_connection(self) -> None:
        with self._lock:
            self._connections += 1

    def __enter__(self) -> "UdpSink":
        for thread in self._threads:
            thread.start()
        return self

    def __exit__(self, *exc: object) -> bool:
        for server in (self._udp, self._tcp):
            server.shutdown()
            server.server_close()
        for thread in self._threads:
            thread.join(timeout=5)
        return False


def _email_body(mode: str) -> bytes:
    return json.dumps(
        {
            "kind": "email",
            "target": {
                "domains": EMAIL_SMOKE_DOMAINS,
                "mode": mode,
                "pasted": EMAIL_SMOKE_PASTED,
            },
            "attestation": {"owned": True, "text_version": "email-v1"},
        }
    ).encode()


def _error_code(payload: object) -> object:
    error = payload.get("error") if isinstance(payload, dict) else None
    return error.get("code") if isinstance(error, dict) else None


def run_email_smoke(base: str, timeout_s: float) -> None:
    """A pasted email check finds exactly the critical `+all`; a live one is refused (403).

    Raises SmokeFailure("email", reason). The pre-seeded flow prints `EMAIL OK` (R91)."""
    status, payload = request(
        "POST", f"{base}/api/scans", data=_email_body("pasted"), content_type="application/json"
    )
    if status != 202 or not isinstance(payload, dict) or "scan_id" not in payload:
        raise SmokeFailure("email", f"create: HTTP {status}: {payload}")
    scan_id = payload["scan_id"]
    deadline = time.monotonic() + timeout_s
    scan: object = {}
    while time.monotonic() < deadline:
        status, scan = request("GET", f"{base}/api/scans/{scan_id}")
        if status != 200 or not isinstance(scan, dict):
            raise SmokeFailure("email", f"poll: HTTP {status}: {scan}")
        if scan.get("status") in ("done", "failed", "cancelled"):
            break
        time.sleep(POLL_S)
    else:
        raise SmokeFailure("email", f"scan not finished after {timeout_s:.0f} s")
    if scan.get("status") != "done":
        raise SmokeFailure("email", f"scan status {scan.get('status')}: {scan.get('error')}")
    status, page = request("GET", f"{base}/api/scans/{scan_id}/findings")
    items = page.get("items") if status == 200 and isinstance(page, dict) else None
    if not isinstance(items, list):
        raise SmokeFailure("email", f"findings: HTTP {status}: {page}")
    found = [
        (item.get("rule_id"), item.get("severity")) if isinstance(item, dict) else (None, None)
        for item in items
    ]
    if found != [(EMAIL_SMOKE_RULE, EMAIL_SMOKE_SEVERITY)]:
        raise SmokeFailure(
            "email",
            f"expected one {EMAIL_SMOKE_SEVERITY} {EMAIL_SMOKE_RULE} finding, got {found}",
        )
    print(f"[smoke] email: {EMAIL_SMOKE_RULE} ({EMAIL_SMOKE_SEVERITY})", flush=True)
    status, payload = request(
        "POST", f"{base}/api/scans", data=_email_body("live"), content_type="application/json"
    )
    if status != 403 or _error_code(payload) != EMAIL_LIVE_REFUSED:
        raise SmokeFailure(
            "email", f"live check: expected 403 {EMAIL_LIVE_REFUSED}, got HTTP {status}: {payload}"
        )
    print(f"[smoke] email: live check refused ({EMAIL_LIVE_REFUSED})", flush=True)


EXTRA_SMOKES["email"] = ExtraSmoke(run_email_smoke, sink=UdpSink, env=DNS_RESOLVER_ENV)


if __name__ == "__main__":
    sys.exit(main())
