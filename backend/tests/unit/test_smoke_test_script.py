import http.client
import http.server
import importlib.util
import json
import socket
import sys
import threading
import time
import urllib.error
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "smoke_test.py"


@pytest.fixture
def smoke(monkeypatch, tmp_path_factory):
    monkeypatch.delenv("VIBESCAN_DATA_DIR", raising=False)
    spec = importlib.util.spec_from_file_location("smoke_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # Lane-proof (R90): the lanes register their extras at import; these tests drive the
    # pre-seeded flow with their own entries only.
    module.EXTRA_SMOKES.clear()
    # Never pick up the developer's real capabilities.json by accident.
    monkeypatch.setattr(module, "real_data_dir", lambda: tmp_path_factory.mktemp("real-data"))
    return module


def test_constants_and_paths(smoke):
    assert smoke.EXPECTED_CATEGORIES == ("injection", "exposure", "protocols", "payload_svg")
    assert smoke.MIN_TOTAL == 8
    assert (
        smoke.FIXTURE
        == smoke.REPO_ROOT / "backend" / "tests" / "fixtures" / "projects" / "flask-vibe"
    )
    assert smoke.FIXTURE.is_dir()
    py = smoke.venv_python(Path("/repo"))
    assert py.parts[py.parts.index(".venv") - 1] == "backend" and py.name.startswith("python")
    assert py.parent.name == ("Scripts" if sys.platform == "win32" else "bin")


def test_free_port_is_bindable(smoke):
    port = smoke.free_port()
    assert 1024 < port < 65536
    with socket.socket() as s:
        s.bind(("127.0.0.1", port))


def test_zip_dir_and_multipart(smoke, tmp_path):
    src = tmp_path / "proj"
    (src / "sub").mkdir(parents=True)
    (src / "a.py").write_text("x = 1\n")
    (src / "sub" / "b.py").write_text("y = 2\n")
    out = smoke.zip_dir(src, tmp_path / "proj.zip")
    with zipfile.ZipFile(out) as zf:
        assert sorted(zf.namelist()) == ["a.py", "sub/b.py"]
    body, content_type = smoke.build_multipart("file", "proj.zip", out.read_bytes())
    assert content_type.startswith("multipart/form-data; boundary=")
    boundary = content_type.split("boundary=", 1)[1].encode()
    assert body.startswith(b"--" + boundary + b"\r\n")
    assert body.endswith(b"\r\n--" + boundary + b"--\r\n")
    assert b'Content-Disposition: form-data; name="file"; filename="proj.zip"' in body
    assert b"Content-Type: application/zip" in body
    assert out.read_bytes() in body


def test_check_summary(smoke):
    good = {
        "total": 9,
        "by_category": {"injection": 2, "exposure": 3, "protocols": 2, "payload_svg": 2},
    }
    assert smoke.check_summary(good) == []
    bad = {"total": 3, "by_category": {"injection": 3}}
    problems = smoke.check_summary(bad)
    assert any("total 3 < 8" in p for p in problems)
    assert sum("exposure" in p for p in problems) == 1 and any("payload_svg" in p for p in problems)
    assert smoke.check_summary({}) and smoke.check_summary(None)


def test_run_smoke_happy_path_with_fake_requests(smoke, monkeypatch):
    calls = []
    scan_bodies = iter(
        [
            {"status": "running", "phase": "bandit", "progress_pct": 40},
            {
                "status": "done",
                "phase": "done",
                "progress_pct": 100,
                "summary": {
                    "total": 10,
                    "by_category": {
                        "injection": 3,
                        "exposure": 3,
                        "protocols": 2,
                        "payload_svg": 2,
                    },
                },
            },
        ]
    )

    def fake_request(method, url, *, data=None, content_type=None, timeout=30):
        calls.append((method, url, content_type))
        if url.endswith("/api/uploads"):
            assert method == "POST" and content_type.startswith("multipart/form-data")
            return 201, {"upload_id": "u1"}
        if url.endswith("/api/scans"):
            assert json.loads(data) == {
                "upload_id": "u1",
                "mode": "full",
                "ai": {"triage": False, "review": False},
            }
            return 202, {"scan_id": "s1"}
        if url.endswith("/api/scans/s1"):
            return 200, next(scan_bodies)
        raise AssertionError(url)

    monkeypatch.setattr(smoke, "request", fake_request)
    monkeypatch.setattr(smoke.time, "sleep", lambda *_: None)
    summary = smoke.run_smoke("http://127.0.0.1:1", smoke.FIXTURE, timeout_s=30)
    assert summary["total"] == 10
    assert [c[0] for c in calls] == ["POST", "POST", "GET", "GET"]


def test_run_smoke_reports_failing_step(smoke, monkeypatch):
    monkeypatch.setattr(
        smoke,
        "request",
        lambda *a, **k: (500, {"error": {"code": "internal_error", "message": "x", "hint": ""}}),
    )
    with pytest.raises(smoke.SmokeFailure) as exc:
        smoke.run_smoke("http://127.0.0.1:1", smoke.FIXTURE, timeout_s=5)
    assert exc.value.step == "upload" and "500" in exc.value.reason

    bodies = iter(
        [
            (201, {"upload_id": "u"}),
            (202, {"scan_id": "s"}),
            (200, {"status": "failed", "error": "boom", "phase": "extract"}),
        ]
    )
    monkeypatch.setattr(smoke, "request", lambda *a, **k: next(bodies))
    with pytest.raises(smoke.SmokeFailure) as exc:
        smoke.run_smoke("http://127.0.0.1:1", smoke.FIXTURE, timeout_s=5)
    assert exc.value.step == "scan" and "boom" in exc.value.reason


def test_main_always_stops_the_server(smoke, monkeypatch, capsys):
    events = []

    class FakeProc:
        pid = 4242

    monkeypatch.setattr(smoke, "venv_python", lambda root: Path("/fake/python"))
    monkeypatch.setattr(smoke, "free_port", lambda: 18080)
    monkeypatch.setattr(
        smoke,
        "start_backend",
        lambda python, port, data_dir: events.append(("start", port)) or FakeProc(),
    )
    monkeypatch.setattr(smoke, "stop_backend", lambda proc: events.append(("stop", proc.pid)))
    monkeypatch.setattr(
        smoke, "wait_for_health", lambda base, timeout_s=60, proc=None: {"status": "ok"}
    )
    monkeypatch.setattr(
        smoke, "run_smoke", lambda base, fixture, timeout_s: {"total": 9, "grade": "D"}
    )
    assert smoke.main([]) == 0
    out = capsys.readouterr().out
    assert out.strip().endswith("SMOKE OK") and "127.0.0.1:18080" in out
    assert events == [("start", 18080), ("stop", 4242)]

    events.clear()

    def failing(base, fixture, timeout_s):
        raise smoke.SmokeFailure("scan", "status failed: boom")

    monkeypatch.setattr(smoke, "run_smoke", failing)
    assert smoke.main(["--port", "18081"]) == 1
    captured = capsys.readouterr()
    assert "SMOKE FAILED at scan: status failed: boom" in captured.out + captured.err
    assert events == [("start", 18081), ("stop", 4242)]


def test_main_fails_when_health_never_answers(smoke, monkeypatch, capsys):
    class FakeProc:
        pid = 1

    monkeypatch.setattr(smoke, "venv_python", lambda root: Path("/fake/python"))
    monkeypatch.setattr(smoke, "start_backend", lambda *a, **k: FakeProc())
    stopped = []
    monkeypatch.setattr(smoke, "stop_backend", lambda proc: stopped.append(proc.pid))

    def no_health(base, timeout_s=60, proc=None):
        raise smoke.SmokeFailure("health", "no answer after 60 s")

    monkeypatch.setattr(smoke, "wait_for_health", no_health)
    assert smoke.main(["--port", "18082"]) == 1
    assert stopped == [1]
    assert "SMOKE FAILED at health: no answer after 60 s" in capsys.readouterr().out


def _stub_main(smoke, monkeypatch, *, data_dirs):
    monkeypatch.setattr(smoke, "venv_python", lambda root: Path("/fake/python"))
    monkeypatch.setattr(smoke, "free_port", lambda: 18090)

    class FakeProc:
        pid = 7

    def fake_start(python, port, data_dir):
        data_dirs.append(data_dir)
        assert data_dir.is_dir()
        (data_dir / "vibescan.db").write_text("scan wrote here")
        return FakeProc()

    monkeypatch.setattr(smoke, "start_backend", fake_start)
    monkeypatch.setattr(smoke, "stop_backend", lambda proc: None)
    monkeypatch.setattr(smoke, "wait_for_health", lambda *a, **k: {"status": "ok"})


def test_main_uses_a_temporary_data_dir_and_removes_it(smoke, monkeypatch, tmp_path, capsys):
    data_dirs: list[Path] = []
    _stub_main(smoke, monkeypatch, data_dirs=data_dirs)
    monkeypatch.setattr(smoke, "run_smoke", lambda *a: {"total": 9, "grade": "D"})
    assert smoke.main([]) == 0
    [used] = data_dirs
    assert used != smoke.REPO_ROOT / "data" and not used.exists()  # removed afterwards
    assert used.name.startswith("vibescan-smoke-data-")

    def failing(*a):
        raise smoke.SmokeFailure("scan", "boom")

    data_dirs.clear()
    monkeypatch.setattr(smoke, "run_smoke", failing)
    assert smoke.main([]) == 1
    assert not data_dirs[0].exists()  # also removed after a failure


def test_main_keeps_an_explicit_data_dir(smoke, monkeypatch, tmp_path):
    data_dirs: list[Path] = []
    _stub_main(smoke, monkeypatch, data_dirs=data_dirs)
    monkeypatch.setattr(smoke, "run_smoke", lambda *a: {"total": 9, "grade": "D"})
    mine = tmp_path / "mine"
    mine.mkdir()
    assert smoke.main(["--data-dir", str(mine)]) == 0
    assert data_dirs == [mine] and (mine / "vibescan.db").exists()


@pytest.mark.parametrize(
    "error",
    [
        urllib.error.URLError("connection refused"),
        ConnectionResetError("reset by peer"),
        TimeoutError("timed out"),
        ValueError("unknown url type: 'htp'"),
        http.client.IncompleteRead(b"ab"),
    ],
)
def test_main_turns_request_errors_into_one_line_failures(smoke, monkeypatch, capsys, error):
    _stub_main(smoke, monkeypatch, data_dirs=[])

    def failing(*a):
        raise error

    monkeypatch.setattr(smoke, "run_smoke", failing)
    assert smoke.main([]) == 1
    out = capsys.readouterr().out
    failed = [line for line in out.splitlines() if line.startswith("SMOKE FAILED at request:")]
    assert len(failed) == 1 and "Traceback" not in out


def test_main_reports_a_backend_that_cannot_start(smoke, monkeypatch, capsys):
    monkeypatch.setattr(smoke, "venv_python", lambda root: Path("/fake/python"))

    def cannot(python, port, data_dir):
        raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(smoke, "start_backend", cannot)
    assert smoke.main([]) == 1
    # Path renders with the platform separator (\fake\python on Windows), so build it the same way.
    expected = f"SMOKE FAILED at start: could not start {Path('/fake/python')}"
    assert expected in capsys.readouterr().out


def test_main_rejects_a_bad_port(smoke, capsys):
    with pytest.raises(SystemExit) as exc:
        smoke.main(["--port", "eighty"])
    assert exc.value.code == 2 and "--port" in capsys.readouterr().err


def test_wait_for_health_fails_fast_when_the_backend_exited(smoke, monkeypatch):
    class Dead:
        returncode = 3

        def poll(self):
            return 3

    monkeypatch.setattr(
        smoke, "request", lambda *a, **k: pytest.fail("must not poll an exited backend")
    )
    started = time.monotonic()
    with pytest.raises(smoke.SmokeFailure) as exc:
        smoke.wait_for_health("http://127.0.0.1:1", timeout_s=60, proc=Dead())
    assert time.monotonic() - started < 2
    assert exc.value.step == "health" and "exited with code 3" in exc.value.reason


def test_wait_for_health_survives_incomplete_reads_until_the_deadline(smoke, monkeypatch):
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] < 3:
            raise http.client.IncompleteRead(b"")
        return 200, {"status": "ok"}

    class Alive:
        returncode = None

        def poll(self):
            return None

    monkeypatch.setattr(smoke, "request", flaky)
    monkeypatch.setattr(smoke.time, "sleep", lambda *_: None)
    assert smoke.wait_for_health("http://x", proc=Alive()) == {"status": "ok"}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_remove_tree_deletes_read_only_workspaces(smoke, tmp_path):
    root = tmp_path / "data"
    src = root / "ws" / "abcd1234" / "src"
    src.mkdir(parents=True)
    (src / "app.py").write_text("x = 1\n")
    (src / "app.py").chmod(0o400)
    src.chmod(0o500)  # what make_readonly does to a scan workspace
    smoke.remove_tree(root)
    assert not root.exists()


def test_remove_tree_of_a_missing_dir_does_not_raise(smoke, tmp_path):
    smoke.remove_tree(tmp_path / "nope")


def test_request_ignores_proxy_environment(smoke, monkeypatch):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"status": "ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    dead = f"http://127.0.0.1:{smoke.free_port()}"
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(name, dead)
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    try:
        status, body = smoke.request("GET", f"http://127.0.0.1:{server.server_port}/api/health")
    finally:
        server.shutdown()
        server.server_close()
    assert (status, body) == (200, {"status": "ok"})


def test_seed_capabilities_copies_when_present_and_skips_when_absent(smoke, tmp_path):
    real, temp = tmp_path / "real", tmp_path / "temp"
    real.mkdir()
    temp.mkdir()
    assert smoke.seed_capabilities(real, temp) is False
    assert not (temp / "capabilities.json").exists()
    payload = '{"semgrep": {"available": true, "version": "1.0"}}'
    (real / "capabilities.json").write_text(payload)
    assert smoke.seed_capabilities(real, temp) is True
    assert (temp / "capabilities.json").read_text() == payload
    assert smoke.semgrep_expected(temp) is True
    (temp / "capabilities.json").write_text('{"semgrep": {"available": false}}')
    assert smoke.semgrep_expected(temp) is False
    (temp / "capabilities.json").write_text("not json")
    assert smoke.semgrep_expected(temp) is False
    assert smoke.semgrep_expected(tmp_path / "none") is False


def test_real_data_dir_honours_the_environment(smoke, monkeypatch, tmp_path):
    monkeypatch.undo()  # drop the fixture's stub of real_data_dir
    monkeypatch.delenv("VIBESCAN_DATA_DIR", raising=False)
    spec = importlib.util.spec_from_file_location("smoke_test2", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.real_data_dir() == module.REPO_ROOT / "data"
    monkeypatch.setenv("VIBESCAN_DATA_DIR", str(tmp_path))
    assert module.real_data_dir() == tmp_path


def _caps_main(smoke, monkeypatch, tmp_path, *, semgrep, health):
    real = tmp_path / "real"
    real.mkdir()
    (real / "capabilities.json").write_text(json.dumps({"semgrep": {"available": semgrep}}))
    monkeypatch.setattr(smoke, "real_data_dir", lambda: real)
    seen = []
    _stub_main(smoke, monkeypatch, data_dirs=[])
    orig_start = smoke.start_backend

    def start(python, port, data_dir):
        seen.append((data_dir / "capabilities.json").is_file())
        return orig_start(python, port, data_dir)

    monkeypatch.setattr(smoke, "start_backend", start)
    monkeypatch.setattr(smoke, "wait_for_health", lambda *a, **k: health)
    monkeypatch.setattr(smoke, "run_smoke", lambda *a: {"total": 9, "grade": "D"})
    # A dev box with vendored packs must keep these expectations: no Semgrep gate here.
    monkeypatch.setattr(smoke, "rules_present", lambda root: False)
    return seen


def test_main_seeds_capabilities_and_expects_semgrep_in_health(
    smoke, monkeypatch, tmp_path, capsys
):
    seen = _caps_main(
        smoke,
        monkeypatch,
        tmp_path,
        semgrep=True,
        health={"status": "ok", "semgrep": {"available": True}},
    )
    assert smoke.main([]) == 0 and seen == [True]


def test_main_fails_when_seeded_semgrep_is_not_reported_available(
    smoke, monkeypatch, tmp_path, capsys
):
    seen = _caps_main(
        smoke,
        monkeypatch,
        tmp_path,
        semgrep=True,
        health={"status": "ok", "semgrep": {"available": False}},
    )
    assert smoke.main([]) == 1 and seen == [True]
    assert "SMOKE FAILED at health:" in capsys.readouterr().out


def test_main_without_real_capabilities_does_not_expect_semgrep(smoke, monkeypatch, tmp_path):
    seen = _caps_main(smoke, monkeypatch, tmp_path, semgrep=False, health={"status": "ok"})
    (tmp_path / "real" / "capabilities.json").unlink()
    assert smoke.main([]) == 0 and seen == [False]


RAN = {"scanner": {"semgrep": {"status": "ran", "skip_code": None}}, "by_tool": {"semgrep": 5}}


def test_check_semgrep_matrix(smoke):  # RF 5 (rules missing -> warn, exit 0)
    assert smoke.check_semgrep(RAN, True, True) == ([], [])
    low = {**RAN, "by_tool": {"semgrep": 4}}
    assert smoke.check_semgrep(low, True, True) == (
        ["semgrep produced 4 finding(s), expected at least 5"],
        [],
    )
    skipped = {
        "scanner": {"semgrep": {"status": "skipped", "skip_code": "no_output"}},
        "by_tool": {},
    }
    assert smoke.check_semgrep(skipped, True, True) == (
        ["semgrep status skipped (no_output), expected ran"],
        [],
    )
    assert smoke.check_semgrep(skipped, True, False) == ([], [smoke.RULES_WARN])
    assert smoke.check_semgrep({}, False, True) == ([], [])


def test_rules_present(smoke, tmp_path):
    vendor = tmp_path / "backend" / "rules" / "vendor"
    vendor.mkdir(parents=True)
    assert smoke.rules_present(tmp_path) is False
    (vendor / "manifest.json").write_text(json.dumps({"packs": {"default": {}, "nodejsscan": {}}}))
    assert smoke.rules_present(tmp_path) is True


def test_connect_sink_records_and_refuses(smoke):
    with smoke.ConnectSink() as sink:
        with socket.create_connection(("127.0.0.1", sink.port), timeout=5) as c:
            c.sendall(b"CONNECT semgrep.dev:443 HTTP/1.1\r\n\r\n")
            assert c.recv(64).startswith(b"HTTP/1.1 403")
        time.sleep(0.2)
        assert sink.targets() == ["semgrep.dev:443"] and sink.url == f"http://127.0.0.1:{sink.port}"


@pytest.mark.parametrize(
    "leak,code,line",
    [
        (False, 0, "EGRESS OK (0 connections)"),
        (True, 1, "EGRESS FAILED: 1 connection(s) to metrics.semgrep.dev:443"),
    ],
)
def test_check_egress(smoke, monkeypatch, capsys, leak, code, line):
    _stub_main(smoke, monkeypatch, data_dirs=[])
    monkeypatch.setattr(smoke, "EXTRA_SMOKES", {})  # lane-proof (R90): implied extras skip
    seen = {}

    def start(python, port, data_dir, extra_env=None):
        seen.update(extra_env or {})
        if leak:
            proxy_port = int(extra_env["VIBESCAN_CHILD_PROXY_FOR_TESTS"].rsplit(":", 1)[1])
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as c:
                c.sendall(b"CONNECT metrics.semgrep.dev:443 HTTP/1.1\r\n\r\n")
                c.recv(64)
        return type("P", (), {"pid": 7})()

    monkeypatch.setattr(smoke, "start_backend", start)
    monkeypatch.setattr(
        smoke, "run_smoke", lambda *a: {"total": 9, "grade": "D", "by_tool": {"bandit": 9}}
    )
    monkeypatch.setattr(smoke, "rules_present", lambda root: False)
    assert smoke.main(["--check-egress"]) == code
    out = capsys.readouterr().out
    assert line in out and seen["VIBESCAN_CHILD_PROXY_FOR_TESTS"].startswith("http://127.0.0.1:")
    assert "[smoke] bandit=9 semgrep=0 corroborated=0" in out


def _connect(port, line):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
        c.sendall(line)
        c.recv(64)


@pytest.mark.parametrize(
    "leak,code,line",
    [
        (False, 0, "EGRESS OK (0 connections)"),
        (True, 1, "EGRESS FAILED: 1 connection(s) to metrics.semgrep.dev:443"),
    ],
)
def test_check_egress_counts_only_what_reached_the_sink_by_smoke_ok(
    smoke, monkeypatch, capsys, leak, code, line
):
    # R107: an extra that runs after SMOKE OK (the this-computer network check probes every
    # loopback listener, the sink included) is not code-scan egress; the extra's own job and
    # sink judge its traffic. A code-scan-time connection still fails the run.
    _stub_main(smoke, monkeypatch, data_dirs=[])
    seen = {}

    def start(python, port, data_dir, extra_env=None):
        seen["proxy"] = int(extra_env["VIBESCAN_CHILD_PROXY_FOR_TESTS"].rsplit(":", 1)[1])
        if leak:
            _connect(seen["proxy"], b"CONNECT metrics.semgrep.dev:443 HTTP/1.1\r\n\r\n")
        return type("P", (), {"pid": 7})()

    def probing_extra(base, timeout_s):
        _connect(seen["proxy"], b"GET /.env HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        _connect(seen["proxy"], b"GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        return {}

    monkeypatch.setattr(smoke, "start_backend", start)
    monkeypatch.setattr(smoke, "run_smoke", lambda *a: {"total": 9, "grade": "D"})
    monkeypatch.setattr(smoke, "rules_present", lambda root: False)
    # Lane-proof (R90): only this stub extra is registered; email (implied) is skipped.
    monkeypatch.setattr(smoke, "EXTRA_SMOKES", {"network": smoke.ExtraSmoke(run=probing_extra)})
    assert smoke.main(["--check-egress"]) == code
    out = capsys.readouterr().out
    assert out.index("SMOKE OK") < out.index("NETWORK OK") < out.index(line)
    assert "[smoke] egress: 2 connection(s) after SMOKE OK not counted (extras)" in out


def test_connect_sink_freeze_waits_for_in_flight_reads_and_keeps_the_cut(smoke):
    with smoke.ConnectSink() as sink:
        early = socket.create_connection(("127.0.0.1", sink.port), timeout=5)
        threading.Timer(0.3, early.sendall, [b"CONNECT a.example:443 HTTP/1.1\r\n\r\n"]).start()
        time.sleep(0.1)
        sink.freeze()  # the half-read code-scan connection still counts
        early.close()
        _connect(sink.port, b"CONNECT b.example:443 HTTP/1.1\r\n\r\n")
        time.sleep(0.2)
        assert sink.targets() == ["a.example:443"] and sink.late() == 1


def test_check_semgrep_counts_what_semgrep_kept_before_the_cross_tool_merge(smoke):
    # Real flask-vibe on the dev Mac: Semgrep kept 17 results, 9 merged into Bandit-primary rows,
    # so by_tool.semgrep (primary rows only) is 1 while Semgrep clearly produced findings.
    merged = {
        "scanner": {"semgrep": {"status": "ran", "skip_code": None, "results_kept": 17}},
        "by_tool": {"bandit": 19, "semgrep": 1},
        "corroborated": 9,
    }
    assert smoke.check_semgrep(merged, True, True) == ([], [])
    few = {
        **merged,
        "scanner": {"semgrep": {"status": "ran", "skip_code": None, "results_kept": 3}},
    }
    assert smoke.check_semgrep(few, True, True) == (
        ["semgrep produced 3 finding(s), expected at least 5"],
        [],
    )


def test_the_extra_flags_and_the_registry_exist(smoke):
    args = smoke.build_parser().parse_args(["--network", "--email"])
    assert (args.network, args.email) == (True, True)
    assert isinstance(smoke.EXTRA_SMOKES, dict) and set(smoke.EXTRA_SMOKES) <= {"network", "email"}


def test_check_egress_implies_both_extras(smoke):
    parse = smoke.build_parser().parse_args
    assert smoke.wanted_extras(parse(["--check-egress"])) == [("network", False), ("email", False)]
    assert smoke.wanted_extras(parse(["--email"])) == [("email", True)]
    assert smoke.wanted_extras(parse([])) == []


def test_an_unregistered_explicit_extra_fails_and_an_implied_one_is_skipped(smoke, capsys):
    smoke.run_extras("http://x", 1, [("network", False)], 5.0, registry={})
    assert "[smoke] network skipped (not in this build)" in capsys.readouterr().out
    with pytest.raises(smoke.SmokeFailure) as exc:
        smoke.run_extras("http://x", 1, [("email", True)], 5.0, registry={})
    assert (exc.value.step, exc.value.reason) == ("email", "not in this build")


def test_a_registered_extra_runs_and_its_check_decides(smoke, capsys):
    seen = []
    ok = smoke.ExtraSmoke(
        run=lambda base, t: seen.append((base, t)) or {"r": 1}, check=lambda r, port: []
    )
    smoke.run_extras("http://x", 8123, [("network", True)], 7.0, registry={"network": ok})
    out = capsys.readouterr().out
    assert seen == [("http://x", 7.0)] and "[smoke] network OK" in out and "NETWORK OK" in out
    bad = smoke.ExtraSmoke(run=lambda base, t: {}, check=lambda r, port: [f"no listener on {port}"])
    with pytest.raises(smoke.SmokeFailure) as exc:
        smoke.run_extras("http://x", 8123, [("network", True)], 7.0, registry={"network": bad})
    assert exc.value.reason == "no listener on 8123"


def test_main_starts_extra_sinks_and_fails_on_packets(smoke, monkeypatch, capsys):
    class FakeSink:
        address, datagrams, connections = "127.0.0.1:5999", 1, 0

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    seen = {}
    monkeypatch.setitem(
        smoke.EXTRA_SMOKES,
        "email",
        smoke.ExtraSmoke(
            run=lambda b, t: None, sink=FakeSink, env="VIBESCAN_DNS_RESOLVER_FOR_TESTS"
        ),
    )
    monkeypatch.setattr(
        smoke,
        "smoke_gate",
        lambda args, port, env, wanted=(), **kw: seen.update(env=env, wanted=wanted) or 0,
    )
    assert smoke.main(["--email"]) == 1
    assert seen == {
        "env": {"VIBESCAN_DNS_RESOLVER_FOR_TESTS": "127.0.0.1:5999"},
        "wanted": [("email", True)],
    }
    assert "EGRESS FAILED: 1 packet(s) to the email sink" in capsys.readouterr().out


def _wait_for(predicate, timeout_s=5.0):
    deadline = time.monotonic() + timeout_s
    while not predicate() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert predicate()


def _email_then_network(smoke, monkeypatch, *, email_sends):
    """--check-egress with a real UdpSink as the email sink and a stub network extra that, like
    the this-computer check, connects to every local listener: here the email sink's TCP port."""
    _stub_main(smoke, monkeypatch, data_dirs=[])
    seen = {"order": []}

    def start(python, port, data_dir, extra_env=None):
        host, _, sink_port = extra_env[smoke.DNS_RESOLVER_ENV].rpartition(":")
        seen["addr"] = (host, int(sink_port))
        return type("P", (), {"pid": 7})()

    def email_sink():
        seen["sink"] = smoke.UdpSink()
        return seen["sink"]

    def email(base, timeout_s):
        seen["order"].append("email")
        if email_sends:  # a DNS packet during the email extra itself
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.sendto(b"\x00" * 12, seen["addr"])
            _wait_for(lambda: seen["sink"].datagrams == 1)

    def network(base, timeout_s):
        seen["order"].append("network")
        socket.create_connection(seen["addr"], timeout=5).close()
        _wait_for(lambda: seen["sink"].connections == 1)

    monkeypatch.setattr(smoke, "start_backend", start)
    monkeypatch.setattr(smoke, "run_smoke", lambda *a: {"total": 9, "grade": "D"})
    monkeypatch.setattr(smoke, "rules_present", lambda root: False)
    extras = {
        "network": smoke.ExtraSmoke(run=network),
        "email": smoke.ExtraSmoke(run=email, sink=email_sink, env=smoke.DNS_RESOLVER_ENV),
    }
    monkeypatch.setattr(smoke, "EXTRA_SMOKES", extras)
    return seen


def test_the_network_extra_runs_last_and_its_probe_of_the_email_sink_is_not_counted(
    smoke, monkeypatch, capsys
):
    # R108: wanted lists network first; email runs first anyway, and its sink is frozen at
    # EMAIL OK, so the network check connecting to it afterwards fails nothing.
    seen = _email_then_network(smoke, monkeypatch, email_sends=False)
    assert smoke.main(["--check-egress"]) == 0
    out = capsys.readouterr().out
    assert seen["order"] == ["email", "network"]
    assert out.index("SMOKE OK") < out.index("EMAIL OK") < out.index("NETWORK OK")
    assert out.index("NETWORK OK") < out.index("EGRESS OK (0 connections)")
    assert "[smoke] email sink: 1 packet(s) after EMAIL OK not counted (later extras)" in out
    assert "EGRESS FAILED" not in out


def test_a_datagram_during_the_email_extra_still_fails_the_run(smoke, monkeypatch, capsys):
    seen = _email_then_network(smoke, monkeypatch, email_sends=True)
    assert smoke.main(["--check-egress"]) == 1
    out = capsys.readouterr().out
    assert seen["order"] == ["email", "network"]
    assert "EMAIL OK" in out and "NETWORK OK" in out
    assert "EGRESS FAILED: 1 packet(s) to the email sink" in out
    assert "[smoke] email sink: 1 packet(s) after EMAIL OK not counted (later extras)" in out


def test_a_failed_extra_never_freezes_its_sink(smoke, monkeypatch, capsys):
    class FakeSink:
        address, datagrams, connections = "127.0.0.1:5999", 0, 0

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    sink = FakeSink()

    def failing(base, timeout_s):
        sink.datagrams = 1
        raise ValueError("no finding")

    def network(base, timeout_s):
        sink.connections = 1

    _stub_main(smoke, monkeypatch, data_dirs=[])
    monkeypatch.setattr(smoke, "start_backend", lambda *a, **k: type("P", (), {"pid": 7})())
    monkeypatch.setattr(smoke, "run_smoke", lambda *a: {"total": 9, "grade": "D"})
    monkeypatch.setattr(smoke, "rules_present", lambda root: False)
    extras = {
        "network": smoke.ExtraSmoke(run=network),
        "email": smoke.ExtraSmoke(run=failing, sink=lambda: sink, env=smoke.DNS_RESOLVER_ENV),
    }
    monkeypatch.setattr(smoke, "EXTRA_SMOKES", extras)
    assert smoke.main(["--email", "--network"]) == 1
    out = capsys.readouterr().out
    assert "EMAIL FAILED: no finding" in out and "NETWORK OK" not in out
    assert "EGRESS FAILED: 1 packet(s) to the email sink" in out and "not counted" not in out


def test_an_extra_runs_after_smoke_ok_and_its_failure_fails_the_gate(smoke, monkeypatch, capsys):
    _stub_main(smoke, monkeypatch, data_dirs=[])
    monkeypatch.setattr(smoke, "run_smoke", lambda *a: {"total": 9, "grade": "D"})
    assert smoke.main(["--email"]) == 1
    out = capsys.readouterr().out
    assert out.index("SMOKE OK") < out.index("EMAIL FAILED: not in this build")
    seen = []
    monkeypatch.setitem(
        smoke.EXTRA_SMOKES, "email", smoke.ExtraSmoke(run=lambda b, t: seen.append(b))
    )
    assert smoke.main(["--email"]) == 0
    assert seen == ["http://127.0.0.1:18090"] and "EMAIL OK" in capsys.readouterr().out


def test_a_request_error_inside_an_extra_is_its_own_one_line_failure(smoke):
    def refused(base, timeout_s):
        raise ConnectionRefusedError("connection refused")

    registry = {"network": smoke.ExtraSmoke(run=refused)}
    with pytest.raises(smoke.SmokeFailure) as exc:
        smoke.run_extras("http://x", 1, [("network", True)], 5.0, registry=registry)
    assert (exc.value.step, exc.value.reason) == ("network", "connection refused")
