from __future__ import annotations

import pytest

from tests.script_helpers import FakeOllama, closed_port, load_script, run_script

pm = load_script("pull_model")
GIB = 1024**3


def test_choose_tier_thresholds():
    assert pm.choose_tier(18 * GIB) == "qwen2.5-coder:7b"
    assert pm.choose_tier(15 * GIB) == "qwen2.5-coder:7b"
    assert pm.choose_tier(15 * GIB - 1) == "qwen2.5-coder:1.5b"
    assert pm.choose_tier(8 * GIB) == "qwen2.5-coder:1.5b"
    assert pm.choose_tier(0) == "qwen2.5-coder:1.5b", "unknown RAM must choose the small model"
    assert pm.choose_tier(2 * GIB, "7b") == "qwen2.5-coder:7b"
    assert pm.choose_tier(64 * GIB, "1.5b") == "qwen2.5-coder:1.5b"


def test_parse_meminfo():
    text = "MemTotal:       16318476 kB\nMemFree:         1234 kB\n"
    assert pm.parse_meminfo(text) == 16318476 * 1024
    assert pm.parse_meminfo("garbage") == 0


def test_total_ram_bytes_on_this_machine_is_plausible():
    total = pm.total_ram_bytes()
    assert 1 * GIB <= total <= 4096 * GIB


def test_pull_streams_progress_and_prints_model_tag():
    lines = [
        {"status": "pulling manifest"},
        {"status": "pulling sha256:abc", "digest": "sha256:abc", "total": 1000, "completed": 500},
        {"status": "pulling sha256:abc", "digest": "sha256:abc", "total": 1000, "completed": 1000},
        {"status": "verifying sha256 digest"},
        {"status": "writing manifest"},
        {"status": "success"},
    ]
    with FakeOllama(pull_lines=lines) as fake:
        proc = run_script("pull_model", "--url", fake.url, "--tier", "1.5b")
    assert proc.returncode == 0, proc.stderr
    out_lines = proc.stdout.strip().splitlines()
    assert out_lines[-1] == "MODEL=qwen2.5-coder:1.5b"
    assert any("50%" in line for line in out_lines), out_lines
    assert any("success" in line for line in out_lines), out_lines
    method, path, body = fake.requests[-1]
    assert (method, path) == ("POST", "/api/pull")
    assert body == {"model": "qwen2.5-coder:1.5b", "stream": True}


def test_pull_error_line_exits_3():
    lines = [{"status": "pulling manifest"}, {"error": "pull model manifest: file does not exist"}]
    with FakeOllama(pull_lines=lines) as fake:
        proc = run_script("pull_model", "--url", fake.url, "--tier", "1.5b")
    assert proc.returncode == 3
    assert "MODEL=" not in proc.stdout
    assert "file does not exist" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_pull_stream_without_success_exits_3():
    with FakeOllama(pull_lines=[{"status": "pulling manifest"}]) as fake:
        proc = run_script("pull_model", "--url", fake.url, "--tier", "1.5b")
    assert proc.returncode == 3
    assert "without reporting success" in proc.stderr


def test_unreachable_ollama_exits_2():
    url = f"http://127.0.0.1:{closed_port()}"
    proc = run_script("pull_model", "--url", url, "--tier", "1.5b", "--timeout", "2")
    assert proc.returncode == 2
    assert "cannot reach Ollama" in proc.stderr


def test_bad_tier_is_rejected_by_argparse():
    proc = run_script("pull_model", "--tier", "70b")
    assert proc.returncode == 2  # argparse usage error
    assert "invalid choice" in proc.stderr


@pytest.mark.parametrize(
    ("ram_gib", "expected"), [(18, "qwen2.5-coder:7b"), (8, "qwen2.5-coder:1.5b")]
)
def test_main_uses_detected_ram_for_auto_tier(monkeypatch, capsys, ram_gib, expected):
    monkeypatch.setattr(pm, "total_ram_bytes", lambda: ram_gib * GIB)
    with FakeOllama(pull_lines=[{"status": "success"}]) as fake:
        rc = pm.main(["--url", fake.url])
    assert rc == 0
    assert capsys.readouterr().out.strip().splitlines()[-1] == f"MODEL={expected}"


def test_pull_survives_undecodable_stream_lines():
    lines = [b"\xff\xfe not utf-8", b"{broken json", {"status": "success"}]
    with FakeOllama(pull_lines=lines) as fake:
        proc = run_script("pull_model", "--url", fake.url, "--tier", "1.5b")
    assert proc.returncode == 0, proc.stderr
    assert "Traceback" not in proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == "MODEL=qwen2.5-coder:1.5b"


def test_stalled_stream_is_reported_as_interrupted_not_unreachable():
    with FakeOllama(pull_lines=[{"status": "pulling manifest"}], pull_stall_s=4) as fake:
        proc = run_script("pull_model", "--url", fake.url, "--tier", "1.5b", "--timeout", "1")
    assert proc.returncode == 3, (proc.stdout, proc.stderr)
    assert "stalled or was interrupted" in proc.stderr
    assert "cannot reach Ollama" not in proc.stderr
    assert "Traceback" not in proc.stderr
