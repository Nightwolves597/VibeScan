import importlib.util
import json
import subprocess
import sys

import httpx
import pytest
import respx

from app import capabilities
from app.capabilities import (
    ALLOWED_MODELS,
    MISSING_REASON,
    Capabilities,
    load_capabilities,
    probe_bandit,
    probe_ollama,
    probe_semgrep,
)

OLLAMA = "http://127.0.0.1:11434"


def test_allow_list_is_the_two_qwen_tags():
    assert ALLOWED_MODELS == ("qwen2.5-coder:7b", "qwen2.5-coder:1.5b")


def test_load_from_setup_json(tmp_path):
    path = tmp_path / "capabilities.json"
    path.write_text(
        json.dumps(
            {
                "semgrep": {"available": True, "version": "1.181.0", "reason": None},
                "bandit": {"available": True, "version": "1.9.4"},
                "written_at": "2026-10-16T12:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    caps = load_capabilities(path)
    assert caps == Capabilities(True, "1.181.0", None, True, "1.9.4", "2026-10-16T12:00:00Z")
    assert caps.to_dict()["bandit_version"] == "1.9.4"


def test_missing_json_falls_back_to_bandit_probe(tmp_path, monkeypatch):
    monkeypatch.setattr(capabilities, "probe_bandit", lambda: (True, "1.9.4"))
    caps = load_capabilities(tmp_path / "capabilities.json")
    assert caps.bandit_available is True and caps.bandit_version == "1.9.4"
    assert caps.semgrep_available is False and caps.semgrep_version is None
    assert caps.semgrep_reason == MISSING_REASON


@pytest.mark.parametrize("payload", [b"{truncated", b"[]", b"\xff\xfe", b"", b"null"])
def test_corrupt_json_falls_back_to_probe_instead_of_crashing(tmp_path, monkeypatch, payload):
    path = tmp_path / "capabilities.json"
    path.write_bytes(payload)
    monkeypatch.setattr(capabilities, "probe_bandit", lambda: (False, None))
    caps = load_capabilities(path)
    assert caps == Capabilities(semgrep_reason=MISSING_REASON)


def test_partial_json_tolerates_missing_sections(tmp_path):
    path = tmp_path / "capabilities.json"
    path.write_text(
        json.dumps({"bandit": {"available": True}, "semgrep": "weird"}), encoding="utf-8"
    )
    caps = load_capabilities(path)
    assert caps.bandit_available is True and caps.bandit_version is None
    assert caps.semgrep_available is False and caps.written_at is None


def test_probe_bandit_parses_first_line(monkeypatch):
    def fake_run(argv, **kwargs):
        assert argv == [sys.executable, "-I", "-m", "bandit", "--version"]
        assert kwargs["timeout"] == 30 and "shell" not in kwargs
        output = "bandit 1.9.4\n  python version = 3.13.2 (main, Feb  4 2026)\n"
        return subprocess.CompletedProcess(argv, 0, stdout=output, stderr="")

    monkeypatch.setattr(capabilities.subprocess, "run", fake_run)
    assert probe_bandit() == (True, "1.9.4")


def test_probe_semgrep_parses_bare_version(monkeypatch):
    def fake_run(argv, **kwargs):
        assert argv == [sys.executable, "-I", "-m", "semgrep", "--version"]
        return subprocess.CompletedProcess(argv, 0, stdout="1.181.0\n", stderr="")

    monkeypatch.setattr(capabilities.subprocess, "run", fake_run)
    assert probe_semgrep() == (True, "1.181.0", None)


def test_probe_semgrep_falls_back_to_console_entrypoint(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if "-m" in argv:
            return subprocess.CompletedProcess(argv, 2, stdout="", stderr="deprecated")
        return subprocess.CompletedProcess(argv, 0, stdout="1.181.0\n", stderr="")

    monkeypatch.setattr(capabilities.subprocess, "run", fake_run)
    assert probe_semgrep() == (True, "1.181.0", None)
    assert len(calls) == 2 and calls[1][:3] == [sys.executable, "-I", "-c"]


def test_probes_run_offline_with_utf8_decoding(monkeypatch):
    seen = []

    def fake_run(argv, **kwargs):
        seen.append((argv, kwargs))
        if "-m" in argv:
            return subprocess.CompletedProcess(argv, 2, stdout="", stderr="deprecated")
        return subprocess.CompletedProcess(argv, 0, stdout="1.181.0\n", stderr="")

    monkeypatch.setattr(capabilities.subprocess, "run", fake_run)
    probe_bandit()
    probe_semgrep()
    assert len(seen) == 3  # bandit, semgrep -m, semgrep -c fallback
    for _argv, kwargs in seen:
        assert kwargs["env"]["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
        assert kwargs["env"]["SEMGREP_SEND_METRICS"] == "off"
        assert kwargs["encoding"] == "utf-8" and kwargs["errors"] == "replace"
        assert "text" not in kwargs


def test_probe_decodes_undecodable_output_without_raising():
    code = "import sys; sys.stdout.buffer.write(b'\\xff\\xfe 1.2.3\\n')"
    available, version, reason = capabilities._run_version("x", [sys.executable, "-I", "-c", code])
    assert (available, version, reason) == (True, "1.2.3", None)


def test_semgrep_timeout_skips_fallback(monkeypatch):
    calls = []

    def timing_out(argv, **kwargs):
        calls.append(argv)
        raise subprocess.TimeoutExpired(argv, 30)

    monkeypatch.setattr(capabilities.subprocess, "run", timing_out)
    available, _version, reason = probe_semgrep()
    assert available is False and "TimeoutExpired" in reason
    assert len(calls) == 1


def test_semgrep_fallback_reason_preferred_unless_module_missing(monkeypatch):
    def run(argv, **kwargs):
        if "-m" in argv:
            return subprocess.CompletedProcess(argv, 2, stdout="", stderr="deprecated")
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="entrypoint broke")

    monkeypatch.setattr(capabilities.subprocess, "run", run)
    assert probe_semgrep() == (False, None, "entrypoint broke")

    def run_missing(argv, **kwargs):
        stderr = "No module named semgrep" if "-m" in argv else "ModuleNotFoundError: semgrep"
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr=stderr)

    monkeypatch.setattr(capabilities.subprocess, "run", run_missing)
    assert probe_semgrep() == (False, None, "No module named semgrep")


def test_probe_failures_report_unavailable(monkeypatch):
    def failing_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="No module named semgrep")

    monkeypatch.setattr(capabilities.subprocess, "run", failing_run)
    assert probe_bandit() == (False, None)
    assert probe_semgrep() == (False, None, "No module named semgrep")

    def timing_out(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 30)

    monkeypatch.setattr(capabilities.subprocess, "run", timing_out)
    available, version, reason = probe_semgrep()
    assert (available, version) == (False, None) and "TimeoutExpired" in reason

    def missing_interpreter(argv, **kwargs):
        raise FileNotFoundError(argv[0])

    monkeypatch.setattr(capabilities.subprocess, "run", missing_interpreter)
    assert probe_bandit() == (False, None)


def test_probe_bandit_for_real():
    available, version = probe_bandit()
    assert available is True
    assert version and version[0].isdigit()


@pytest.mark.skipif(importlib.util.find_spec("semgrep") is None, reason="semgrep extra absent")
def test_probe_semgrep_for_real():
    available, version, reason = probe_semgrep()
    assert available is True and reason is None
    assert version and version[0].isdigit()


async def test_probe_ollama_reachable_picks_allowlisted_model():
    tags = {
        "models": [
            {"name": "llama3.2:3b", "model": "llama3.2:3b"},
            {"name": "qwen2.5-coder:1.5b", "model": "qwen2.5-coder:1.5b"},
            {"name": "qwen2.5-coder:7b", "model": "qwen2.5-coder:7b"},
        ]
    }
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(return_value=httpx.Response(200, json={"version": "0.40.5"}))
        mock.get("/api/tags").mock(return_value=httpx.Response(200, json=tags))
        result = await probe_ollama(OLLAMA)
    assert result == {
        "reachable": True,
        "version": "0.40.5",
        "models": ["llama3.2:3b", "qwen2.5-coder:1.5b", "qwen2.5-coder:7b"],
        "model": "qwen2.5-coder:7b",
    }


async def test_probe_ollama_unreachable():
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(side_effect=httpx.ConnectError("connection refused"))
        result = await probe_ollama(OLLAMA + "/")  # trailing slash tolerated
    assert result == {"reachable": False, "version": None, "models": [], "model": None}


async def test_probe_ollama_filters_cloud_and_remote_models():
    tags = {
        "models": [
            {"name": "qwen3-coder:480b-cloud", "model": "qwen3-coder:480b-cloud"},
            {"name": "qwen2.5-coder:7b", "model": "qwen2.5-coder:7b", "remote_model": "x"},
            {"name": "gpt-oss:120b:cloud"},
            {"model": "qwen2.5-coder:1.5b"},
        ]
    }
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(return_value=httpx.Response(200, json={"version": "0.40.5"}))
        mock.get("/api/tags").mock(return_value=httpx.Response(200, json=tags))
        result = await probe_ollama(OLLAMA)
    assert result["reachable"] is True
    assert result["models"] == ["qwen2.5-coder:1.5b"]
    assert result["model"] == "qwen2.5-coder:1.5b"


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, text="<html>not ollama</html>"),
        httpx.Response(200, json=[1, 2, 3]),
        httpx.Response(502, text="bad gateway"),
    ],
)
async def test_probe_ollama_non_ollama_service_is_unreachable(response):
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(return_value=response)
        result = await probe_ollama(OLLAMA)
    assert result["reachable"] is False and result["version"] is None


async def test_probe_ollama_timeout_is_unreachable():
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(side_effect=httpx.ReadTimeout("slow"))
        result = await probe_ollama(OLLAMA)
    assert result["reachable"] is False


async def test_probe_ollama_tags_failure_keeps_reachable_without_models():
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(return_value=httpx.Response(200, json={"version": "0.40.5"}))
        mock.get("/api/tags").mock(return_value=httpx.Response(500, text="boom"))
        result = await probe_ollama(OLLAMA)
    assert result == {"reachable": True, "version": "0.40.5", "models": [], "model": None}


@pytest.mark.parametrize(
    ("models", "expected"),
    [(5, []), ("x", []), (None, []), ({"a": 1}, []), ([1, None, "s", {"name": "x"}], ["x"])],
)
async def test_probe_ollama_tolerates_malformed_tags_payload(models, expected):
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(return_value=httpx.Response(200, json={"version": "0.40.5"}))
        mock.get("/api/tags").mock(return_value=httpx.Response(200, json={"models": models}))
        result = await probe_ollama(OLLAMA)
    assert result == {"reachable": True, "version": "0.40.5", "models": expected, "model": None}
