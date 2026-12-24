import hashlib
import http.client
import importlib.util
import io
import json
import sys
import urllib.error
from pathlib import Path

import pytest

from tests.script_helpers import load_script

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "fetch_rules.py"

DEFAULT_YAML = """rules:
- id: python.flask.sqli
  message: SQL injection
  severity: ERROR
  languages: [python]
  pattern: cur.execute(f"...")
- id: javascript.express.xss
  message: XSS
  severity: WARNING
  languages: [javascript]
  pattern: res.send($X)
"""

NODEJSSCAN_YAML = """rules:
- id: javascript.express.xss
  message: duplicate of the default pack
  severity: WARNING
  languages: [javascript]
  pattern: res.send($X)
- id: nodejsscan.nosql_injection
  message: NoSQL injection
  severity: ERROR
  languages: [javascript]
  pattern: $M.find(req.query)
"""


class FakeResponse(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


@pytest.fixture
def fetch():
    spec = importlib.util.spec_from_file_location("fetch_rules", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def fake_net(fetch, monkeypatch):
    seen = []

    def fake_urlopen(req, timeout=0):
        url = req.full_url if hasattr(req, "full_url") else req
        seen.append((url, timeout))
        if url.endswith("/p/default"):
            return FakeResponse(DEFAULT_YAML.encode())
        if url.endswith("/p/nodejsscan"):
            return FakeResponse(NODEJSSCAN_YAML.encode())
        raise urllib.error.URLError("unknown url")

    monkeypatch.setattr(fetch.urllib.request, "urlopen", fake_urlopen)
    return seen


def test_constants(fetch):
    assert fetch.PACKS == (
        ("default", "https://semgrep.dev/c/p/default"),
        ("nodejsscan", "https://semgrep.dev/c/p/nodejsscan"),
    )
    assert fetch.DEFAULT_DEST == fetch.REPO_ROOT / "backend" / "rules" / "vendor"
    assert (
        "Semgrep Rules License" in fetch.LICENSE_TEXT
        and "https://semgrep.dev/legal/rules-license" in fetch.LICENSE_TEXT
    )


def test_split_and_join_rules(fetch):
    header, rules = fetch.split_rules(DEFAULT_YAML)
    assert header == "rules:\n"
    assert [r[0] for r in rules] == ["python.flask.sqli", "javascript.express.xss"]
    assert rules[0][1].startswith("- id: python.flask.sqli\n") and "pattern:" in rules[0][1]
    assert fetch.join_rules(header, rules) == DEFAULT_YAML
    assert fetch.split_rules("# empty\n") == ("# empty\n", [])


def test_dedupe_drops_duplicates_from_later_packs(fetch):
    texts, counts = fetch.dedupe_packs([("default", DEFAULT_YAML), ("nodejsscan", NODEJSSCAN_YAML)])
    assert counts == {"default": 2, "nodejsscan": 1}
    assert "javascript.express.xss" in texts["default"]
    assert "javascript.express.xss" not in texts["nodejsscan"]
    assert "nodejsscan.nosql_injection" in texts["nodejsscan"]
    assert texts["default"] == DEFAULT_YAML


def test_main_downloads_writes_manifest_and_license(fetch, fake_net, tmp_path, capsys):
    dest = tmp_path / "vendor"
    assert fetch.main(["--dest", str(dest)]) == 0
    assert [u for u, _ in fake_net] == [
        "https://semgrep.dev/c/p/default",
        "https://semgrep.dev/c/p/nodejsscan",
    ]
    assert (dest / "default.yaml").read_text(encoding="utf-8") == DEFAULT_YAML
    nodejs = (dest / "nodejsscan.yaml").read_text(encoding="utf-8")
    assert "nodejsscan.nosql_injection" in nodejs and "javascript.express.xss" not in nodejs
    manifest = json.loads((dest / "manifest.json").read_text(encoding="utf-8"))
    assert set(manifest["packs"]) == {"default", "nodejsscan"}
    entry = manifest["packs"]["default"]
    assert set(entry) == {"url", "sha256", "rules", "fetched_at"}
    assert entry["rules"] == 2 and manifest["packs"]["nodejsscan"]["rules"] == 1
    assert entry["sha256"] == hashlib.sha256((dest / "default.yaml").read_bytes()).hexdigest()
    assert "Semgrep Rules License" in (dest / "LICENSE.txt").read_text(encoding="utf-8")
    out = capsys.readouterr().out
    assert "default: 2 rules" in out and "nodejsscan: 1 rules" in out


def test_check_passes_then_fails_after_tampering(fetch, fake_net, tmp_path):
    dest = tmp_path / "vendor"
    assert fetch.main(["--dest", str(dest)]) == 0
    calls_before = len(fake_net)
    assert fetch.main(["--check", "--dest", str(dest)]) == 0
    assert len(fake_net) == calls_before  # --check never touches the network
    (dest / "default.yaml").write_text("rules: []\n", encoding="utf-8")
    assert fetch.main(["--check", "--dest", str(dest)]) == 1
    problems = fetch.check(dest)
    assert any("sha256" in p for p in problems)
    (dest / "manifest.json").unlink()
    assert fetch.check(dest) == ["manifest.json is missing (run scripts/fetch_rules.py)"]
    assert fetch.check(tmp_path / "nowhere")[0].startswith("manifest.json is missing")


def test_network_failure_exits_2_and_keeps_old_files(fetch, monkeypatch, tmp_path, capsys):
    dest = tmp_path / "vendor"
    dest.mkdir()
    (dest / "default.yaml").write_text("old\n", encoding="utf-8")

    def down(req, timeout=0):
        raise urllib.error.URLError("name resolution failed")

    monkeypatch.setattr(fetch.urllib.request, "urlopen", down)
    assert fetch.main(["--dest", str(dest)]) == 2
    assert (dest / "default.yaml").read_text(encoding="utf-8") == "old\n"
    assert "name resolution failed" in capsys.readouterr().err


def test_http_error_and_empty_body_are_network_failures(fetch, monkeypatch, tmp_path):
    def http_500(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 500, "boom", hdrs=None, fp=None)

    monkeypatch.setattr(fetch.urllib.request, "urlopen", http_500)
    assert fetch.main(["--dest", str(tmp_path / "v")]) == 2
    monkeypatch.setattr(fetch.urllib.request, "urlopen", lambda req, timeout=0: FakeResponse(b""))
    assert fetch.main(["--dest", str(tmp_path / "v")]) == 2


CAPTIVE_PORTAL = b"<!DOCTYPE html><html><head><title>Sign in to Wi-Fi</title></head></html>"


@pytest.mark.parametrize(
    "body",
    [
        CAPTIVE_PORTAL,
        b"rules: []\n",  # a rules key but no rules
        b"- id: x.y\n  message: m\n",  # rules without the top-level key
        b"<html>\nrules:\n- id: a.b\n</html>",  # `rules:` is not at the start of a line
        b"not yaml at all\n",
    ],
)
def test_a_download_that_is_not_a_rules_file_exits_2_and_writes_nothing(
    fetch, monkeypatch, tmp_path, capsys, body
):
    dest = tmp_path / "vendor"
    dest.mkdir()
    (dest / "default.yaml").write_text("old\n", encoding="utf-8")
    responses = iter([FakeResponse(DEFAULT_YAML.encode()), FakeResponse(body)])
    monkeypatch.setattr(fetch.urllib.request, "urlopen", lambda req, timeout=0: next(responses))
    assert fetch.main(["--dest", str(dest)]) == 2
    err = capsys.readouterr().err
    assert "nodejsscan" in err and "not a Semgrep rules file" in err and "Traceback" not in err
    assert sorted(p.name for p in dest.iterdir()) == ["default.yaml"]  # not even the good pack
    assert (dest / "default.yaml").read_text(encoding="utf-8") == "old\n"


def test_a_utf8_bom_before_rules_is_accepted(fetch):
    fetch.validate_pack("default", "﻿" + DEFAULT_YAML)
    with pytest.raises(fetch.NotRulesError):
        fetch.validate_pack("default", CAPTIVE_PORTAL.decode())


@pytest.mark.parametrize(
    "error",
    [
        http.client.IncompleteRead(b"abc", 100),
        http.client.RemoteDisconnected("Remote end closed connection"),
        http.client.BadStatusLine("garbage"),
    ],
)
def test_http_client_errors_are_network_failures(fetch, monkeypatch, tmp_path, capsys, error):
    def broken(req, timeout=0):
        raise error

    monkeypatch.setattr(fetch.urllib.request, "urlopen", broken)
    assert fetch.main(["--dest", str(tmp_path / "v")]) == 2
    err = capsys.readouterr().err
    assert "network failure" in err and "Traceback" not in err


def test_a_read_that_fails_midway_is_a_network_failure(fetch, monkeypatch, tmp_path):
    class Truncated(FakeResponse):
        def read(self, *a):
            raise http.client.IncompleteRead(b"partial")

    monkeypatch.setattr(fetch.urllib.request, "urlopen", lambda req, timeout=0: Truncated(b"x"))
    assert fetch.main(["--dest", str(tmp_path / "v")]) == 2


def test_packs_are_written_atomically_and_leave_no_temp_files(fetch, fake_net, tmp_path):
    dest = tmp_path / "vendor"
    assert fetch.main(["--dest", str(dest)]) == 0
    assert sorted(p.name for p in dest.iterdir()) == [
        "LICENSE.txt",
        "default.yaml",
        "manifest.json",
        "nodejsscan.yaml",
    ]


def test_a_failed_write_keeps_the_old_file_and_removes_the_temp_file(fetch, monkeypatch, tmp_path):
    (tmp_path / "vendor").mkdir()
    target = tmp_path / "vendor" / "default.yaml"
    target.write_text("old\n", encoding="utf-8")

    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(fetch.os, "replace", boom)
    with pytest.raises(OSError):
        fetch.atomic_write(target, b"new\n")
    assert target.read_text(encoding="utf-8") == "old\n"
    assert [p.name for p in target.parent.iterdir()] == ["default.yaml"]


def test_atomic_write_goes_through_a_temp_file_and_os_replace(fetch, monkeypatch, tmp_path):
    calls = []
    real_replace = fetch.os.replace

    def spy(src, dst):
        calls.append((Path(src).name, Path(dst).name, Path(src).read_bytes()))
        return real_replace(src, dst)

    monkeypatch.setattr(fetch.os, "replace", spy)
    fetch.atomic_write(tmp_path / "x.yaml", b"data")
    [(src_name, dst_name, content)] = calls
    assert dst_name == "x.yaml" and src_name != "x.yaml" and content == b"data"


# ---- mapping gate (M2-B18) ---------------------------------------------------------------------

PACK = Path(__file__).resolve().parents[1] / "fixtures" / "semgrep" / "mapping_pack.yaml"
JS_ID = "vibescan.synthetic.js.zz-unmapped-thing"
# check() rejects a pack with no rules, so the second pack holds one dropped (non-security) rule.
NODEJS_PACK = """rules:
- id: vibescan.synthetic.nodejs.style-note
  languages: [javascript]
  severity: INFO
  message: synthetic rule for the mapping gate
  pattern: note(...)
  metadata:
    category: best-practice
"""


@pytest.fixture
def fr():
    return load_script("fetch_rules")


def _vendor(fr, tmp_path) -> Path:
    dest = tmp_path / "vendor"
    fr.write_vendor(
        dest,
        {"default": PACK.read_text(encoding="utf-8"), "nodejsscan": NODEJS_PACK},
        {"default": 5, "nodejsscan": 1},
        dict(fr.PACKS),
    )
    return dest


def test_mapping_fails_on_a_supported_language_residual(fr, tmp_path, capsys):
    assert fr.main(["--check", "--mapping", "--dest", str(_vendor(fr, tmp_path))]) == 1
    out = capsys.readouterr().out
    assert "[fetch_rules] mapping: override=0 vibescan=0 prefix=0 cwe=1 keyword=0 none=2" in out
    assert f"[fetch_rules] uncategorised: {JS_ID} (javascript)" in out
    sol = "vibescan.synthetic.sol.zz-unmapped-thing"
    assert f"[fetch_rules] info: uncategorised {sol} (solidity)" in out
    assert "slow-loop" not in out and "synthetic_marker" not in out
    assert "style-note" not in out


def test_an_override_clears_the_residual(fr, tmp_path):
    ov = tmp_path / "ov.yaml"
    ov.write_text(f"overrides:\n  {JS_ID}: exposure\nprefixes: {{}}\n", encoding="utf-8")
    dest = _vendor(fr, tmp_path)
    assert fr.main(["--check", "--mapping", "--dest", str(dest), "--overrides", str(ov)]) == 0


def test_emit_overrides_prints_ids_only(fr, tmp_path, capsys):
    assert fr.main(["--emit-overrides", "--dest", str(_vendor(fr, tmp_path))]) == 0
    assert capsys.readouterr().out == f"{JS_ID}: uncategorised  # \n"


def test_plain_check_never_imports_yaml(fr, tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)  # any import of yaml now raises
    assert fr.main(["--check", "--dest", str(_vendor(fr, tmp_path))]) == 0
