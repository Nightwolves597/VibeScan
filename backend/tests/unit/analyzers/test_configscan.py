import time
from collections import Counter

from app.analyzers import configscan
from app.analyzers.configscan import is_config_file, read_config, scan_config, truthy
from app.analyzers.limits import CONFIG_JSON_MAX_BYTES

FLAGS = """{
  "debug": true,
  "mfaRequired": false,
  "rateLimit": { "enabled": false, "loginAttemptsPerMinute": 0 },
  "cors": { "origins": ["*"], "credentials": true },
  "adminConsole": { "enabled": true, "path": "/__admin", "basicAuth": "admin:admin" }
}
"""


def flags(rel, text):
    return {(f.key, f.line): f.value for f in scan_config(rel, text, Counter())}


def test_json_keys_lines_and_nesting():
    assert flags("config/feature-flags.json", FLAGS) == {
        ("debug", 2): True,
        ("mfaRequired", 3): False,
        ("rateLimit.enabled", 4): False,
        ("rateLimit.loginAttemptsPerMinute", 4): 0,
        ("cors.origins", 5): ["*"],
        ("cors.credentials", 5): True,
        ("adminConsole.enabled", 6): True,
        ("adminConsole.path", 6): "/__admin",
        ("adminConsole.basicAuth", 6): "admin:admin",
    }


def test_env_and_yaml_lines():
    assert flags(".env", "# c\nRATE_LIMIT_ENABLED=false\nMFA_REQUIRED='0'\n") == {
        ("RATE_LIMIT_ENABLED", 2): "false",
        ("MFA_REQUIRED", 3): "0",
    }
    assert flags("cfg.yml", "rateLimit:\n  enabled: false  # off\nusers:\n  - a\nx: *alias\n") == {
        ("rateLimit.enabled", 2): "false",
        ("x", 5): "*alias",
    }


def test_skips_and_truthiness():
    assert not is_config_file("package-lock.json") and not is_config_file("tsconfig.base.json")
    assert not is_config_file("web/node_modules/a/package.json") and not is_config_file("a.js.map")
    assert is_config_file(".env.example") and is_config_file("config/flags.json")
    assert [truthy(v) for v in (False, 0, "false", "OFF", "no", True, 1, "Yes", "on", "maybe")] == [
        False,
        False,
        False,
        False,
        False,
        True,
        True,
        True,
        True,
        None,
    ]
    assert scan_config("deep.json", "{" + '"a": {' * 7 + "}" * 8, Counter()) == []


def test_yaml_lockfile_lists_and_block_scalars_are_not_flags():
    assert not is_config_file("pnpm-lock.yaml") and is_config_file("deploy/app.yaml")
    text = (
        "app:\n  hosts:\n    - name: a\n      admin: true\n  desc: |\n    enabled: false\n  on: 1\n"
    )
    assert flags("c.yaml", text) == {("app.on", 7): "1"}


def complete(rel, text):
    return read_config(rel, text, Counter())[1]


def test_a_config_file_read_to_completion_is_complete():
    # R50: a config file read whole (JSON parsed within the caps, .env / YAML scanned with no
    # regex timeout) may resolve its old analyzer findings (I7).
    flags, done = read_config("config/feature-flags.json", FLAGS, Counter())
    assert done and ("mfaRequired", 3) in {(f.key, f.line) for f in flags}
    assert complete(".env", "MFA_REQUIRED=false\n") and complete("c.yaml", "a:\n  b: 1\n")
    assert complete("empty.json", "{}") and complete("list.json", "[1, 2]")


def test_a_config_file_not_read_to_completion_is_not_complete():
    assert not complete("bad.json", '{"mfaRequired": tru')
    assert not complete("deep.json", "{" + '"a": {' * 7 + "}" * 8)
    assert not complete("nested.json", "[" * 100_000 + "]" * 100_000)  # RecursionError
    big = '{"k": "' + "x" * CONFIG_JSON_MAX_BYTES + '"}'
    started = time.monotonic()
    assert not complete("big.json", big)
    assert time.monotonic() - started < 2
    assert read_config("app.py", "x = 1\n", Counter()) == ([], False)


def test_a_regex_timeout_leaves_env_and_yaml_incomplete(monkeypatch):
    real = configscan.rx_search

    def search(rx, text, counter, **kw):  # every line with a "#" times out
        if "#" not in text:
            return real(rx, text, counter, **kw)
        counter["regex_timeouts"] += 1
        return None

    monkeypatch.setattr(configscan, "rx_search", search)
    counter = Counter({"regex_timeouts": 4})
    flags, done = read_config(".env", "MFA_REQUIRED=false\nX=1 #\n", counter)
    assert ([f.key for f in flags], done) == (["MFA_REQUIRED"], False)  # found flags still count
    flags, done = read_config("c.yml", "mfaRequired: false\nx: 1 #\n", counter)
    assert ([f.key for f in flags], done) == (["mfaRequired"], False)
    assert counter["regex_timeouts"] == 6
