import pytest
from pydantic import ValidationError

from app.config import REPO_ROOT, Settings, get_settings


def test_defaults_point_at_repo_data_dir(monkeypatch):
    monkeypatch.delenv("VIBESCAN_DATA_DIR", raising=False)
    s = Settings(_env_file=None)
    assert (REPO_ROOT / "backend" / "pyproject.toml").is_file()
    assert s.data_dir == REPO_ROOT / "data"
    assert s.host == "127.0.0.1"
    assert s.port == 8000
    assert s.ollama_url == "http://127.0.0.1:11434"
    assert s.max_upload_bytes == 200 * 1024 * 1024
    assert s.max_declared_bytes == 500 * 1024 * 1024
    assert s.max_entries == 20_000
    assert s.max_file_bytes == 25 * 1024 * 1024
    assert s.max_ratio == 100
    assert s.max_depth == 32
    assert s.max_path_chars == 240
    assert s.scanner_timeout_s == 600
    assert s.retention_hours == 24


def test_derived_paths_follow_data_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("VIBESCAN_DATA_DIR", str(tmp_path / "d"))
    s = Settings(_env_file=None)
    assert s.data_dir == tmp_path / "d"
    assert s.db_path == tmp_path / "d" / "vibescan.db"
    assert s.uploads_dir == tmp_path / "d" / "uploads"
    assert s.ws_dir == tmp_path / "d" / "ws"
    assert s.logs_dir == tmp_path / "d" / "logs"
    assert s.capabilities_path == tmp_path / "d" / "capabilities.json"
    assert s.static_dir == REPO_ROOT / "backend" / "static" / "web"
    assert s.rules_dir == REPO_ROOT / "backend" / "rules"


def test_env_overrides_scalars(monkeypatch):
    monkeypatch.setenv("VIBESCAN_PORT", "8123")
    monkeypatch.setenv("VIBESCAN_OLLAMA_URL", "http://127.0.0.1:11500")
    monkeypatch.setenv("VIBESCAN_RETENTION_HOURS", "3")
    s = Settings(_env_file=None)
    assert (s.port, s.ollama_url, s.retention_hours) == (8123, "http://127.0.0.1:11500", 3)


def test_unknown_env_keys_are_ignored(monkeypatch):
    monkeypatch.setenv("VIBESCAN_NOT_A_SETTING", "boom")
    assert Settings(_env_file=None).port == 8000


def test_ensure_dirs_creates_tree_in_unicode_path(tmp_path):
    data = tmp_path / "Ümer Waheed" / "data"
    s = Settings(_env_file=None, data_dir=data)
    s.ensure_dirs()
    s.ensure_dirs()  # idempotent
    assert data.is_dir() and (data / "uploads").is_dir()
    assert (data / "ws").is_dir() and (data / "logs").is_dir()


def test_get_settings_is_cached_until_cleared(tmp_data_dir):
    first = get_settings()
    assert first is get_settings()
    assert first.data_dir == tmp_data_dir
    get_settings.cache_clear()
    assert get_settings() is not first


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:11434",
        "http://localhost:11434",
        "https://localhost",
        "http://[::1]:11434",
    ],
)
def test_ollama_url_accepts_loopback(url):
    assert Settings(_env_file=None, ollama_url=url).ollama_url == url


@pytest.mark.parametrize(
    "url",
    [
        "http://ollama.example:11434",
        "http://127.0.0.1.evil.example:11434",
        "http://192.168.1.5:11434",
        "ftp://127.0.0.1:11434",
        "127.0.0.1:11434",
        "http://[::1",
        "",
    ],
)
def test_ollama_url_rejects_non_local_hosts(url):
    with pytest.raises(ValidationError, match="must point at this machine"):
        Settings(_env_file=None, ollama_url=url)


def test_ollama_url_env_is_validated(monkeypatch):
    monkeypatch.setenv("VIBESCAN_OLLAMA_URL", "http://ollama.example:11434")
    with pytest.raises(ValidationError, match="VIBESCAN_OLLAMA_URL"):
        Settings(_env_file=None)


def test_semgrep_settings_default_to_auto(tmp_data_dir):
    s = Settings()
    assert (s.semgrep_jobs, s.semgrep_max_memory_mib, s.child_proxy_for_tests) == (0, 0, None)


@pytest.mark.parametrize(
    "value", ["http://127.0.0.1:8899", "http://127.0.0.1:1", "http://127.0.0.1:65535"]
)
def test_child_proxy_accepts_loopback_ip_and_port(monkeypatch, tmp_data_dir, value):
    monkeypatch.setenv("VIBESCAN_CHILD_PROXY_FOR_TESTS", value)
    assert Settings().child_proxy_for_tests == value


@pytest.mark.parametrize(
    "value",
    [
        "http://localhost:8899",
        "https://127.0.0.1:8899",
        "http://127.0.0.1",
        "http://10.0.0.1:80",
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://127.0.0.1:80/x",
        "socks5://127.0.0.1:1080",
    ],
)
def test_child_proxy_rejects_everything_else(monkeypatch, tmp_data_dir, value):
    monkeypatch.setenv("VIBESCAN_CHILD_PROXY_FOR_TESTS", value)
    with pytest.raises(ValidationError, match=r"127\.0\.0\.1:<port>"):
        Settings()


@pytest.mark.parametrize("value", ["0", "-1", "721", "100000"])
def test_retention_hours_out_of_range_is_rejected(monkeypatch, value):
    monkeypatch.setenv("VIBESCAN_RETENTION_HOURS", value)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


@pytest.mark.parametrize("value", ["1", "720"])
def test_retention_hours_bounds_are_accepted(monkeypatch, value):
    monkeypatch.setenv("VIBESCAN_RETENTION_HOURS", value)
    assert Settings(_env_file=None).retention_hours == int(value)


def test_network_settings_default_off_the_test_hooks(tmp_data_dir):
    s = Settings()
    assert (s.network_off, s.network_test_slots, s.dns_resolver_for_tests) == (False, None, None)


def test_network_off_reads_the_hard_switch(monkeypatch, tmp_data_dir):
    monkeypatch.setenv("VIBESCAN_NETWORK_OFF", "1")
    assert Settings().network_off is True


@pytest.mark.parametrize("value", ["6379=54321,443=54322", "1=65535", "22=2222"])
def test_network_test_slots_accepts_port_pairs(monkeypatch, tmp_data_dir, value):
    monkeypatch.setenv("VIBESCAN_NETWORK_TEST_SLOTS", value)
    assert Settings().network_test_slots == value


@pytest.mark.parametrize("value", ["6379:1", "0=1", "6379=70000", "6379=1,", "", "a=b"])
def test_network_test_slots_rejects_everything_else(monkeypatch, tmp_data_dir, value):
    monkeypatch.setenv("VIBESCAN_NETWORK_TEST_SLOTS", value)
    with pytest.raises(
        ValidationError, match="VIBESCAN_NETWORK_TEST_SLOTS must look like 6379=54321,443=54322"
    ):
        Settings()


@pytest.mark.parametrize("value", ["127.0.0.1:5353", "127.0.0.1:1", "127.0.0.1:65535"])
def test_dns_resolver_for_tests_accepts_loopback(monkeypatch, tmp_data_dir, value):
    monkeypatch.setenv("VIBESCAN_DNS_RESOLVER_FOR_TESTS", value)
    assert Settings().dns_resolver_for_tests == value


@pytest.mark.parametrize(
    "value", ["10.0.0.1:53", "127.0.0.1:0", "localhost:53", "127.0.0.1:70000", "127.0.0.1"]
)
def test_dns_resolver_for_tests_rejects_everything_else(monkeypatch, tmp_data_dir, value):
    monkeypatch.setenv("VIBESCAN_DNS_RESOLVER_FOR_TESTS", value)
    with pytest.raises(
        ValidationError, match=r"VIBESCAN_DNS_RESOLVER_FOR_TESTS must be 127\.0\.0\.1:<port>"
    ):
        Settings()
