"""Process-wide settings from VIBESCAN_* environment variables (and backend/.env) plus paths."""

import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}  # urlsplit().hostname strips the [] of [::1]

OLLAMA_URL_ERROR = "VIBESCAN_OLLAMA_URL must point at this machine (127.0.0.1 or localhost)"
CHILD_PROXY_ERROR = "VIBESCAN_CHILD_PROXY_FOR_TESTS must be http://127.0.0.1:<port>"
_CHILD_PROXY = re.compile(r"http://127\.0\.0\.1:([0-9]{1,5})")
NETWORK_TEST_SLOTS_ERROR = "VIBESCAN_NETWORK_TEST_SLOTS must look like 6379=54321,443=54322"
_TEST_SLOTS = re.compile(r"\d{1,5}=\d{1,5}(,\d{1,5}=\d{1,5})*", re.ASCII)
DNS_RESOLVER_ERROR = "VIBESCAN_DNS_RESOLVER_FOR_TESTS must be 127.0.0.1:<port>"
_DNS_RESOLVER = re.compile(r"127\.0\.0\.1:([0-9]{1,5})")


def _is_port(text: str) -> bool:
    return 1 <= int(text) <= 65535


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESCAN_",
        env_file=REPO_ROOT / "backend" / ".env",
        extra="ignore",
    )

    data_dir: Path = REPO_ROOT / "data"
    host: str = "127.0.0.1"
    port: int = 8000
    ollama_url: str = "http://127.0.0.1:11434"
    max_upload_bytes: int = 200 * 1024 * 1024
    max_declared_bytes: int = 500 * 1024 * 1024
    max_entries: int = 20_000
    max_file_bytes: int = 25 * 1024 * 1024
    max_ratio: int = 100
    max_depth: int = 32
    max_path_chars: int = 240
    scanner_timeout_s: int = 600
    retention_hours: int = Field(default=24, ge=1, le=720)  # same bounds as the API (R49)
    retention_sweep: bool = True  # tests switch the background sweep off (R49)
    semgrep_jobs: int = 0  # 0 = auto
    semgrep_max_memory_mib: int = 0  # 0 = auto
    child_proxy_for_tests: str | None = None
    network_off: bool = False  # VIBESCAN_NETWORK_OFF=1: the hard off for network checks (R71)
    network_test_slots: str | None = None  # "6379=54321,...": loopback targets only (M5)
    dns_resolver_for_tests: str | None = None  # "127.0.0.1:<port>" only (M6)

    @field_validator("ollama_url")
    @classmethod
    def _ollama_is_local(cls, value: str) -> str:
        try:
            parts = urlsplit(value)
            host = parts.hostname
        except ValueError:
            raise ValueError(OLLAMA_URL_ERROR) from None
        if parts.scheme not in ("http", "https") or host not in LOOPBACK_HOSTS:
            raise ValueError(OLLAMA_URL_ERROR)
        return value

    @field_validator("child_proxy_for_tests")
    @classmethod
    def _child_proxy_is_loopback(cls, value: str | None) -> str | None:
        if value is None:
            return None
        match = _CHILD_PROXY.fullmatch(value)
        if match is None or not 1 <= int(match.group(1)) <= 65535:
            raise ValueError(CHILD_PROXY_ERROR)
        return value

    @field_validator("network_test_slots")
    @classmethod
    def _test_slots_are_port_pairs(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if _TEST_SLOTS.fullmatch(value) is None or not all(
            _is_port(port) for pair in value.split(",") for port in pair.split("=")
        ):
            raise ValueError(NETWORK_TEST_SLOTS_ERROR)
        return value

    @field_validator("dns_resolver_for_tests")
    @classmethod
    def _dns_resolver_is_loopback(cls, value: str | None) -> str | None:
        if value is None:
            return None
        match = _DNS_RESOLVER.fullmatch(value)
        if match is None or not _is_port(match.group(1)):
            raise ValueError(DNS_RESOLVER_ERROR)
        return value

    @property
    def db_path(self) -> Path:
        return self.data_dir / "vibescan.db"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def ws_dir(self) -> Path:
        return self.data_dir / "ws"

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def capabilities_path(self) -> Path:
        return self.data_dir / "capabilities.json"

    @property
    def static_dir(self) -> Path:
        return REPO_ROOT / "backend" / "static" / "web"

    @property
    def rules_dir(self) -> Path:
        return REPO_ROOT / "backend" / "rules"

    def ensure_dirs(self) -> None:
        for directory in (self.data_dir, self.uploads_dir, self.ws_dir, self.logs_dir):
            directory.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
