"""What this machine can run: Semgrep/Bandit (from setup's capabilities.json) and Ollama probes."""

import json
import logging
import os
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

import httpx

logger = logging.getLogger("vibescan.capabilities")

ALLOWED_MODELS = ("qwen2.5-coder:7b", "qwen2.5-coder:1.5b")
PROBE_TIMEOUT_S = 30
OLLAMA_TIMEOUT_S = 3.0
# Keep the probes offline: Semgrep must not phone semgrep.dev for a version check or metrics.
PROBE_ENV_OVERRIDES = {"SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"}
_TIMEOUT_SUFFIX = "TimeoutExpired"
MISSING_REASON = "capabilities.json not found or unreadable; run setup to probe Semgrep"


@dataclass
class Capabilities:
    semgrep_available: bool = False
    semgrep_version: str | None = None
    semgrep_reason: str | None = None
    bandit_available: bool = False
    bandit_version: str | None = None
    written_at: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _opt_str(value: object) -> str | None:
    return None if value is None else str(value)


def _run_version(module: str, argv: list[str] | None = None) -> tuple[bool, str | None, str | None]:
    """Run a `--version` probe (default argv: `<venv python> -I -m <module> --version`).

    Returns (available, version, reason); never raises.
    """
    argv = argv or [sys.executable, "-I", "-m", module, "--version"]
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=PROBE_TIMEOUT_S,
            check=False,
            env={**os.environ, **PROBE_ENV_OVERRIDES},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, None, f"{module} probe failed: {type(exc).__name__}"
    if proc.returncode != 0:
        lines = (proc.stderr or proc.stdout).strip().splitlines()
        reason = lines[-1][:200] if lines else f"{module} exited with code {proc.returncode}"
        return False, None, reason
    lines = (proc.stdout or proc.stderr).strip().splitlines()
    if not lines:
        return False, None, f"{module} printed no version"
    return True, lines[0].strip().split()[-1], None


def probe_bandit() -> tuple[bool, str | None]:
    available, version, _reason = _run_version("bandit")
    return available, version


# Recent Semgrep releases deprecate `python -m semgrep` and exit 2; their console entrypoint
# still works, so it is the fallback when the module form fails.
_SEMGREP_ENTRYPOINT = (
    "import sys; sys.argv = ['semgrep', '--version']; "
    "from semgrep.console_scripts.entrypoint import main; sys.exit(main())"
)


def probe_semgrep() -> tuple[bool, str | None, str | None]:
    result = _run_version("semgrep")
    reason = result[2] or ""
    if result[0] or reason.endswith(_TIMEOUT_SUFFIX):
        return result  # success, or a hang that would recur on the fallback
    fallback = _run_version("semgrep", [sys.executable, "-I", "-c", _SEMGREP_ENTRYPOINT])
    if fallback[0] or "No module named" not in reason:
        return fallback
    return result


def _read_json_object(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        logger.warning("Ignoring unreadable %s (%s)", path, exc)
        return None
    if not isinstance(data, dict):
        logger.warning("Ignoring %s: expected a JSON object", path)
        return None
    return data


def load_capabilities(path: Path) -> Capabilities:
    data = _read_json_object(path)
    if data is None:
        available, version = probe_bandit()
        return Capabilities(
            semgrep_available=False,
            semgrep_reason=MISSING_REASON,
            bandit_available=available,
            bandit_version=version,
        )
    semgrep = data.get("semgrep")
    bandit = data.get("bandit")
    semgrep = semgrep if isinstance(semgrep, dict) else {}
    bandit = bandit if isinstance(bandit, dict) else {}
    return Capabilities(
        semgrep_available=bool(semgrep.get("available", False)),
        semgrep_version=_opt_str(semgrep.get("version")),
        semgrep_reason=_opt_str(semgrep.get("reason")),
        bandit_available=bool(bandit.get("available", False)),
        bandit_version=_opt_str(bandit.get("version")),
        written_at=_opt_str(data.get("written_at")),
    )


def _local_model_name(entry: object) -> str | None:
    """Tag of an installed local model, or None for cloud/remote entries and junk."""
    if not isinstance(entry, dict):
        return None
    name = str(entry.get("name") or entry.get("model") or "")
    if not name or entry.get("remote_model"):
        return None
    if name.endswith("-cloud") or name.endswith(":cloud"):
        return None
    return name


async def probe_ollama(url: str) -> dict:
    base = url.rstrip("/")
    result: dict = {"reachable": False, "version": None, "models": [], "model": None}
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=OLLAMA_TIMEOUT_S) as client:
            version = await client.get(f"{base}/api/version")
            version.raise_for_status()
            result["version"] = _opt_str(version.json().get("version"))
            result["reachable"] = True
            tags = await client.get(f"{base}/api/tags")
            tags.raise_for_status()
            models = tags.json().get("models")
            entries = models if isinstance(models, list) else []
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, AttributeError):
        return result
    names = [name for name in (_local_model_name(e) for e in entries) if name]
    result["models"] = names
    result["model"] = next((tag for tag in ALLOWED_MODELS if tag in names), None)
    sizes = {
        _local_model_name(e): e["size"] for e in entries if isinstance(e, dict) and "size" in e
    }
    if sizes:  # which other model to pick depends on what fits this PC
        result["sizes"] = sizes
    return result
