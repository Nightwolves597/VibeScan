"""The M3/M5/M6 lanes' third-party packages are runtime dependencies (contract R82)."""

from __future__ import annotations

from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]


def test_the_lane_dependencies_are_runtime_dependencies():
    text = (BACKEND / "pyproject.toml").read_text("utf-8")
    deps = text[text.index("dependencies = [") : text.index("]", text.index("dependencies = ["))]
    for pin in ('"dnspython>=2.7,<3"', '"cryptography>=50.0.2"', '"h11>=0.16.0"'):
        assert pin in deps, pin
    assert "publicsuffixlist" not in text


def test_they_import():
    import cryptography.x509  # noqa: F401
    import dns.message  # noqa: F401
    import h11  # noqa: F401
