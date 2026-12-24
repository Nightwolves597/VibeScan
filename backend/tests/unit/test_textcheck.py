import pytest

from app.textcheck import has_forbidden_controls


@pytest.mark.parametrize(
    "text",
    [
        "a\x00b",
        "tab\there",
        "new\nline",
        "\x7f",
        "\x85",
        "\u202e",
        "\u2066",
        "\u200f",
        "\u061c",
        "a\u200db",  # zero-width joiner
        "\u200b",
        "\u2028",
        "\u2060",
        "\ufeff",
        "\U000e0041",
    ],
)
def test_rejects_c0_c1_and_bidi_controls(text):
    assert has_forbidden_controls(text)


@pytest.mark.parametrize("text", ["Shop backend", "Ümer's app 🚀", "a b", ""])
def test_accepts_ordinary_text(text):
    assert not has_forbidden_controls(text)
