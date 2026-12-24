import pytest

from app.projects.keys import (
    ARCHIVE_EXTENSIONS,
    UNTITLED,
    name_key,
    project_display_name,
    project_key,
)


@pytest.mark.parametrize(
    ("raw", "key"),
    [
        ("flask-vibe.zip", "flask-vibe"),
        ("Flask-Vibe.ZIP", "flask-vibe"),
        ("flask-vibe (1).zip", "flask-vibe"),
        ("My Shop (1).ZIP", "my shop"),
        ("report - Copy.zip", "report"),
        ("a (1) (2).zip", "a (1)"),  # one duplicate suffix only
        ("v2 (final).zip", "v2 (final)"),
        ("app(1).zip", "app(1)"),  # no space: not a browser duplicate
        ("app.tar.gz", "app"),
        ("app.TGZ", "app"),
        ("app.tar.bz2", "app"),
        ("app.tbz2", "app"),
        ("app.tar.xz", "app"),
        ("app.txz", "app"),
        ("app.tar", "app"),
        ("  My App.zip  ", "my app"),
        ("backup.zip.zip", "backup.zip"),  # one extension only
        ("notes.txt", "notes.txt"),
        ("app.gz", "app.gz"),
        (".zip", UNTITLED),
        ("", UNTITLED),
        (None, UNTITLED),
        ("Ümer-App.zip", "ümer-app"),
        ("Straße.zip", "strasse"),  # casefold, not lower
    ],
)
def test_project_key(raw, key):
    assert project_key(raw) == key


def test_display_name_keeps_case_and_name_key_only_casefolds():
    assert project_display_name("Flask-Vibe.tar.gz") == "Flask-Vibe"
    assert project_display_name("My Shop (1).ZIP") == "My Shop"
    assert project_display_name("report - Copy.zip") == "report"
    assert project_display_name(None) == "untitled"
    assert name_key("  Shop Backend ") == "shop backend"
    assert name_key("Shop (1)") == "shop (1)"  # the clash check strips nothing


def test_archive_extensions_cover_the_contract_set():
    assert set(ARCHIVE_EXTENSIONS) == {
        ".zip",
        ".tar",
        ".tar.gz",
        ".tgz",
        ".tar.bz2",
        ".tbz2",
        ".tar.xz",
        ".txz",
    }
    assert ARCHIVE_EXTENSIONS[:3] == (".tar.gz", ".tar.bz2", ".tar.xz")  # longest first
