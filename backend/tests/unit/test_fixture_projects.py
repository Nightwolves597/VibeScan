import re
import zipfile

from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import zip_project

FLASK_VIBE = FIXTURE_PROJECTS / "flask-vibe"
CLEAN = FIXTURE_PROJECTS / "clean-control"

# Bandit test id -> regex that must appear somewhere in the vulnerable fixture
EXPECTED_PATTERNS = {
    "B608": r'execute\(f"SELECT',
    "B602": r"shell=True",
    "B301": r"pickle\.loads\(",
    "B506": r"yaml\.load\(\w+\)",
    "B105": r'JWT_SECRET = "secret123"',
    "B311": r"token = str\(random\.random\(\)\)",
    "B501": r"verify=False",
    "B324": r"hashlib\.md5\(",
    "B201": r"debug=True",
    "B104": r'host="0\.0\.0\.0"',
    "B113": r'requests\.get\("http://weather\.example\.com/today"\)',
    "B101": r"assert session\.get",
}


def _concat(project) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in project.rglob("*") if p.is_file())


def test_flask_vibe_contains_every_expected_pattern():
    text = _concat(FLASK_VIBE)
    missing = [tid for tid, rx in EXPECTED_PATTERNS.items() if not re.search(rx, text)]
    assert missing == []
    assert (FLASK_VIBE / ".env").is_file()


def test_clean_control_has_no_obvious_sins():
    text = _concat(CLEAN)
    for rx in (
        r"shell=True",
        r"debug=True",
        r"0\.0\.0\.0",
        r"pickle",
        r"md5",
        r"random\.random",
        r'execute\(f"',
        r"\.format\(",
        r"verify=False",
        r"\bassert\b",
    ):
        assert not re.search(rx, text), rx
    assert "timeout=" in text
    assert "?" in text  # parametrised queries


def test_fixtures_readme_warns():
    readme = (FIXTURE_PROJECTS / "README.md").read_text(encoding="utf-8")
    assert "intentionally vulnerable" in readme


def test_zip_project_contains_all_files_with_posix_names(tmp_path):
    path = zip_project(tmp_path, FLASK_VIBE)
    assert path.name == "flask-vibe.zip"
    with zipfile.ZipFile(path) as zf:
        names = sorted(zf.namelist())
    assert names == sorted(
        p.relative_to(FLASK_VIBE).as_posix() for p in FLASK_VIBE.rglob("*") if p.is_file()
    )
    assert all("\\" not in n and not n.startswith("/") for n in names)
    assert "app.py" in names and ".env" in names
    named = zip_project(tmp_path, CLEAN, name="control.zip")
    assert named.name == "control.zip"
