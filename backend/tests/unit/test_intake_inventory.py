import os
import sys
import time

import pytest

from app.intake.inventory import (
    LANGUAGE_BY_EXT,
    MAX_INVENTORY_FILE_BYTES,
    FileInfo,
    build_inventory,
    project_framework_hints,
)


def _write(root, rel, data):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))


@pytest.fixture
def project(tmp_path):
    src = tmp_path / "src"
    _write(src, "app.py", "from flask import Flask\napp = Flask(__name__)\n")
    _write(src, "api/main.py", "import fastapi\n\napp = fastapi.FastAPI()")  # no trailing newline
    _write(src, "manage.py", "#!/usr/bin/env python\nimport os\n")
    _write(src, "site/settings.py", "INSTALLED_APPS = ['x']\nDEBUG = True\n")
    _write(src, "server.js", "const express = require('express');\nconst app = express();\n")
    _write(src, "pages/index.tsx", "import { useRouter } from 'next/router';\nexport default 1;\n")
    _write(src, "package.json", '{"dependencies": {"express": "^4", "next": "14"}}\n')
    _write(src, "requirements.txt", "Flask==3.0\nrequests\n")
    _write(src, "only_login.py", "import flask_login\n")
    _write(src, "logo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    _write(src, "big.txt", b"a" * (MAX_INVENTORY_FILE_BYTES + 1))
    _write(src, "Dockerfile", "FROM python:3.13\n")
    _write(src, ".env.local", "SECRET=1\n")
    _write(src, "run", "#!/bin/bash\necho hi\n")
    _write(src, "tool", "#!/usr/bin/env node\nconsole.log(1)\n")
    _write(src, "empty.py", b"")
    _write(src, "docs/café/naïve.md", "# hi\n")
    _write(src, "noext", "plain text\n")
    return src


def _by_path(infos):
    return {f.rel_path: f for f in infos}


def test_inventory_is_sorted_with_posix_paths(project):
    infos = build_inventory(project)
    paths = [f.rel_path for f in infos]
    assert paths == sorted(paths)
    assert "api/main.py" in paths and "docs/café/naïve.md" in paths
    assert all("\\" not in p for p in paths)
    assert all(isinstance(f, FileInfo) for f in infos)


def test_languages(project):
    by = _by_path(build_inventory(project))
    assert by["app.py"].language == "python"
    assert by["server.js"].language == "javascript"
    assert by["pages/index.tsx"].language == "typescript"
    assert by["package.json"].language == "json"
    assert by["Dockerfile"].language == "dockerfile"
    assert by[".env.local"].language == "dotenv"
    assert by["run"].language == "shell"
    assert by["tool"].language == "javascript"
    assert by["manage.py"].language == "python"
    assert by["docs/café/naïve.md"].language == "markdown"
    assert by["noext"].language is None
    assert by["logo.png"].language is None


def test_binary_and_too_large_are_skipped(project):
    by = _by_path(build_inventory(project))
    assert by["logo.png"].skipped_reason == "binary"
    assert by["logo.png"].line_count == 0 and by["logo.png"].framework_hints == []
    assert by["big.txt"].skipped_reason == "too_large"
    assert by["big.txt"].size_bytes == MAX_INVENTORY_FILE_BYTES + 1
    assert by["big.txt"].line_count == 0
    assert by["app.py"].skipped_reason is None


def test_line_counts(project):
    by = _by_path(build_inventory(project))
    assert by["app.py"].line_count == 2
    assert by["api/main.py"].line_count == 3  # unterminated last line counts
    assert by["empty.py"].line_count == 0
    assert by["empty.py"].size_bytes == 0


def test_framework_hints_per_file(project):
    by = _by_path(build_inventory(project))
    assert by["app.py"].framework_hints == ["flask"]
    assert by["api/main.py"].framework_hints == ["fastapi"]
    assert by["manage.py"].framework_hints == ["django"]
    assert by["site/settings.py"].framework_hints == ["django"]
    assert by["server.js"].framework_hints == ["express"]
    assert by["pages/index.tsx"].framework_hints == ["nextjs"]
    assert by["package.json"].framework_hints == ["express", "nextjs"]
    assert by["requirements.txt"].framework_hints == ["flask"]
    assert by["only_login.py"].framework_hints == []  # flask_login is not flask
    assert by["Dockerfile"].framework_hints == []


def test_project_framework_hints_union(project):
    infos = build_inventory(project)
    assert project_framework_hints(infos) == ["django", "express", "fastapi", "flask", "nextjs"]
    assert project_framework_hints([]) == []


def test_malformed_package_json_is_tolerated(tmp_path):
    src = tmp_path / "src"
    _write(src, "package.json", "{not json")
    by = _by_path(build_inventory(src))
    assert by["package.json"].framework_hints == []
    assert by["package.json"].skipped_reason is None


@pytest.mark.skipif(sys.platform == "win32", reason="symlink creation needs privileges")
def test_symlinks_are_skipped(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("import flask\n")
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.py").write_text("x = 1\n")
    (src / "link.py").symlink_to(outside / "secret.py")
    (src / "linkdir").symlink_to(outside, target_is_directory=True)
    assert [f.rel_path for f in build_inventory(src)] == ["app.py"]


def test_empty_workspace(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    assert build_inventory(src) == []


def test_language_table_matches_contract():
    assert LANGUAGE_BY_EXT[".py"] == "python" and LANGUAGE_BY_EXT[".kt"] == "kotlin"
    assert LANGUAGE_BY_EXT[".cfg"] == "ini" and LANGUAGE_BY_EXT[".ps1"] == "powershell"
    assert len(LANGUAGE_BY_EXT) == 27


def test_single_line_file_just_under_the_cap_is_counted(tmp_path):
    src = tmp_path / "src"
    _write(src, "one_line.txt", b"a" * (MAX_INVENTORY_FILE_BYTES - 1))
    (info,) = build_inventory(src)
    assert info.skipped_reason is None
    assert info.line_count == 1
    assert info.size_bytes == MAX_INVENTORY_FILE_BYTES - 1


def test_file_exactly_at_the_cap_is_still_inventoried(tmp_path):
    src = tmp_path / "src"
    _write(src, "edge.txt", b"ab\n" * (MAX_INVENTORY_FILE_BYTES // 3) + b"x" * 1)
    _write(src, "exact.txt", b"a" * MAX_INVENTORY_FILE_BYTES)
    by = _by_path(build_inventory(src))
    assert by["exact.txt"].skipped_reason is None
    assert by["exact.txt"].line_count == 1
    assert by["edge.txt"].skipped_reason is None
    assert by["edge.txt"].line_count == MAX_INVENTORY_FILE_BYTES // 3 + 1


def test_utf16_text_is_classified_binary(tmp_path):
    # UTF-16 contains NUL bytes, so it is reported as binary (documented limitation).
    src = tmp_path / "src"
    _write(src, "wide.txt", "import flask\n".encode("utf-16"))
    (info,) = build_inventory(src)
    assert info.skipped_reason == "binary"
    assert info.framework_hints == []


def test_dotenv_variants_map_to_dotenv(tmp_path):
    src = tmp_path / "src"
    for name in (".env", ".env.production", "prod.env"):
        _write(src, name, "A=1\n")
    assert {f.rel_path: f.language for f in build_inventory(src)} == {
        ".env": "dotenv",
        ".env.production": "dotenv",
        "prod.env": "dotenv",
    }


def test_name_based_languages(tmp_path):
    src = tmp_path / "src"
    for name in ("Makefile", "Procfile", "dockerfile"):
        _write(src, name, "x\n")
    assert {f.rel_path: f.language for f in build_inventory(src)} == {
        "Makefile": "make",
        "Procfile": "procfile",
        "dockerfile": "dockerfile",
    }


def test_hints_only_scan_the_head_of_a_file(tmp_path):
    src = tmp_path / "src"
    _write(src, "late.py", b"x = 1\n" * 20000 + b"import flask\n")
    (info,) = build_inventory(src)
    assert info.framework_hints == []
    assert info.line_count == 20001


def test_large_package_json_is_parsed_beyond_the_hint_window(tmp_path):
    src = tmp_path / "src"
    pad = ",".join(f'"pkg{i}": "1.0.0"' for i in range(6000))
    _write(src, "package.json", '{"dependencies": {' + pad + ', "next": "14"}}')
    (info,) = build_inventory(src)
    assert info.size_bytes > 64 * 1024
    assert info.framework_hints == ["nextjs"]


def test_hostile_package_json_does_not_raise(tmp_path):
    src = tmp_path / "src"
    _write(src, "package.json", b"[" * 200_000)  # RecursionError territory
    _write(src, "sub/package.json", b'\xff\xfe{"dependencies": {"next": 1}}')  # bad UTF-8
    _write(src, "list/package.json", b'["express"]')
    _write(src, "weird/package.json", b'{"dependencies": ["express"], "devDependencies": 3}')
    infos = build_inventory(src)
    assert len(infos) == 4
    assert all(f.framework_hints == [] and f.skipped_reason is None for f in infos)


def test_dev_dependencies_count(tmp_path):
    src = tmp_path / "src"
    _write(src, "package.json", '{"devDependencies": {"next": "14"}}')
    (info,) = build_inventory(src)
    assert info.framework_hints == ["nextjs"]


def test_other_framework_detection_variants(tmp_path):
    src = tmp_path / "src"
    _write(src, "a.py", "from django.conf import settings\n")
    _write(src, "b.js", 'import express from "express";\n')
    _write(src, "c.ts", 'import next from "next";\n')
    _write(src, "d.js", "const n = require('next/server');\n")
    _write(src, "pyproject.toml", 'dependencies = [\n  "fastapi>=0.1",\n]\n')
    _write(src, "Pipfile", "[packages]\nDjango = '*'\n")
    _write(src, "e.js", "const x = require('nextra');\n")
    by = _by_path(build_inventory(src))
    assert by["a.py"].framework_hints == ["django"]
    assert by["b.js"].framework_hints == ["express"]
    assert by["c.ts"].framework_hints == ["nextjs"]
    assert by["d.js"].framework_hints == ["nextjs"]
    assert by["pyproject.toml"].framework_hints == ["fastapi"]
    assert by["Pipfile"].framework_hints == ["django"]
    assert by["e.js"].framework_hints == []


@pytest.mark.skipif(sys.platform == "win32", reason="mkfifo is POSIX only")
def test_non_regular_files_are_skipped_without_opening(tmp_path):
    import os

    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n")
    os.mkfifo(src / "pipe")  # opening this for read would block forever
    assert [f.rel_path for f in build_inventory(src)] == ["a.py"]


@pytest.mark.parametrize("filler", [b"\n", b" ", b"\t", b" \n"])
@pytest.mark.parametrize("name", ["a.py", "requirements.txt", "pyproject.toml", "Pipfile", "x.js"])
def test_whitespace_heavy_files_do_not_blow_up_the_regexes(tmp_path, name, filler):
    src = tmp_path / "src"
    _write(src, name, filler * (32 * 1024))
    start = time.perf_counter()
    (info,) = build_inventory(src)
    assert time.perf_counter() - start < 1.0
    assert info.framework_hints == []


def test_manifest_names_that_merely_start_with_a_framework_are_not_hints(tmp_path):
    src = tmp_path / "src"
    _write(src, "requirements.txt", "flask-login==1.0\nflask_login\nfastapi-utils\ndjango.x\n")
    (info,) = build_inventory(src)
    assert info.framework_hints == []


def test_manifest_extras_and_specifiers_are_hints(tmp_path):
    src = tmp_path / "src"
    _write(src, "requirements.txt", "flask[async]>=3\n  fastapi ; python_version>'3'\ndjango==5\n")
    (info,) = build_inventory(src)
    assert info.framework_hints == ["django", "fastapi", "flask"]


_CANNOT_CHMOD = sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0)


@pytest.mark.skipif(_CANNOT_CHMOD, reason="needs POSIX permissions and a non-root user")
def test_unreadable_file_and_dir_do_not_abort_the_inventory(tmp_path):
    src = tmp_path / "src"
    _write(src, "ok.py", "import flask\n")
    _write(src, "secret.py", "x = 1\n")
    _write(src, "locked/inner.py", "y = 2\n")
    _write(src, "z.txt", "after\n")
    (src / "secret.py").chmod(0o000)
    (src / "locked").chmod(0o000)
    try:
        by = _by_path(build_inventory(src))
    finally:
        (src / "secret.py").chmod(0o600)
        (src / "locked").chmod(0o700)
    assert by["secret.py"].skipped_reason == "unreadable"
    assert by["secret.py"].language == "python"
    assert by["secret.py"].line_count == 0 and by["secret.py"].framework_hints == []
    assert by["locked"].skipped_reason == "unreadable_dir"
    assert by["ok.py"].framework_hints == ["flask"] and by["ok.py"].skipped_reason is None
    assert by["z.txt"].line_count == 1
    assert "locked/inner.py" not in by


def test_package_json_hints_name_sveltekit_and_nuxt():
    from app.intake.inventory import _package_json_hints

    assert _package_json_hints(b'{"devDependencies": {"@sveltejs/kit": "2", "nuxt": "3"}}') == {
        "sveltekit",
        "nuxt",
    }
