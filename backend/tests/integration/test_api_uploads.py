import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.uploads import MAX_DISPLAY_NAME, safe_display_name
from app.config import get_settings
from app.db.models import Upload
from tests.helpers import make_tar, make_zip, patch_zip_entry

SRC = b"import flask\napp = flask.Flask(__name__)\n"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
UPLOAD_KEYS = {
    "upload_id",
    "display_name",
    "size_bytes",
    "sha256",
    "kind",
    "entry_count",
    "declared_bytes",
    "skipped",
    "nested_archives",
}


def _post(client, data: bytes, filename: str, content_type: str = "application/octet-stream"):
    return client.post("/api/uploads", files={"file": (filename, data, content_type)})


def _rows(session_factory):
    with session_factory() as session:
        return list(session.scalars(select(Upload)))


@pytest.fixture
def small_upload_limit(tmp_data_dir, monkeypatch):
    monkeypatch.setenv("VIBESCAN_MAX_UPLOAD_BYTES", "4096")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_zip_upload_accepted(client, session_factory, settings, tmp_path):
    inner = make_zip(tmp_path, {"a.py": b"1"}, name="inner.zip").read_bytes()
    path = make_zip(
        tmp_path,
        {"app.py": SRC, "node_modules/x/index.js": b"x", "vendor/inner.zip": inner},
    )
    r = _post(client, path.read_bytes(), "proj.zip", "application/zip")
    assert r.status_code == 201, r.text
    body = r.json()
    assert set(body) == UPLOAD_KEYS
    assert len(body["upload_id"]) == 26
    assert body["display_name"] == "proj.zip"
    assert body["kind"] == "zip"
    assert body["size_bytes"] == path.stat().st_size
    assert body["entry_count"] == 1 and body["declared_bytes"] == len(SRC)
    assert body["skipped"] == [
        {"name": "node_modules/", "reason": "skipped_dir:node_modules"},
        {"name": "vendor/inner.zip", "reason": "nested_archive"},
    ]
    assert body["nested_archives"] == ["vendor/inner.zip"]
    with session_factory() as session:
        row = session.get(Upload, body["upload_id"])
    assert row.status == "accepted" and row.reject_reason is None
    assert row.kind == "zip" and row.sha256 == body["sha256"]
    assert row.size_bytes == body["size_bytes"]
    assert row.entry_count == 1 and row.declared_bytes == len(SRC)
    assert json.loads(row.skipped_json) == body["skipped"]
    stored = Path(row.stored_path)
    assert stored.exists() and stored.parent == settings.uploads_dir
    assert stored.name == f"{body['upload_id']}.upload"
    assert list(settings.uploads_dir.glob("*.part")) == []


def test_tgz_and_single_file_uploads(client, tmp_path):
    tgz = make_tar(tmp_path, {"src/app.py": SRC})
    r = _post(client, tgz.read_bytes(), "proj.tar.gz", "application/gzip")
    assert r.status_code == 201 and r.json()["kind"] == "tgz"
    r2 = _post(client, SRC, "app.py", "text/x-python")
    assert r2.status_code == 201, r2.text
    assert r2.json()["kind"] == "single"
    assert r2.json()["entry_count"] == 1 and r2.json()["declared_bytes"] == len(SRC)


def test_traversal_zip_is_rejected_with_row(client, session_factory, settings, tmp_path):
    path = make_zip(tmp_path, {"../evil.py": b"x", "app.py": SRC})
    r = _post(client, path.read_bytes(), "evil.zip", "application/zip")
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert err["code"] == "archive_rejected"
    assert "outside the project folder" in err["message"]
    assert err["hint"]
    rows = _rows(session_factory)
    assert len(rows) == 1
    assert rows[0].status == "rejected" and rows[0].reject_reason == "path_escape"
    assert rows[0].stored_path is None and rows[0].kind == "zip"
    assert rows[0].display_name == "evil.zip" and rows[0].size_bytes == path.stat().st_size
    assert list(settings.uploads_dir.iterdir()) == []


def test_encrypted_zip_is_rejected(client, session_factory, tmp_path):
    path = make_zip(tmp_path, {"secret.py": SRC})
    patch_zip_entry(path, "secret.py", flag_bits=0x1)
    r = _post(client, path.read_bytes(), "locked.zip", "application/zip")
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "archive_rejected"
    assert _rows(session_factory)[0].reject_reason == "encrypted"


def test_corrupt_zip_returns_422_archive_rejected(client, session_factory, tmp_path):
    whole = make_zip(tmp_path, {"app.py": SRC * 50}).read_bytes()
    r = _post(client, whole[: len(whole) // 2], "broken.zip", "application/zip")
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert err["code"] == "archive_rejected" and "corrupt" in err["message"]
    assert _rows(session_factory)[0].reject_reason == "unreadable_archive"


def test_png_is_415_without_row(client, session_factory, settings):
    r = _post(client, PNG, "photo.png", "image/png")
    assert r.status_code == 415, r.text
    assert r.json()["error"]["code"] == "unsupported_type"
    assert _rows(session_factory) == []
    assert list(settings.uploads_dir.iterdir()) == []


def test_content_type_is_ignored(client, tmp_path):
    path = make_zip(tmp_path, {"app.py": SRC})
    r = _post(client, path.read_bytes(), "proj.zip", "text/plain")
    assert r.status_code == 201
    r2 = _post(client, b"not a zip", "proj.zip", "application/zip")
    assert r2.status_code == 415


def test_too_large_is_413_without_row(
    small_upload_limit, client, session_factory, settings, tmp_path
):
    assert settings.max_upload_bytes == 4096
    data = make_zip(tmp_path, {"blob.bin": os.urandom(8192)}).read_bytes()  # incompressible
    assert len(data) > 4096
    r = _post(client, data, "big.zip", "application/zip")
    assert r.status_code == 413, r.text
    err = r.json()["error"]
    assert err["code"] == "upload_too_large" and err["hint"]
    assert _rows(session_factory) == []
    assert list(settings.uploads_dir.iterdir()) == []


def test_safe_display_name_unit():
    assert safe_display_name("C:\\Users\\umer\\My Proj.zip") == "My Proj.zip"
    assert safe_display_name("../../evil<>:name\x01.zip") == "evil___name_.zip"
    assert safe_display_name("trailing. ") == "trailing"
    assert safe_display_name(".env") == ".env"
    assert safe_display_name("") == "upload"
    assert safe_display_name(None) == "upload"
    assert safe_display_name("/") == "upload"
    long = safe_display_name("x" * 300 + ".zip")
    assert len(long) == MAX_DISPLAY_NAME and long.endswith(".zip")


def test_display_name_is_sanitised_basename(client, tmp_path):
    data = make_zip(tmp_path, {"app.py": SRC}).read_bytes()
    r = _post(client, data, "dir/sub/My Proj.zip", "application/zip")
    assert r.status_code == 201 and r.json()["display_name"] == "My Proj.zip"
    r = _post(client, data, "x" * 300 + ".zip", "application/zip")
    name = r.json()["display_name"]
    assert r.status_code == 201 and len(name) == 200 and name.endswith(".zip")
    r = _post(client, data, "upload", "application/octet-stream")  # no extension, zip magic
    assert r.status_code == 201 and r.json()["kind"] == "zip"


def test_missing_file_field_is_validation_error(client):
    r = client.post("/api/uploads", files={"other": ("a.zip", b"x", "application/zip")})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_error"


def test_route_is_not_shadowed_by_api_fallback(client):
    r = client.post("/api/uploads", json={})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_error"


def test_multipart_without_client_header_is_403(app, tmp_path):
    data = make_zip(tmp_path, {"app.py": SRC}).read_bytes()
    with TestClient(app, base_url="http://127.0.0.1") as bare:
        r = bare.post("/api/uploads", files={"file": ("p.zip", data, "application/zip")})
    assert r.status_code == 403
    assert r.json()["error"]["code"]


def test_unexpected_failure_after_receive_leaves_no_part_file(
    client, session_factory, settings, tmp_path, monkeypatch
):
    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr("app.api.uploads.prewalk", boom)
    data = make_zip(tmp_path, {"app.py": SRC}).read_bytes()
    with TestClient(
        client.app,
        base_url="http://127.0.0.1",
        headers={"X-VibeScan": "1"},
        raise_server_exceptions=False,
    ) as quiet:
        r = quiet.post("/api/uploads", files={"file": ("p.zip", data, "application/zip")})
    assert r.status_code == 500
    assert list(settings.uploads_dir.iterdir()) == []
    assert _rows(session_factory) == []


def test_database_failure_after_rename_leaves_no_stored_file(
    client, settings, tmp_path, monkeypatch
):
    def boom(*args, **kwargs):
        raise RuntimeError("db down")

    monkeypatch.setattr("app.api.uploads._insert_upload", boom)
    data = make_zip(tmp_path, {"app.py": SRC}).read_bytes()
    with TestClient(
        client.app,
        base_url="http://127.0.0.1",
        headers={"X-VibeScan": "1"},
        raise_server_exceptions=False,
    ) as quiet:
        r = quiet.post("/api/uploads", files={"file": ("p.zip", data, "application/zip")})
    assert r.status_code == 500
    assert list(settings.uploads_dir.iterdir()) == []


def test_tar_with_invalid_utf8_names_is_accepted_with_replacement_characters(
    client, session_factory, tmp_path
):
    import io
    import tarfile

    path = tmp_path / "bad.tar.gz"
    raw_names = [b"app.py", b"x\xff.min.js", b"vendor/inner\xff.zip", b"pkg/caf\xe9.py"]
    with tarfile.open(
        path, "w:gz", format=tarfile.GNU_FORMAT, encoding="utf-8", errors="surrogateescape"
    ) as tf:
        for raw in raw_names:
            info = tarfile.TarInfo(raw.decode("utf-8", "surrogateescape"))
            info.size = len(SRC)
            tf.addfile(info, io.BytesIO(SRC))
    r = _post(client, path.read_bytes(), "bad.tar.gz", "application/gzip")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["entry_count"] == 1
    assert {(s["name"], s["reason"]) for s in body["skipped"]} == {
        ("x�.min.js", "invalid_encoding"),
        ("vendor/inner�.zip", "invalid_encoding"),
        ("pkg/caf�.py", "invalid_encoding"),
    }
    rows = _rows(session_factory)
    assert len(rows) == 1 and rows[0].status == "accepted"
    assert json.loads(rows[0].skipped_json) == body["skipped"]
    assert Path(rows[0].stored_path).exists()


def test_deep_path_under_node_modules_does_not_reject_the_upload(client, tmp_path):
    deep = "node_modules/" + "/".join(f"d{i}" for i in range(40)) + "/index.js"
    path = make_zip(tmp_path, {"app.py": SRC, deep: b"x"})
    r = _post(client, path.read_bytes(), "deep.zip", "application/zip")
    assert r.status_code == 201, r.text
    assert r.json()["entry_count"] == 1
    assert r.json()["skipped"] == [{"name": "node_modules/", "reason": "skipped_dir:node_modules"}]
