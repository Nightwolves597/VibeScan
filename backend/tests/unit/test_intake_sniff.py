import pytest

from app.intake.sniff import SINGLE_FILE_EXTS, UnsupportedType, detect_kind
from tests.helpers import make_tar, make_zip

PNG_MAGIC = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def test_zip_by_magic(tmp_path):
    path = make_zip(tmp_path, {"app.py": b"print(1)\n"})
    assert detect_kind(path, "project.zip") == "zip"


def test_tgz_and_plain_tar_by_magic(tmp_path):
    gz = make_tar(tmp_path, {"a.py": b"pass\n"})
    plain = make_tar(tmp_path, {"a.py": b"pass\n"}, name="plain.tar", compress=False)
    assert detect_kind(gz, "project.tar.gz") == "tgz"
    assert detect_kind(plain, "project.tar") == "tar"


def test_zip_magic_wins_over_missing_extension(tmp_path):
    path = make_zip(tmp_path, {"app.py": b"print(1)\n"}, name="blob")
    assert detect_kind(path, "upload") == "zip"


def test_zip_magic_wins_over_misleading_extension(tmp_path):
    path = make_zip(tmp_path, {"app.py": b"print(1)\n"}, name="x.py")
    assert detect_kind(path, "x.py") == "zip"


def test_single_text_source_file(tmp_path):
    path = tmp_path / "app.py"
    path.write_bytes(b"import flask\n")
    assert detect_kind(path, "app.py") == "single"


def test_single_dotfile_and_dockerfile(tmp_path):
    env = tmp_path / "env"
    env.write_bytes(b"SECRET=1\n")
    docker = tmp_path / "Dockerfile"
    docker.write_bytes(b"FROM python:3.13\n")
    assert detect_kind(env, ".env") == "single"
    assert detect_kind(docker, "Dockerfile") == "single"
    assert ".env" in SINGLE_FILE_EXTS and ".dockerfile" in SINGLE_FILE_EXTS


def test_single_file_with_nul_is_unsupported(tmp_path):
    path = tmp_path / "app.py"
    path.write_bytes(b"print(1)\n\x00\x00binary")
    with pytest.raises(UnsupportedType) as exc:
        detect_kind(path, "app.py")
    assert "binary" in exc.value.message.lower()


def test_png_is_unsupported(tmp_path):
    path = tmp_path / "photo.png"
    path.write_bytes(PNG_MAGIC)
    with pytest.raises(UnsupportedType) as exc:
        detect_kind(path, "photo.png")
    assert exc.value.hint


def test_empty_file_is_unsupported(tmp_path):
    path = tmp_path / "empty.zip"
    path.write_bytes(b"")
    with pytest.raises(UnsupportedType) as exc:
        detect_kind(path, "empty.zip")
    assert "empty" in exc.value.message.lower()


def test_archive_extension_with_text_bytes_is_unsupported(tmp_path):
    path = tmp_path / "fake.zip"
    path.write_bytes(b"this is not a zip\n")
    with pytest.raises(UnsupportedType):
        detect_kind(path, "fake.zip")


def test_content_type_is_never_consulted(tmp_path):
    # detect_kind takes only the path and filename: there is no content_type parameter.
    path = make_zip(tmp_path, {"a.py": b"x"})
    assert detect_kind(path, "a.zip") == "zip"
    with pytest.raises(TypeError):
        detect_kind(path, "a.zip", "application/zip")  # type: ignore[call-arg]
