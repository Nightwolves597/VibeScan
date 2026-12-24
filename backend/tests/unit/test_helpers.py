import tarfile
import zipfile

from tests.helpers import make_tar, make_zip


def test_make_zip_writes_named_entries(tmp_path):
    path = make_zip(tmp_path, {"app.py": b"print(1)\n", "static/": b"", "static/a.js": b"x"})
    assert path == tmp_path / "upload.zip"
    with zipfile.ZipFile(path) as zf:
        assert zf.namelist() == ["app.py", "static/", "static/a.js"]
        assert zf.read("app.py") == b"print(1)\n"
        assert zf.getinfo("app.py").compress_type == zipfile.ZIP_DEFLATED


def test_make_tar_gz_and_plain(tmp_path):
    gz = make_tar(tmp_path, {"a/b.py": b"pass\n"})
    plain = make_tar(tmp_path, {"c.txt": b"hi"}, name="plain.tar", compress=False)
    assert gz == tmp_path / "upload.tar.gz"
    with tarfile.open(gz, "r:gz") as tf:
        member = tf.getmembers()[0]
        assert member.name == "a/b.py"
        assert member.isfile() and member.size == 5
        assert tf.extractfile(member).read() == b"pass\n"
    with tarfile.open(plain, "r:") as tf:
        assert [m.name for m in tf.getmembers()] == ["c.txt"]
