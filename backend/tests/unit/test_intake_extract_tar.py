import bz2
import dataclasses
import gzip
import io
import tarfile

import pytest

from app.intake.extract import BombDetected, ExtractStats, extract
from app.intake.limits import Limits
from app.intake.prewalk import Entry, PrewalkResult, UploadRejected, prewalk
from tests.helpers import make_tar

LIMITS = Limits(
    max_upload_bytes=200 * 1024 * 1024,
    max_declared_bytes=500 * 1024 * 1024,
    max_entries=20_000,
    max_file_bytes=25 * 1024 * 1024,
    max_ratio=100,
    max_depth=32,
    max_path_chars=240,
)
SRC = b"import flask\napp = flask.Flask(__name__)\n"


@pytest.fixture(autouse=True)
def forbid_bulk_extraction(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("bulk extraction API must never be used on uploads")

    monkeypatch.setattr(tarfile.TarFile, "extractall", boom)
    monkeypatch.setattr(tarfile.TarFile, "extract", boom)


def _files(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def _tar_with_members(tmp_path, members, *, name="crafted.tar.gz", mode="w:gz"):
    path = tmp_path / name
    with tarfile.open(path, mode) as tf:
        for info, data in members:
            if data is None:
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return path


def _pre(*entries):
    return PrewalkResult(
        entries=[Entry(n, s, s, False) for n, s in entries],
        entry_count=len(entries),
        declared_bytes=sum(s for _, s in entries),
    )


def test_tgz_and_plain_tar_extract_accepted_entries(tmp_path):
    gz = make_tar(
        tmp_path,
        {"src/app.py": SRC, "src/lib/util.py": b"x = 1\n", "node_modules/m/i.js": b"x"},
    )
    dest = tmp_path / "gz" / "src"
    stats = extract(gz, "tgz", prewalk(gz, "tgz", LIMITS), dest, LIMITS)
    assert stats == ExtractStats(files_written=2, bytes_written=len(SRC) + 6)
    assert _files(dest) == ["src/app.py", "src/lib/util.py"]
    assert (dest / "src" / "lib" / "util.py").read_bytes() == b"x = 1\n"
    plain = make_tar(tmp_path, {"app.py": SRC}, name="plain.tar", compress=False)
    dest2 = tmp_path / "plain" / "src"
    assert extract(plain, "tar", prewalk(plain, "tar", LIMITS), dest2, LIMITS).files_written == 1


@pytest.mark.parametrize("mode", ["w:bz2", "w:xz"])
def test_bz2_and_xz_tars_extract(tmp_path, mode):
    path = _tar_with_members(
        tmp_path, [(tarfile.TarInfo("app.py"), SRC)], name="c.tar." + mode[2:], mode=mode
    )
    dest = tmp_path / "src"
    stats = extract(path, "tgz", prewalk(path, "tgz", LIMITS), dest, LIMITS)
    assert stats.files_written == 1
    assert (dest / "app.py").read_bytes() == SRC


def test_data_filter_blocks_escape_even_with_crafted_prewalk(tmp_path):
    path = make_tar(tmp_path, {"../escape.py": b"x", "app.py": SRC})
    pre = _pre(("../escape.py", 1), ("app.py", len(SRC)))
    dest = tmp_path / "ws" / "src"
    with pytest.raises(BombDetected):
        extract(path, "tgz", pre, dest, LIMITS)
    assert not (tmp_path / "ws" / "escape.py").exists()
    assert not (tmp_path / "escape.py").exists()


def test_link_and_special_members_never_written_even_if_listed(tmp_path):
    sym = tarfile.TarInfo("link.py")
    sym.type = tarfile.SYMTYPE
    sym.linkname = "/etc/passwd"
    hard = tarfile.TarInfo("hard.py")
    hard.type = tarfile.LNKTYPE
    hard.linkname = "app.py"
    fifo = tarfile.TarInfo("pipe")
    fifo.type = tarfile.FIFOTYPE
    path = _tar_with_members(
        tmp_path, [(tarfile.TarInfo("app.py"), SRC), (sym, None), (hard, None), (fifo, None)]
    )
    pre = _pre(("app.py", len(SRC)), ("link.py", 0), ("hard.py", 0), ("pipe", 0))
    dest = tmp_path / "src"
    # the listed-but-unwritable entries are never found, which is a lie about the archive
    with pytest.raises(BombDetected):
        extract(path, "tgz", pre, dest, LIMITS)
    assert _files(dest) == ["app.py"]
    assert not (dest / "link.py").is_symlink() and not (dest / "pipe").exists()
    assert not (dest / "hard.py").exists()


def test_symlink_member_shadowing_a_regular_one_is_skipped_not_followed(tmp_path):
    sym = tarfile.TarInfo("link.py")
    sym.type = tarfile.SYMTYPE
    sym.linkname = "/etc/passwd"
    path = _tar_with_members(tmp_path, [(sym, None), (tarfile.TarInfo("link.py"), b"real")])
    dest = tmp_path / "src"
    stats = extract(path, "tgz", prewalk(path, "tgz", LIMITS), dest, LIMITS)
    assert stats.files_written == 1
    assert not (dest / "link.py").is_symlink()
    assert (dest / "link.py").read_bytes() == b"real"


def test_running_total_over_declared_cap_is_a_bomb(tmp_path):
    path = make_tar(tmp_path, {"a.py": b"a" * 100, "b.py": b"b" * 100})
    pre = prewalk(path, "tgz", LIMITS)
    tight = dataclasses.replace(LIMITS, max_declared_bytes=150)
    with pytest.raises(BombDetected):
        extract(path, "tgz", pre, tmp_path / "src", tight)


def test_truncated_tgz_is_a_bomb_not_a_crash(tmp_path):
    whole = make_tar(tmp_path, {f"f{i}.py": SRC * 40 for i in range(20)})
    pre = prewalk(whole, "tgz", LIMITS)
    cut = tmp_path / "cut.tar.gz"
    data = whole.read_bytes()
    cut.write_bytes(data[: len(data) * 2 // 3])
    with pytest.raises(BombDetected):
        extract(cut, "tgz", pre, tmp_path / "src", LIMITS)


def test_header_larger_than_data_is_a_bomb(tmp_path):
    info = tarfile.TarInfo("app.py")
    info.size = 1000
    path = tmp_path / "lie.tar"
    path.write_bytes(info.tobuf(tarfile.GNU_FORMAT) + b"x" * 10)
    with pytest.raises(BombDetected):
        extract(path, "tar", _pre(("app.py", 1000)), tmp_path / "src", LIMITS)


def test_gzip_of_not_a_tar_is_unreadable(tmp_path):
    path = tmp_path / "junk.tar.gz"
    path.write_bytes(gzip.compress(b"this is not a tar archive" * 50))
    with pytest.raises(UploadRejected) as exc:
        extract(path, "tgz", _pre(("app.py", 5)), tmp_path / "src", LIMITS)
    assert exc.value.reason == "unreadable_archive"


def test_bz2_of_not_a_tar_is_unreadable(tmp_path):
    path = tmp_path / "junk.tar.bz2"
    path.write_bytes(bz2.compress(b"not a tar" * 100))
    with pytest.raises(UploadRejected) as exc:
        extract(path, "tgz", _pre(("app.py", 5)), tmp_path / "src", LIMITS)
    assert exc.value.reason == "unreadable_archive"


def test_duplicate_member_names_write_first_only(tmp_path):
    path = _tar_with_members(
        tmp_path, [(tarfile.TarInfo("a.py"), b"first"), (tarfile.TarInfo("a.py"), b"2nd")]
    )
    dest = tmp_path / "src"
    stats = extract(path, "tgz", prewalk(path, "tgz", LIMITS), dest, LIMITS)
    assert stats.files_written == 1
    assert (dest / "a.py").read_bytes() == b"first"


def test_member_with_size_differing_from_accepted_entry_is_not_written(tmp_path):
    path = _tar_with_members(tmp_path, [(tarfile.TarInfo("a.py"), b"first")])
    dest = tmp_path / "src"
    with pytest.raises(BombDetected):  # the accepted entry (size 99) is never found
        extract(path, "tgz", _pre(("a.py", 99)), dest, LIMITS)
    assert _files(dest) == []


def test_accepted_entry_missing_from_archive_is_a_bomb(tmp_path):
    path = make_tar(tmp_path, {"a.py": b"x"})
    with pytest.raises(BombDetected):
        extract(path, "tgz", _pre(("a.py", 1), ("ghost.py", 3)), tmp_path / "src", LIMITS)


def test_non_ascii_member_names(tmp_path):
    path = make_tar(tmp_path, {"src/café/naïve.py": SRC, "日本語.py": b"x"})
    dest = tmp_path / "wörk" / "src"
    extract(path, "tgz", prewalk(path, "tgz", LIMITS), dest, LIMITS)
    assert (dest / "src" / "café" / "naïve.py").read_bytes() == SRC
    assert (dest / "日本語.py").read_bytes() == b"x"
