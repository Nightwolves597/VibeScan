import dataclasses
import gzip
import io
import tarfile

import pytest

from app.intake.limits import Limits
from app.intake.prewalk import MAX_SKIPPED_REPORTED, Skipped, UploadRejected, prewalk
from tests.helpers import make_tar, make_zip

LIMITS = Limits(
    max_upload_bytes=200 * 1024 * 1024,
    max_declared_bytes=500 * 1024 * 1024,
    max_entries=20_000,
    max_file_bytes=25 * 1024 * 1024,
    max_ratio=100,
    max_depth=32,
    max_path_chars=240,
)
SRC = b"import flask\n"


def _names(pre):
    return [e.name for e in pre.entries]


def _reasons(pre):
    return {s.name: s.reason for s in pre.skipped}


def _tar_with_members(tmp_path, members, *, name="special.tar.gz"):
    """members: list of (TarInfo, bytes|None)."""
    path = tmp_path / name
    with tarfile.open(path, "w:gz") as tf:
        for info, data in members:
            if data is None:
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return path


def test_tgz_and_plain_tar_accepted(tmp_path):
    gz = make_tar(tmp_path, {"src/app.py": SRC, "src/lib/util.py": b"x = 1\n"})
    plain = make_tar(tmp_path, {"app.py": SRC}, name="plain.tar", compress=False)
    pre = prewalk(gz, "tgz", LIMITS)
    assert _names(pre) == ["src/app.py", "src/lib/util.py"]
    assert pre.entry_count == 2 and pre.declared_bytes == len(SRC) + 6
    assert pre.entries[0].compressed == pre.entries[0].size
    assert prewalk(plain, "tar", LIMITS).entry_count == 1


def test_tar_special_members_are_skipped(tmp_path):
    sym = tarfile.TarInfo("link.py")
    sym.type = tarfile.SYMTYPE
    sym.linkname = "/etc/passwd"
    hard = tarfile.TarInfo("hard.py")
    hard.type = tarfile.LNKTYPE
    hard.linkname = "app.py"
    fifo = tarfile.TarInfo("pipe")
    fifo.type = tarfile.FIFOTYPE
    dev = tarfile.TarInfo("dev")
    dev.type = tarfile.CHRTYPE
    directory = tarfile.TarInfo("src")
    directory.type = tarfile.DIRTYPE
    path = _tar_with_members(
        tmp_path,
        [
            (tarfile.TarInfo("app.py"), SRC),
            (sym, None),
            (hard, None),
            (fifo, None),
            (dev, None),
            (directory, None),
        ],
    )
    pre = prewalk(path, "tgz", LIMITS)
    assert _names(pre) == ["app.py"]
    assert _reasons(pre) == {
        "link.py": "symlink_or_special",
        "hard.py": "symlink_or_special",
        "pipe": "symlink_or_special",
        "dev": "symlink_or_special",
    }


@pytest.mark.parametrize("bad", ["../escape.py", "/etc/passwd", "C:\\x.py"])
def test_tar_escape_rejects(tmp_path, bad):
    path = make_tar(tmp_path, {"app.py": SRC, bad: b"x"})
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "tgz", LIMITS)
    assert exc.value.reason == "path_escape"


def test_tar_too_many_files_rejects(tmp_path):
    path = make_tar(tmp_path, {f"f{i}.py": b"x" for i in range(4)})
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "tgz", dataclasses.replace(LIMITS, max_entries=3))
    assert exc.value.reason == "too_many_files"


def test_gzip_that_is_not_a_tar_is_rejected(tmp_path):
    path = tmp_path / "notes.gz"
    path.write_bytes(gzip.compress(b"just a text file\n" * 100))
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "tgz", LIMITS)
    assert exc.value.reason == "unreadable_archive"
    assert exc.value.hint


def test_truncated_zip_is_rejected_not_crash(tmp_path):
    whole = make_zip(tmp_path, {"app.py": SRC * 50, "b.py": SRC}).read_bytes()
    cut = tmp_path / "cut.zip"
    cut.write_bytes(whole[: len(whole) // 2])
    with pytest.raises(UploadRejected) as exc:
        prewalk(cut, "zip", LIMITS)
    assert exc.value.reason == "unreadable_archive"


def test_truncated_tgz_is_rejected_not_crash(tmp_path):
    whole = make_tar(tmp_path, {f"f{i}.py": SRC * 20 for i in range(30)}).read_bytes()
    cut = tmp_path / "cut.tar.gz"
    cut.write_bytes(whole[: len(whole) // 3])
    with pytest.raises(UploadRejected) as exc:
        prewalk(cut, "tgz", LIMITS)
    assert exc.value.reason == "unreadable_archive"


def test_single_file_uses_given_filename(tmp_path):
    stored = tmp_path / "0123456789abcdef.part"
    stored.write_bytes(SRC)
    pre = prewalk(stored, "single", LIMITS, filename="app.py")
    assert pre.entries[0].name == "app.py"
    assert pre.entries[0].size == len(SRC) and pre.entries[0].compressed == len(SRC)
    assert pre.entry_count == 1 and pre.declared_bytes == len(SRC)
    assert pre.skipped == [] and pre.nested_archives == []


def test_single_file_falls_back_to_archive_name(tmp_path):
    stored = tmp_path / "script.py"
    stored.write_bytes(SRC)
    assert prewalk(stored, "single", LIMITS).entries[0].name == "script.py"


def test_single_file_with_reserved_name_is_rejected_as_no_files(tmp_path):
    stored = tmp_path / "x.part"
    stored.write_bytes(SRC)
    with pytest.raises(UploadRejected) as exc:
        prewalk(stored, "single", LIMITS, filename="NUL.txt")
    assert exc.value.reason == "no_files"


def test_skipped_dir_is_reported_once_not_per_file(tmp_path):
    files = {f"node_modules/pkg{i}/index.js": b"x" for i in range(50)}
    files.update({f"web/src/node_modules/m{i}.js": b"x" for i in range(5)})
    files["app.py"] = SRC
    pre = prewalk(make_zip(tmp_path, files), "zip", LIMITS)
    assert pre.skipped == [
        Skipped(name="node_modules/", reason="skipped_dir:node_modules"),
        Skipped(name="web/src/node_modules/", reason="skipped_dir:node_modules"),
    ]
    assert pre.entry_count == 1


def test_skipped_list_is_capped(tmp_path):
    files = {f"static/chunk{i}.js.map": b"x" for i in range(MAX_SKIPPED_REPORTED + 5)}
    files["app.py"] = SRC
    pre = prewalk(make_zip(tmp_path, files), "zip", LIMITS)
    assert len(pre.skipped) == MAX_SKIPPED_REPORTED + 1
    assert pre.skipped[-1] == Skipped(name="*", reason="more_skipped")
    assert all(s.reason == "skipped_suffix" for s in pre.skipped[:-1])


def test_archive_with_no_usable_files_is_rejected(tmp_path):
    only_junk = make_zip(tmp_path, {"node_modules/a/index.js": b"x", "dist/app.min.js": b"x"})
    with pytest.raises(UploadRejected) as exc:
        prewalk(only_junk, "zip", LIMITS)
    assert exc.value.reason == "no_files"
    assert "node_modules" in exc.value.hint


def test_empty_zip_is_rejected(tmp_path):
    with pytest.raises(UploadRejected) as exc:
        prewalk(make_zip(tmp_path, {}), "zip", LIMITS)
    assert exc.value.reason == "no_files"


def test_unknown_kind_is_a_programming_error(tmp_path):
    path = make_zip(tmp_path, {"a.py": b"x"})
    with pytest.raises(ValueError):
        prewalk(path, "rar", LIMITS)  # type: ignore[arg-type]


def test_tar_blk_device_is_skipped(tmp_path):
    blk = tarfile.TarInfo("blk")
    blk.type = tarfile.BLKTYPE
    path = _tar_with_members(tmp_path, [(tarfile.TarInfo("app.py"), SRC), (blk, None)])
    pre = prewalk(path, "tgz", LIMITS)
    assert _names(pre) == ["app.py"]
    assert _reasons(pre) == {"blk": "symlink_or_special"}


def test_tar_gnu_long_name_member_is_judged_on_full_name(tmp_path):
    long_name = "/".join(["d" * 50] * 4) + "/app.py"
    path = make_tar(tmp_path, {long_name: SRC})
    assert _names(prewalk(path, "tgz", LIMITS)) == [long_name]


def test_tar_too_many_files_counts_accepted_only(tmp_path):
    files = {f"node_modules/p{i}.js": b"x" for i in range(5)}
    files.update({"a.py": b"x", "b.py": b"x"})
    path = make_tar(tmp_path, files)
    pre = prewalk(path, "tgz", dataclasses.replace(LIMITS, max_entries=2))
    assert pre.entry_count == 2


def test_tar_with_only_directories_is_no_files(tmp_path):
    directory = tarfile.TarInfo("src")
    directory.type = tarfile.DIRTYPE
    path = _tar_with_members(tmp_path, [(directory, None)])
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "tgz", LIMITS)
    assert exc.value.reason == "no_files"


def test_garbage_bytes_as_tar_are_rejected(tmp_path):
    path = tmp_path / "junk.tar"
    path.write_bytes(b"\x00\x01garbage" * 500)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "tar", LIMITS)
    assert exc.value.reason == "unreadable_archive"


@pytest.mark.parametrize("typeflag", [b"Z", b"7", b"S"])
def test_tar_unknown_and_sparse_typeflags_are_skipped(tmp_path, typeflag):
    odd = tarfile.TarInfo("odd.py")
    odd.type = typeflag
    path = _tar_with_members(tmp_path, [(tarfile.TarInfo("app.py"), SRC), (odd, b"x" * 64)])
    pre = prewalk(path, "tgz", LIMITS)
    assert _names(pre) == ["app.py"]
    assert _reasons(pre) == {"odd.py": "symlink_or_special"}


def test_tar_with_only_unknown_typeflag_is_no_files(tmp_path):
    odd = tarfile.TarInfo("odd.py")
    odd.type = b"Z"
    path = _tar_with_members(tmp_path, [(odd, b"x")])
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "tgz", LIMITS)
    assert exc.value.reason == "no_files"


def test_tar_header_flood_is_capped(tmp_path):
    def dirs(count):
        members = []
        for i in range(count):
            d = tarfile.TarInfo(f"d{i}")
            d.type = tarfile.DIRTYPE
            members.append((d, None))
        return _tar_with_members(tmp_path, members, name=f"dirs{count}.tar.gz")

    limits = dataclasses.replace(LIMITS, max_entries=2)
    with pytest.raises(UploadRejected) as exc:
        prewalk(dirs(21), "tgz", limits)  # 21 > max_entries * 10
    assert exc.value.reason == "too_many_files"
    with pytest.raises(UploadRejected) as exc:
        prewalk(dirs(20), "tgz", limits)  # at the cap: passes the flood check, then no files
    assert exc.value.reason == "no_files"


def test_tar_does_not_retain_members(tmp_path, monkeypatch):
    path = make_tar(tmp_path, {f"f{i}.py": b"x" for i in range(50)})
    seen = []
    real_next = tarfile.TarFile.next

    def spy(self):
        seen.append(len(self.members))
        return real_next(self)

    monkeypatch.setattr(tarfile.TarFile, "next", spy)
    assert prewalk(path, "tgz", LIMITS).entry_count == 50
    assert max(seen) <= 1


def test_tar_skipped_dir_is_reported_once_not_per_file(tmp_path):
    files = {f"node_modules/pkg{i}/index.js": b"x" for i in range(50)}
    files.update({f"web/src/node_modules/m{i}.js": b"x" for i in range(5)})
    files["app.py"] = SRC
    pre = prewalk(make_tar(tmp_path, files), "tgz", LIMITS)
    assert pre.skipped == [
        Skipped(name="node_modules/", reason="skipped_dir:node_modules"),
        Skipped(name="web/src/node_modules/", reason="skipped_dir:node_modules"),
    ]
    assert pre.entry_count == 1


def test_tar_skipped_list_is_capped(tmp_path):
    files = {f"static/chunk{i}.js.map": b"x" for i in range(MAX_SKIPPED_REPORTED + 5)}
    files["app.py"] = SRC
    pre = prewalk(make_tar(tmp_path, files), "tgz", LIMITS)
    assert len(pre.skipped) == MAX_SKIPPED_REPORTED + 1
    assert pre.skipped[-1] == Skipped(name="*", reason="more_skipped")


def test_tar_distinct_skipped_dirs_are_capped(tmp_path):
    files = {f"p{i}/node_modules/a.js": b"x" for i in range(MAX_SKIPPED_REPORTED + 5)}
    files["app.py"] = SRC
    pre = prewalk(make_tar(tmp_path, files), "tgz", LIMITS)
    assert len(pre.skipped) == MAX_SKIPPED_REPORTED + 1
    assert pre.skipped[-1] == Skipped(name="*", reason="more_skipped")


def test_nested_archive_list_is_capped_with_true_count(tmp_path):
    files = {f"v/a{i}.zip": b"x" for i in range(MAX_SKIPPED_REPORTED + 5)}
    files["app.py"] = SRC
    pre = prewalk(make_tar(tmp_path, files), "tgz", LIMITS)
    assert len(pre.nested_archives) == MAX_SKIPPED_REPORTED
    assert pre.nested_archive_count == MAX_SKIPPED_REPORTED + 5


def test_single_file_over_size_limit_hint_mentions_size(tmp_path):
    stored = tmp_path / "big.part"
    stored.write_bytes(b"x" * 2048)
    with pytest.raises(UploadRejected) as exc:
        prewalk(stored, "single", dataclasses.replace(LIMITS, max_file_bytes=1024), filename="a.py")
    assert exc.value.reason == "no_files"
    assert "per-file limit" in exc.value.hint and "node_modules" not in exc.value.hint
