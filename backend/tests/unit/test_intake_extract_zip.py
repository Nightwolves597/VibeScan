import dataclasses
import errno
import os
import random
import stat
import sys
import zipfile

import pytest

from app.intake.extract import BombDetected, ExtractStats, extract
from app.intake.limits import Limits
from app.intake.prewalk import Entry, PrewalkResult, UploadRejected, normalise_name, prewalk
from tests.helpers import make_zip, make_zip_infos, patch_zip_entry, zip_info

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

    monkeypatch.setattr(zipfile.ZipFile, "extractall", boom)
    monkeypatch.setattr(zipfile.ZipFile, "extract", boom)


def _crafted_pre(path):
    """Pre-walk result that accepts every file entry as written (first occurrence), real sizes."""
    with zipfile.ZipFile(path) as zf:
        entries = {}
        for info in zf.infolist():
            name = normalise_name(info.filename)
            entries.setdefault(name, Entry(name, info.file_size, info.compress_size, False))
    return PrewalkResult(
        entries=list(entries.values()),
        entry_count=len(entries),
        declared_bytes=sum(e.size for e in entries.values()),
    )


def _files(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def test_extracts_only_accepted_entries(tmp_path):
    inner = make_zip(tmp_path, {"x.py": b"evil"}, name="inner.zip").read_bytes()
    path = make_zip(
        tmp_path,
        {
            "src/app.py": SRC,
            "src/lib/util.py": b"x = 1\n",
            "node_modules/m/index.js": b"x",
            "vendor/inner.zip": inner,
            "static/app.min.js": b"x",
            "docs/": b"",
        },
    )
    pre = prewalk(path, "zip", LIMITS)
    dest = tmp_path / "ws" / "src"
    stats = extract(path, "zip", pre, dest, LIMITS)
    assert stats == ExtractStats(files_written=2, bytes_written=len(SRC) + 6)
    assert _files(dest) == ["src/app.py", "src/lib/util.py"]
    assert (dest / "src" / "app.py").read_bytes() == SRC
    assert not (dest / "node_modules").exists()
    assert not (dest / "vendor").exists()
    assert not (dest / "static").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")
def test_files_are_created_with_mode_0600(tmp_path):
    path = make_zip(tmp_path, {"app.py": SRC})
    dest = tmp_path / "src"
    extract(path, "zip", prewalk(path, "zip", LIMITS), dest, LIMITS)
    assert stat.S_IMODE((dest / "app.py").stat().st_mode) == 0o600


def test_header_lie_is_a_bomb(tmp_path):
    path = make_zip_infos(
        tmp_path,
        [(zip_info("big.py"), b"A" * 4096), (zip_info("app.py"), SRC)],
        compression=zipfile.ZIP_STORED,
    )
    patch_zip_entry(path, "big.py", file_size=16)
    pre = prewalk(path, "zip", LIMITS)
    assert pre.declared_bytes == 16 + len(SRC)
    dest = tmp_path / "src"
    with pytest.raises(BombDetected) as exc:
        extract(path, "zip", pre, dest, LIMITS)
    assert exc.value.message
    big = dest / "big.py"
    assert not big.exists() or big.stat().st_size <= 16


def test_running_total_over_declared_cap_is_a_bomb(tmp_path):
    path = make_zip(tmp_path, {"a.py": b"a" * 100, "b.py": b"b" * 100})
    pre = prewalk(path, "zip", LIMITS)
    with pytest.raises(BombDetected):
        tight = dataclasses.replace(LIMITS, max_declared_bytes=150)
        extract(path, "zip", pre, tmp_path / "src", tight)


def test_per_file_over_max_file_bytes_is_a_bomb(tmp_path):
    path = make_zip(tmp_path, {"a.py": b"a" * 100})
    pre = prewalk(path, "zip", LIMITS)
    with pytest.raises(BombDetected):
        extract(path, "zip", pre, tmp_path / "src", dataclasses.replace(LIMITS, max_file_bytes=50))


def test_nested_zip_never_opened(tmp_path, monkeypatch):
    inner = make_zip(tmp_path, {"x.py": b"evil"}, name="inner.zip").read_bytes()
    path = make_zip(tmp_path, {"app.py": SRC, "vendor/inner.zip": inner})
    pre = prewalk(path, "zip", LIMITS)
    opened: list[object] = []
    real = zipfile.ZipFile

    class Counting(real):
        def __init__(self, file, *args, **kwargs):
            opened.append(file)
            super().__init__(file, *args, **kwargs)

    monkeypatch.setattr(zipfile, "ZipFile", Counting)
    extract(path, "zip", pre, tmp_path / "src", LIMITS)
    assert opened == [path]
    assert not (tmp_path / "src" / "vendor").exists()


def test_backslash_archive_extracts_into_nested_dirs(tmp_path):
    path = make_zip_infos(
        tmp_path, [(zip_info("src\\app.py"), SRC), (zip_info("src\\lib\\util.py"), b"x = 1\n")]
    )
    dest = tmp_path / "src"
    extract(path, "zip", prewalk(path, "zip", LIMITS), dest, LIMITS)
    assert _files(dest) == ["src/app.py", "src/lib/util.py"]


def test_non_ascii_names_and_non_ascii_destination(tmp_path):
    path = make_zip(tmp_path, {"src/café/naïve.py": SRC, "日本語.py": b"x"})
    dest = tmp_path / "wörk späce" / "src"
    stats = extract(path, "zip", prewalk(path, "zip", LIMITS), dest, LIMITS)
    assert stats.files_written == 2
    assert (dest / "src" / "café" / "naïve.py").read_bytes() == SRC
    assert (dest / "日本語.py").read_bytes() == b"x"


def test_duplicate_names_write_first_occurrence_only(tmp_path):
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        path = make_zip_infos(tmp_path, [(zip_info("a.py"), b"first"), (zip_info("a.py"), b"2nd")])
    dest = tmp_path / "src"
    stats = extract(path, "zip", prewalk(path, "zip", LIMITS), dest, LIMITS)
    assert stats.files_written == 1
    assert (dest / "a.py").read_bytes() == b"first"


def test_symlink_entries_are_never_written(tmp_path):
    path = make_zip_infos(
        tmp_path,
        [
            (zip_info("app.py"), SRC),
            (zip_info("link.py", external_attr=0o120777 << 16), b"/etc/passwd"),
        ],
    )
    dest = tmp_path / "src"
    extract(path, "zip", prewalk(path, "zip", LIMITS), dest, LIMITS)
    assert _files(dest) == ["app.py"]
    assert not (dest / "link.py").is_symlink()


def test_crafted_prewalk_result_cannot_escape_destination(tmp_path):
    path = make_zip(tmp_path, {"../escape.py": b"x", "app.py": SRC})
    pre = _crafted_pre(path)
    dest = tmp_path / "ws" / "src"
    with pytest.raises(UploadRejected) as exc:
        extract(path, "zip", pre, dest, LIMITS)
    assert exc.value.reason == "path_escape"
    assert not (tmp_path / "ws" / "escape.py").exists()


def test_single_file_copies_to_named_entry(tmp_path):
    stored = tmp_path / "0123.upload"
    stored.write_bytes(SRC)
    pre = prewalk(stored, "single", LIMITS, filename="app.py")
    dest = tmp_path / "src"
    stats = extract(stored, "single", pre, dest, LIMITS)
    assert stats == ExtractStats(files_written=1, bytes_written=len(SRC))
    assert (dest / "app.py").read_bytes() == SRC


def test_unknown_kind_is_a_programming_error(tmp_path):
    with pytest.raises(ValueError):
        extract(tmp_path / "x", "rar", PrewalkResult(), tmp_path / "src", LIMITS)  # type: ignore


def test_directory_entry_sharing_a_files_name_is_not_extracted(tmp_path):
    path = make_zip_infos(tmp_path, [(zip_info("a/"), b""), (zip_info("a"), b"data")])
    pre = prewalk(path, "zip", LIMITS)
    dest = tmp_path / "src"
    stats = extract(path, "zip", pre, dest, LIMITS)
    assert stats.files_written == 1
    assert (dest / "a").read_bytes() == b"data"


def test_zip_data_corruption_is_a_bomb(tmp_path):
    path = make_zip_infos(
        tmp_path, [(zip_info("app.py"), b"B" * 2048)], compression=zipfile.ZIP_STORED
    )
    raw = bytearray(path.read_bytes())
    raw[raw.index(b"B" * 16) + 5] ^= 0xFF  # flip a data byte: CRC no longer matches
    path.write_bytes(bytes(raw))
    pre = prewalk(path, "zip", LIMITS)
    with pytest.raises(BombDetected):
        extract(path, "zip", pre, tmp_path / "src", LIMITS)


@pytest.mark.parametrize(
    "name",
    ["./a.py", "x/./a.py", "x//a.py", "x\\.\\a.py", "x/..a.py", "x/a..py", "..a.py"],
)
def test_accepted_odd_names_never_leave_destination(tmp_path, name):
    box = tmp_path / "box"
    box.mkdir()
    path = make_zip_infos(box, [(zip_info(name), b"x")])
    pre = prewalk(path, "zip", LIMITS)
    dest = box / "ws" / "src"
    extract(path, "zip", pre, dest, LIMITS)
    outside = [p for p in box.rglob("*") if p.is_file() and p != path and dest not in p.parents]
    assert outside == []
    assert len(_files(dest)) == 1


@pytest.mark.parametrize(
    "name",
    ["a/../../x.py", "../x.py", "x/../../../x.py", "a/b/../../../x.py"],
)
def test_crafted_escaping_names_are_refused_by_the_writer(tmp_path, name):
    path = make_zip_infos(tmp_path, [(zip_info(name), b"x")])
    pre = _crafted_pre(path)
    dest = tmp_path / "ws" / "src"
    with pytest.raises(UploadRejected) as exc:
        extract(path, "zip", pre, dest, LIMITS)
    assert exc.value.reason == "path_escape"
    assert [p for p in tmp_path.rglob("x.py")] == []


def test_dest_itself_is_not_a_valid_target(tmp_path):
    path = make_zip_infos(tmp_path, [(zip_info("a/.."), b"x")])
    pre = _crafted_pre(path)
    with pytest.raises(UploadRejected):
        extract(path, "zip", pre, tmp_path / "src", LIMITS)


def test_parent_component_that_is_a_file_is_a_bomb(tmp_path):
    path = make_zip_infos(tmp_path, [(zip_info("a"), b"file"), (zip_info("a/b.py"), b"x")])
    pre = _crafted_pre(path)
    dest = tmp_path / "src"
    with pytest.raises(BombDetected):
        extract(path, "zip", pre, dest, LIMITS)
    assert (dest / "a").read_bytes() == b"file"


def test_existing_destination_file_is_never_overwritten(tmp_path):
    path = make_zip(tmp_path, {"app.py": SRC})
    dest = tmp_path / "src"
    dest.mkdir()
    (dest / "app.py").write_bytes(b"keep")
    with pytest.raises(BombDetected):
        extract(path, "zip", prewalk(path, "zip", LIMITS), dest, LIMITS)
    assert (dest / "app.py").read_bytes() == b"keep"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")
def test_preexisting_symlinked_parent_is_not_followed(tmp_path):
    path = make_zip(tmp_path, {"d/app.py": SRC})
    outside = tmp_path / "outside"
    outside.mkdir()
    dest = tmp_path / "src"
    dest.mkdir()
    (dest / "d").symlink_to(outside, target_is_directory=True)
    with pytest.raises(BombDetected):
        extract(path, "zip", prewalk(path, "zip", LIMITS), dest, LIMITS)
    assert list(outside.iterdir()) == []


def test_name_too_long_for_the_filesystem_is_skipped_not_fatal(tmp_path):
    long_name = "n" * 300 + ".py"
    path = make_zip_infos(tmp_path, [(zip_info(long_name), b"x"), (zip_info("ok.py"), SRC)])
    pre = _crafted_pre(path)
    dest = tmp_path / "src"
    stats = extract(path, "zip", pre, dest, LIMITS)
    assert stats == ExtractStats(files_written=1, bytes_written=len(SRC), files_skipped=1)
    assert _files(dest) == ["ok.py"]


def test_single_file_that_grew_after_prewalk_is_a_bomb(tmp_path):
    stored = tmp_path / "0123.upload"
    stored.write_bytes(SRC)
    pre = prewalk(stored, "single", LIMITS, filename="app.py")
    stored.write_bytes(SRC * 2)
    with pytest.raises(BombDetected):
        extract(stored, "single", pre, tmp_path / "src", LIMITS)


def test_duplicate_name_with_symlink_first_extracts_the_accepted_regular_entry(tmp_path):
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        path = make_zip_infos(
            tmp_path,
            [
                (zip_info("a.py", external_attr=0o120777 << 16), b"/etc/passwd"),
                (zip_info("a.py"), b"ok"),
            ],
        )
    pre = prewalk(path, "zip", LIMITS)
    assert [e.size for e in pre.entries] == [2]
    dest = tmp_path / "src"
    extract(path, "zip", pre, dest, LIMITS)
    assert (dest / "a.py").read_bytes() == b"ok"
    assert not (dest / "a.py").is_symlink()


def test_accepted_entry_missing_from_archive_is_a_bomb(tmp_path):
    path = make_zip(tmp_path, {"app.py": SRC})
    pre = PrewalkResult(
        entries=[Entry("app.py", len(SRC) + 1, 5, False)], entry_count=1, declared_bytes=1
    )
    with pytest.raises(BombDetected, match="not found"):
        extract(path, "zip", pre, tmp_path / "src", LIMITS)


def _corrupt_member(path, name, compression):
    with zipfile.ZipFile(path) as zf:
        info = zf.getinfo(name)
    raw = bytearray(path.read_bytes())
    start = info.header_offset + 30 + len(info.filename.encode()) + len(info.extra)
    middle = start + info.compress_size // 2
    for i in range(middle, middle + 24):
        raw[i] ^= 0xA5
    path.write_bytes(bytes(raw))


@pytest.mark.parametrize("compression", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_corrupt_bzip2_and_lzma_members_are_a_bomb(tmp_path, compression):
    data = random.Random(7).randbytes(8192)
    path = make_zip_infos(tmp_path, [(zip_info("app.py"), data)], compression=compression)
    _corrupt_member(path, "app.py", compression)
    pre = prewalk(path, "zip", LIMITS)
    with pytest.raises(BombDetected):
        extract(path, "zip", pre, tmp_path / "src", LIMITS)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")
def test_preexisting_symlink_at_final_path_is_not_followed(tmp_path):
    path = make_zip(tmp_path, {"app.py": SRC})
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"untouched")
    dest = tmp_path / "src"
    dest.mkdir()
    (dest / "app.py").symlink_to(outside)
    with pytest.raises(BombDetected):
        extract(path, "zip", prewalk(path, "zip", LIMITS), dest, LIMITS)
    assert outside.read_bytes() == b"untouched"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlink semantics")
def test_preexisting_symlinked_nested_directory_is_not_followed(tmp_path):
    path = make_zip(tmp_path, {"d/e/app.py": SRC})
    outside = tmp_path / "outside"
    outside.mkdir()
    dest = tmp_path / "src"
    (dest / "d").mkdir(parents=True)
    (dest / "d" / "e").symlink_to(outside, target_is_directory=True)
    with pytest.raises(BombDetected):
        extract(path, "zip", prewalk(path, "zip", LIMITS), dest, LIMITS)
    assert list(outside.iterdir()) == []


def _os_error(err: int, winerror: int | None = None) -> OSError:
    exc = OSError(err, "boom")
    if winerror is not None:
        exc.winerror = winerror  # type: ignore[attr-defined]
    return exc


@pytest.mark.parametrize(
    "exc,on_windows,expected",
    [
        (_os_error(errno.ENAMETOOLONG), False, True),
        (_os_error(errno.EINVAL, winerror=206), True, True),  # ERROR_FILENAME_EXCED_RANGE
        (_os_error(errno.EINVAL, winerror=123), True, True),  # ERROR_INVALID_NAME
        (_os_error(errno.EINVAL), True, True),  # over-long extended-length component
        (_os_error(errno.EINVAL), False, False),  # EINVAL elsewhere is a real error
        (_os_error(errno.EACCES), True, False),
        (_os_error(errno.ENOSPC), False, False),
    ],
)
def test_name_too_long_classification(monkeypatch, exc, on_windows, expected):
    from app.intake import extract as extract_mod

    monkeypatch.setattr(extract_mod, "_ON_WINDOWS", on_windows)
    assert extract_mod._name_too_long(exc) is expected


def test_windows_style_einval_on_open_is_skipped_not_fatal(tmp_path, monkeypatch):
    from app.intake import extract as extract_mod

    path = make_zip_infos(tmp_path, [(zip_info("long.py"), b"x"), (zip_info("ok.py"), SRC)])
    pre = _crafted_pre(path)
    real_open = os.open

    def picky_open(name, *a, **k):
        if str(name).endswith("long.py"):
            raise _os_error(errno.EINVAL, winerror=206)
        return real_open(name, *a, **k)

    monkeypatch.setattr(extract_mod, "_ON_WINDOWS", True)
    monkeypatch.setattr(extract_mod.os, "open", picky_open)
    stats = extract(path, "zip", pre, tmp_path / "src", LIMITS)
    assert stats.files_skipped == 1 and stats.files_written == 1
    assert _files(tmp_path / "src") == ["ok.py"]
