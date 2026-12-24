import dataclasses
import random
import struct
import warnings
import zipfile

import pytest

from app.intake.limits import Limits
from app.intake.prewalk import Skipped, UploadRejected, _central_directory_size, prewalk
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
SYMLINK_ATTR = 0o120777 << 16
SRC = b"import flask\napp = flask.Flask(__name__)\n"


def _names(pre):
    return [e.name for e in pre.entries]


def _reasons(pre):
    return {s.name: s.reason for s in pre.skipped}


@pytest.mark.parametrize(
    "bad",
    ["../evil.py", "/etc/passwd", "C:\\Windows\\win.ini", "\\\\server\\share\\x.py", "..\\evil.py"],
)
def test_escaping_entry_rejects_upload(tmp_path, bad):
    path = make_zip_infos(tmp_path, [(zip_info("app.py"), SRC), (zip_info(bad), b"x")])
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "path_escape"


def test_escaping_directory_entry_rejects_upload(tmp_path):
    path = make_zip_infos(tmp_path, [(zip_info("app.py"), SRC), (zip_info("../up/"), b"")])
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "path_escape"


def test_backslash_archive_is_normalised_and_accepted(tmp_path):
    path = make_zip_infos(
        tmp_path,
        [
            (zip_info("src\\"), b""),
            (zip_info("src\\app.py"), SRC),
            (zip_info("src\\lib\\util.py"), b"x = 1\n"),
        ],
    )
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["src/app.py", "src/lib/util.py"]
    assert pre.entry_count == 2
    assert pre.declared_bytes == len(SRC) + 6
    assert pre.skipped == []


def test_symlink_entry_is_skipped_not_rejected(tmp_path):
    path = make_zip_infos(
        tmp_path,
        [
            (zip_info("app.py"), SRC),
            (zip_info("link.py", external_attr=SYMLINK_ATTR), b"/etc/passwd"),
        ],
    )
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["app.py"]
    assert _reasons(pre) == {"link.py": "symlink_or_special"}


def test_reserved_and_control_names_are_skipped(tmp_path):
    path = make_zip_infos(
        tmp_path,
        [
            (zip_info("app.py"), SRC),
            (zip_info("NUL.txt"), b"x"),
            (zip_info("bad\x07name.py"), b"x"),
            (zip_info("trailing. "), b"x"),
        ],
    )
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["app.py"]
    assert _reasons(pre) == {
        "NUL.txt": "windows_reserved",
        "bad\x07name.py": "control_char",
        "trailing. ": "trailing_dot_space",
    }


def test_casefold_collision_skips_the_later_entry(tmp_path):
    path = make_zip(tmp_path, {"README.md": b"one", "readme.md": b"two", "app.py": SRC})
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["README.md", "app.py"]
    assert _reasons(pre) == {"readme.md": "casefold_collision"}
    assert pre.declared_bytes == 3 + len(SRC)


def test_exact_duplicate_name_skips_the_later_entry(tmp_path):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # zipfile warns about duplicate names
        path = make_zip_infos(tmp_path, [(zip_info("a.py"), b"first"), (zip_info("a.py"), b"2nd")])
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["a.py"]
    assert pre.entries[0].size == 5
    assert _reasons(pre) == {"a.py": "casefold_collision"}


def test_file_and_dir_with_same_name_conflict_skipped(tmp_path):
    path = make_zip(
        tmp_path,
        {"README": b"file", "README/notes.txt": b"under a file", "a/b.py": SRC, "a": b"dir name"},
    )
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["README", "a/b.py"]
    assert _reasons(pre) == {"README/notes.txt": "path_conflict", "a": "path_conflict"}


def test_too_many_files_rejects(tmp_path):
    path = make_zip(tmp_path, {f"f{i}.py": b"x" for i in range(4)})
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", dataclasses.replace(LIMITS, max_entries=3))
    assert exc.value.reason == "too_many_files"
    assert prewalk(path, "zip", dataclasses.replace(LIMITS, max_entries=4)).entry_count == 4


def test_skipped_entries_do_not_count_towards_max_entries(tmp_path):
    files = {f"node_modules/m{i}/index.js": b"x" for i in range(9)}  # 10 infos = 1 * 10 cap
    files["app.py"] = SRC
    pre = prewalk(make_zip(tmp_path, files), "zip", dataclasses.replace(LIMITS, max_entries=1))
    assert pre.entry_count == 1


def test_declared_total_over_limit_rejects(tmp_path):
    path = make_zip(tmp_path, {"a.py": b"a" * 60, "b.py": b"b" * 60})
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", dataclasses.replace(LIMITS, max_declared_bytes=100))
    assert exc.value.reason == "too_large_uncompressed"


def test_ratio_bomb_file_is_skipped_but_upload_accepted(tmp_path):
    path = make_zip(tmp_path, {"zeros.bin": b"\x00" * (2 * 1024 * 1024), "app.py": SRC})
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["app.py"]
    assert _reasons(pre) == {"zeros.bin": "ratio_too_high"}
    assert pre.declared_bytes == len(SRC)


def test_single_file_over_max_file_bytes_is_skipped(tmp_path):
    path = make_zip(tmp_path, {"big.py": b"print(1)\n" * 100, "app.py": SRC})
    pre = prewalk(path, "zip", dataclasses.replace(LIMITS, max_file_bytes=100))
    assert _names(pre) == ["app.py"]
    assert _reasons(pre) == {"big.py": "file_too_large"}


def test_nested_archive_recorded_and_never_opened(tmp_path, monkeypatch):
    inner = make_zip(tmp_path, {"inner.py": b"evil"}, name="inner.zip").read_bytes()
    path = make_zip(tmp_path, {"app.py": SRC, "vendor/inner.zip": inner, "lib/x.jar": inner})
    opened: list[object] = []
    real_zipfile = zipfile.ZipFile

    class Counting(real_zipfile):
        def __init__(self, file, *args, **kwargs):
            opened.append(file)
            super().__init__(file, *args, **kwargs)

    monkeypatch.setattr(zipfile, "ZipFile", Counting)
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["app.py"]
    assert pre.nested_archives == ["vendor/inner.zip", "lib/x.jar"]
    assert _reasons(pre) == {"vendor/inner.zip": "nested_archive", "lib/x.jar": "nested_archive"}
    assert opened == [path]


def test_encrypted_zip_rejects(tmp_path):
    path = make_zip(tmp_path, {"secret.py": SRC, "app.py": SRC})
    patch_zip_entry(path, "secret.py", flag_bits=0x1)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "encrypted"


def test_depth_limit(tmp_path):
    deep_ok = "/".join(["d"] * 31 + ["f.py"])
    too_deep = "/".join(["d"] * 32 + ["f.py"])
    assert prewalk(make_zip(tmp_path, {deep_ok: b"x"}), "zip", LIMITS).entry_count == 1
    with pytest.raises(UploadRejected) as exc:
        prewalk(make_zip(tmp_path, {too_deep: b"x"}, name="deep.zip"), "zip", LIMITS)
    assert exc.value.reason == "too_deep"


def test_skip_dirs_and_suffixes_are_not_counted(tmp_path):
    path = make_zip(
        tmp_path,
        {
            "app.py": SRC,
            "node_modules/x/index.js": b"x",
            "static/app.min.js": b"x",
            "static/app.js.map": b"x",
            "types/index.d.ts": b"x",
            "src/": b"",
        },
    )
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["app.py"]
    assert pre.entry_count == 1 and pre.declared_bytes == len(SRC)
    reasons = _reasons(pre)
    assert any(r == "skipped_dir:node_modules" for r in reasons.values())
    assert reasons["static/app.min.js"] == "skipped_suffix"
    assert reasons["static/app.js.map"] == "skipped_suffix"
    assert reasons["types/index.d.ts"] == "skipped_suffix"
    assert "src" not in reasons and "src/" not in reasons


def test_non_ascii_names_accepted(tmp_path):
    path = make_zip(tmp_path, {"src/café/naïve.py": SRC, "日本語.py": b"x"})
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["src/café/naïve.py", "日本語.py"]


def test_skipped_dataclass_shape():
    assert Skipped(name="x", reason="y") == Skipped("x", "y")


# ---- unreadable archives (never a 500) ----


def test_extract_version_too_high_is_unreadable(tmp_path):
    path = make_zip(tmp_path, {"app.py": SRC})
    patch_zip_entry(path, "app.py", extract_version=245)
    with pytest.raises(NotImplementedError):  # confirms the patch hits zipfile's own check
        zipfile.ZipFile(path)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "unreadable_archive"


def test_truncated_zip_is_unreadable(tmp_path):
    path = make_zip(tmp_path, {"app.py": SRC})
    path.write_bytes(path.read_bytes()[:-30])
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "unreadable_archive"


def test_garbage_with_zip_magic_is_unreadable(tmp_path):
    path = tmp_path / "junk.zip"
    path.write_bytes(b"PK\x03\x04" + random.Random(0).randbytes(60))
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "unreadable_archive"


# ---- directory semantics: by trailing slash only ----


def test_dos_dir_bit_without_slash_is_not_a_directory(tmp_path):
    path = make_zip_infos(
        tmp_path, [(zip_info("evil.py", external_attr=0x10), b"x" * 1000), (zip_info("a.py"), SRC)]
    )
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["evil.py", "a.py"]
    assert pre.entry_count == 2 and pre.declared_bytes == 1000 + len(SRC)


def test_dos_dir_bit_does_not_exempt_from_caps(tmp_path):
    path = make_zip_infos(
        tmp_path,
        [(zip_info("evil.py", external_attr=0x10), b"x" * 200), (zip_info("ok.py"), b"x")],
    )
    pre = prewalk(path, "zip", dataclasses.replace(LIMITS, max_file_bytes=100))
    assert _names(pre) == ["ok.py"] and _reasons(pre) == {"evil.py": "file_too_large"}
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", dataclasses.replace(LIMITS, max_declared_bytes=100))
    assert exc.value.reason == "too_large_uncompressed"


def test_symlink_with_dos_dir_bit_is_still_special(tmp_path):
    path = make_zip_infos(
        tmp_path,
        [
            (zip_info("link", external_attr=(0o120777 << 16) | 0x10), b"/etc"),
            (zip_info("ok.py"), b"x"),
        ],
    )
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["ok.py"] and _reasons(pre) == {"link": "symlink_or_special"}


def test_s_ifdir_mode_without_slash_is_an_empty_regular_file(tmp_path):
    path = make_zip_infos(tmp_path, [(zip_info("d", external_attr=0o040755 << 16), b"")])
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["d"] and pre.entry_count == 1 and pre.declared_bytes == 0


# ---- coverage gaps ----


def test_lying_header_size_is_file_too_large(tmp_path):
    path = make_zip(tmp_path, {"liar.py": b"x", "app.py": SRC})
    patch_zip_entry(path, "liar.py", file_size=30 * 1024 * 1024)
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["app.py"]
    assert _reasons(pre) == {"liar.py": "file_too_large"}
    assert pre.declared_bytes == len(SRC)


def test_zero_external_attr_is_a_regular_file(tmp_path):
    info = zip_info("plain.py")
    assert info.external_attr == 0
    pre = prewalk(make_zip_infos(tmp_path, [(info, SRC)]), "zip", LIMITS)
    assert _names(pre) == ["plain.py"]


def test_zero_compressed_size_with_data_is_ratio_too_high(tmp_path):
    path = make_zip_infos(
        tmp_path,
        [(zip_info("z.bin"), b""), (zip_info("a.py"), SRC)],
        compression=zipfile.ZIP_STORED,
    )
    patch_zip_entry(path, "z.bin", file_size=1000)
    with zipfile.ZipFile(path) as zf:
        assert (zf.getinfo("z.bin").compress_size, zf.getinfo("z.bin").file_size) == (0, 1000)
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["a.py"]
    assert _reasons(pre) == {"z.bin": "ratio_too_high"}


@pytest.mark.parametrize("mode", [0o010644, 0o020644, 0o060644, 0o140644, 0o120777])
def test_fifo_device_socket_and_symlink_modes_are_special(tmp_path, mode):
    path = make_zip_infos(
        tmp_path, [(zip_info("odd", external_attr=mode << 16), b""), (zip_info("ok.py"), b"x")]
    )
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["ok.py"] and _reasons(pre) == {"odd": "symlink_or_special"}


def test_dot_and_empty_names_are_ignored(tmp_path):
    path = make_zip_infos(
        tmp_path, [(zip_info("./"), b""), (zip_info(""), b""), (zip_info("a.py"), SRC)]
    )
    pre = prewalk(path, "zip", LIMITS)
    assert _names(pre) == ["a.py"] and pre.skipped == []


def test_casefold_collision_after_a_skipped_first_entry_accepts_the_second(tmp_path):
    path = make_zip(tmp_path, {"Big.py": b"x" * 200, "big.py": b"small"})
    pre = prewalk(path, "zip", dataclasses.replace(LIMITS, max_file_bytes=100))
    assert _names(pre) == ["big.py"]
    assert _reasons(pre) == {"Big.py": "file_too_large"}


def test_encrypted_directory_entry_rejects_upload(tmp_path):
    # Expected behaviour: the encrypted flag is checked on every entry, directories included.
    path = make_zip(tmp_path, {"app.py": SRC, "src/": b""})
    patch_zip_entry(path, "src/", flag_bits=0x1)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "encrypted"


def _many_entries_zip(tmp_path, count, *, name="many.zip"):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as zf:
        for i in range(count):
            zf.writestr(f"d/f{i}.txt", b"")
    return path


def test_zip_with_100k_tiny_entries_is_too_many_files(tmp_path):
    path = _many_entries_zip(tmp_path, 100_000)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", dataclasses.replace(LIMITS, max_entries=100))  # cap: 100 * 10
    assert exc.value.reason == "too_many_files"


def test_zip_entry_count_cap_is_ten_times_max_entries(tmp_path):
    limits = dataclasses.replace(LIMITS, max_entries=2)

    def skipped_only(count):
        files = {f"node_modules/m{i}/x.js": b"x" for i in range(count)}
        return make_zip(tmp_path, files, name=f"s{count}.zip")

    with pytest.raises(UploadRejected) as exc:  # 20 infos = 2 * 10: passes the cap, no files left
        prewalk(skipped_only(20), "zip", limits)
    assert exc.value.reason == "no_files"
    with pytest.raises(UploadRejected) as exc:
        prewalk(skipped_only(21), "zip", limits)
    assert exc.value.reason == "too_many_files"


CD_CAP = LIMITS.max_entries * 10 * 256  # 51.2 MB at the defaults


def _patch_cd_size(path, size, *, zip64):
    raw = bytearray(path.read_bytes())
    if zip64:
        at = raw.rfind(b"PK\x06\x06")
        assert at >= 0
        struct.pack_into("<Q", raw, at + 40, size)
    else:
        at = raw.rfind(b"PK\x05\x06")
        struct.pack_into("<I", raw, at + 12, size)
    path.write_bytes(bytes(raw))


def test_eocd_with_huge_central_directory_size_is_rejected_before_zipfile_opens(
    tmp_path, monkeypatch
):
    path = make_zip(tmp_path, {"app.py": SRC})
    _patch_cd_size(path, CD_CAP + 1, zip64=False)

    def boom(*args, **kwargs):
        raise AssertionError("ZipFile must not be opened for an oversized central directory")

    monkeypatch.setattr(zipfile, "ZipFile", boom)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "too_many_files"


def test_zip64_eocd_with_huge_central_directory_size_is_rejected(tmp_path, monkeypatch):
    path = _many_entries_zip(tmp_path, 70_000)  # > 65535 entries: zipfile writes a zip64 EOCD
    assert b"PK\x06\x07" in path.read_bytes()
    _patch_cd_size(path, CD_CAP + 1, zip64=True)

    def boom(*args, **kwargs):
        raise AssertionError("ZipFile must not be opened for an oversized central directory")

    monkeypatch.setattr(zipfile, "ZipFile", boom)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "too_many_files"


def test_zip_without_an_eocd_is_unreadable(tmp_path):
    path = tmp_path / "junk.zip"
    path.write_bytes(b"PK\x03\x04" + b"\x00" * 100)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "unreadable_archive"


def test_central_directory_size_cap_follows_max_entries_and_is_inclusive(tmp_path):
    path = make_zip(tmp_path, {"app.py": SRC})
    _patch_cd_size(path, CD_CAP, zip64=False)  # exactly at the cap: handed to ZipFile, which balks
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", LIMITS)
    assert exc.value.reason == "unreadable_archive"
    small = dataclasses.replace(LIMITS, max_entries=1)  # cap 2560 bytes
    _patch_cd_size(path, 2561, zip64=False)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", small)
    assert exc.value.reason == "too_many_files"


def test_realistic_central_directory_is_nowhere_near_the_cap(tmp_path):
    files = {f"src/pkg/module_{i}/handler_{i}.py": b"x" for i in range(300)}
    path = make_zip(tmp_path, files)
    assert prewalk(path, "zip", dataclasses.replace(LIMITS, max_entries=300)).entry_count == 300


def _eocd_offset(raw):
    return len(raw) - 22  # a zip written without a comment ends with its 22-byte EOCD


def test_forged_entry_count_bytes_do_not_hide_the_central_directory_size(tmp_path):
    files = {f"src/pkg/module_{i}.py": b"x" for i in range(100)}
    path = make_zip(tmp_path, files)
    raw = bytearray(path.read_bytes())
    eocd = _eocd_offset(raw)
    assert raw[eocd : eocd + 4] == b"PK\x05\x06"
    raw[eocd + 8 : eocd + 12] = b"PK\x05\x06"  # both 2-byte entry-count fields
    path.write_bytes(bytes(raw))
    assert raw.rfind(b"PK\x05\x06") == eocd + 8  # the old "last signature" scan would pick it
    real_size = struct.unpack_from("<I", raw, eocd + 12)[0]
    assert _central_directory_size(path) == real_size > 2560
    small = dataclasses.replace(LIMITS, max_entries=1)  # cap 2560 bytes < the real directory
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", small)
    assert exc.value.reason == "too_many_files"


def test_zip_comment_with_a_fake_eocd_signature_still_parses_the_real_eocd(tmp_path):
    files = {f"src/pkg/module_{i}.py": b"x" for i in range(100)}
    path = make_zip(tmp_path, files)
    raw = bytearray(path.read_bytes())
    eocd = _eocd_offset(raw)
    real_size = struct.unpack_from("<I", raw, eocd + 12)[0]
    comment = b"note PK\x05\x06" + b"\x00" * 30 + b" end"  # a fake EOCD, size field 0
    struct.pack_into("<H", raw, eocd + 20, len(comment))
    path.write_bytes(bytes(raw) + comment)
    assert _central_directory_size(path) == real_size
    small = dataclasses.replace(LIMITS, max_entries=1)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "zip", small)
    assert exc.value.reason == "too_many_files"


def test_zip_with_a_plain_comment_reports_the_real_central_directory_size(tmp_path):
    path = make_zip(tmp_path, {"app.py": SRC})
    raw = bytearray(path.read_bytes())
    eocd = _eocd_offset(raw)
    real_size = struct.unpack_from("<I", raw, eocd + 12)[0]
    struct.pack_into("<H", raw, eocd + 20, 5)
    path.write_bytes(bytes(raw) + b"hello")
    assert _central_directory_size(path) == real_size
