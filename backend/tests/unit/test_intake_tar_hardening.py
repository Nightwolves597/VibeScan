"""Tar hardening: bounded extended headers, long names, sparse members, encodings, stream cap."""

import gzip
import io
import tarfile
import tracemalloc

import pytest

from app.intake.extract import BombDetected, extract
from app.intake.limits import Limits
from app.intake.prewalk import Entry, PrewalkResult, UploadRejected, prewalk
from app.intake.tario import MAX_EXTENDED_HEADER_BYTES, BoundedTarInfo, open_tar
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


def _header(name: bytes, type_: bytes, size: int) -> bytes:
    info = tarfile.TarInfo(name.decode("latin-1"))
    info.type = type_
    info.size = size
    return info.tobuf(tarfile.GNU_FORMAT)


def _regular(name: str, data: bytes) -> bytes:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    buf = info.tobuf(tarfile.GNU_FORMAT)
    return buf + data + b"\0" * (-len(data) % 512)


def _tgz(path, chunks):
    """gzip a tar built from byte chunks (an iterable, so huge zero bodies stay streamed)."""
    with gzip.open(path, "wb", compresslevel=1) as gz:
        for chunk in chunks:
            gz.write(chunk)
        gz.write(b"\0" * 1024)
    return path


def _zeros(total: int):
    block = b"\0" * (1024 * 1024)
    left = total
    while left > 0:
        n = min(left, len(block))
        yield block[:n]
        left -= n


def _oversized_longname_tgz(tmp_path, declared: int, *, leading=()):
    chunks = list(leading)
    chunks.append(_header(b"././@LongLink", tarfile.GNUTYPE_LONGNAME, declared))
    chunks.extend(_zeros(declared))
    chunks.append(_regular("after.py", SRC))
    return _tgz(tmp_path / "longname.tar.gz", chunks)


def test_open_tar_uses_bounded_tarinfo(tmp_path):
    path = make_tar(tmp_path, {"app.py": SRC})
    with open_tar(path) as tf:
        assert tf.tarinfo is BoundedTarInfo
        assert [m.name for m in tf] == ["app.py"]


def test_oversized_gnu_longname_is_rejected_by_walker(tmp_path):
    path = _oversized_longname_tgz(tmp_path, 1024 * 1024)
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "tgz", LIMITS)
    assert exc.value.reason == "unreadable_archive"


@pytest.mark.parametrize(
    "type_",
    [
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.SOLARIS_XHDTYPE,
    ],
)
def test_every_extended_header_type_is_bounded(tmp_path, type_):
    declared = MAX_EXTENDED_HEADER_BYTES + 1
    path = _tgz(
        tmp_path / "x.tar.gz",
        [_header(b"hdr", type_, declared), *_zeros(declared)],
    )
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "tgz", LIMITS)
    assert exc.value.reason == "unreadable_archive"


def test_oversized_longname_memory_stays_small(tmp_path):
    declared = 256 * 1024 * 1024  # ~250 KiB once gzipped; unguarded tarfile allocates all of it
    path = _oversized_longname_tgz(tmp_path, declared)
    assert path.stat().st_size < 2 * 1024 * 1024
    tracemalloc.start()
    try:
        with pytest.raises(UploadRejected):
            prewalk(path, "tgz", LIMITS)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 32 * 1024 * 1024


def test_extractor_maps_oversized_header_to_bomb(tmp_path):
    first = _regular("first.py", SRC)
    path = _oversized_longname_tgz(tmp_path, 1024 * 1024, leading=[first])
    pre = PrewalkResult(
        entries=[
            Entry("first.py", len(SRC), len(SRC), False),
            Entry("after.py", len(SRC), 1, False),
        ],
        entry_count=2,
        declared_bytes=2 * len(SRC),
    )
    with pytest.raises(BombDetected):
        extract(path, "tgz", pre, tmp_path / "src", LIMITS)


def test_extractor_unreadable_when_first_header_is_oversized(tmp_path):
    path = _oversized_longname_tgz(tmp_path, 1024 * 1024)
    pre = PrewalkResult(entries=[Entry("after.py", len(SRC), 1, False)], entry_count=1)
    with pytest.raises(UploadRejected) as exc:
        extract(path, "tgz", pre, tmp_path / "src", LIMITS)
    assert exc.value.reason == "unreadable_archive"


def test_legit_gnu_longname_within_bound_is_accepted(tmp_path):
    name = "/".join(["g" * 60] * 3) + "/app.py"  # 188 chars: needs a GNU ././@LongLink header
    path = tmp_path / "gnu.tar"
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as tf:
        info = tarfile.TarInfo(name)
        info.size = len(SRC)
        tf.addfile(info, io.BytesIO(SRC))
    assert b"././@LongLink" in path.read_bytes()
    pre = prewalk(path, "tar", LIMITS)
    assert [e.name for e in pre.entries] == [name]
    dest = tmp_path / "out" / "src"
    stats = extract(path, "tar", pre, dest, LIMITS)
    assert stats.files_written == 1
    assert (dest.joinpath(*name.split("/"))).read_bytes() == SRC


def test_legit_pax_longname_within_bound_is_accepted(tmp_path):
    name = "/".join(["p" * 70] * 3) + "/app.py"  # 218 chars
    path = tmp_path / "pax.tar"
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo(name)
        info.size = len(SRC)
        tf.addfile(info, io.BytesIO(SRC))
    assert b"PaxHeader" in path.read_bytes()
    pre = prewalk(path, "tar", LIMITS)
    assert [e.name for e in pre.entries] == [name]
    dest = tmp_path / "out" / "src"
    assert extract(path, "tar", pre, dest, LIMITS).files_written == 1
    assert dest.joinpath(*name.split("/")).read_bytes() == SRC


def test_pax_sparse_member_is_skipped_not_expanded(tmp_path):
    payload = b"1\n0\n5\n".ljust(512, b"\0") + b"hello"
    sparse = tarfile.TarInfo("GNUSparseFile.0/big.py")
    sparse.size = len(payload)
    sparse.pax_headers = {
        "GNU.sparse.major": "1",
        "GNU.sparse.minor": "0",
        "GNU.sparse.name": "big.py",
        "GNU.sparse.realsize": str(10**12),
    }
    path = tmp_path / "sparse.tar"
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as tf:
        tf.addfile(sparse, io.BytesIO(payload))
        ok = tarfile.TarInfo("ok.py")
        ok.size = len(SRC)
        tf.addfile(ok, io.BytesIO(SRC))
    pre = prewalk(path, "tar", LIMITS)
    assert [e.name for e in pre.entries] == ["ok.py"]
    assert [(s.name, s.reason) for s in pre.skipped] == [("big.py", "symlink_or_special")]
    assert pre.declared_bytes == len(SRC)
    dest = tmp_path / "out" / "src"
    assert extract(path, "tar", pre, dest, LIMITS).files_written == 1
    assert sorted(p.name for p in dest.rglob("*") if p.is_file()) == ["ok.py"]


def _raw_name_tar(tmp_path, names, *, name="raw.tar.gz"):
    """GNU tar whose member names are written as raw bytes (e.g. b'x\\xff.min.js')."""
    path = tmp_path / name
    with tarfile.open(
        path, "w:gz", format=tarfile.GNU_FORMAT, encoding="utf-8", errors="surrogateescape"
    ) as tf:
        for raw, data in names:
            info = tarfile.TarInfo(raw.decode("utf-8", "surrogateescape"))
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return path


INVALID_NAMES = [
    (b"app.py", SRC),
    (b"x\xff.min.js", b"1"),  # skipped position (would be skipped_suffix)
    (b"vendor/inner\xff.zip", b"2"),  # nested-archive position
    (b"pkg/caf\xe9.py", b"3"),  # would-be-accepted position
]


def test_check_name_flags_surrogates_after_the_escape_check():
    from app.intake.prewalk import check_name

    assert check_name("pkg/caf\udce9.py", LIMITS) == "invalid_encoding"
    with pytest.raises(UploadRejected) as exc:
        check_name("../caf\udce9.py", LIMITS)
    assert exc.value.reason == "path_escape"


def test_tar_with_invalid_utf8_names_prewalks_with_replacement_characters(tmp_path):
    path = _raw_name_tar(tmp_path, INVALID_NAMES)
    with open_tar(path) as tf:
        assert "x\udcff.min.js" in [m.name for m in tf]  # tarfile really yields surrogates
    pre = prewalk(path, "tgz", LIMITS)
    assert [e.name for e in pre.entries] == ["app.py"]
    assert {(s.name, s.reason) for s in pre.skipped} == {
        ("x�.min.js", "invalid_encoding"),
        ("vendor/inner�.zip", "invalid_encoding"),
        ("pkg/caf�.py", "invalid_encoding"),
    }
    for text in [s.name for s in pre.skipped] + pre.nested_archives:
        text.encode("utf-8")  # no lone surrogates anywhere in the result


def test_prewalk_then_extract_chain_writes_only_valid_names(tmp_path):
    path = _raw_name_tar(tmp_path, INVALID_NAMES)
    pre = prewalk(path, "tgz", LIMITS)
    dest = tmp_path / "out" / "src"
    stats = extract(path, "tgz", pre, dest, LIMITS)
    assert stats.files_written == 1
    assert sorted(p.name for p in dest.rglob("*")) == ["app.py"]


def test_writer_refuses_a_surrogate_name(tmp_path):
    from app.intake.extract import _Writer

    writer = _Writer(tmp_path / "src", LIMITS)
    with pytest.raises(BombDetected):
        writer.target_for("pkg/caf\udce9.py")


def _huge_member_tgz(tmp_path, declared: int, *, leading=()):
    """A tar whose second member declares `declared` bytes of data that are not even present."""
    big = tarfile.TarInfo("big.bin")
    big.size = declared
    return _tgz(tmp_path / "huge.tar.gz", [*leading, big.tobuf(tarfile.GNU_FORMAT)])


def test_walker_rejects_declared_stream_beyond_four_times_the_limit(tmp_path):
    path = _huge_member_tgz(tmp_path, 8 * 1024**3, leading=[_regular("app.py", SRC)])
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "tgz", LIMITS)
    assert exc.value.reason == "too_large_uncompressed"


def test_walker_stream_cap_scales_with_the_limit(tmp_path):
    import dataclasses

    path = _tgz(tmp_path / "ok.tar.gz", [_regular("app.py", SRC)])
    tight = dataclasses.replace(LIMITS, max_declared_bytes=100)  # cap = 400 bytes < 1 KiB header
    with pytest.raises(UploadRejected) as exc:
        prewalk(path, "tgz", tight)
    assert exc.value.reason == "too_large_uncompressed"
    assert prewalk(path, "tgz", LIMITS).entry_count == 1


def test_extractor_rejects_declared_stream_beyond_four_times_the_limit(tmp_path):
    path = _huge_member_tgz(tmp_path, 8 * 1024**3, leading=[_regular("app.py", SRC)])
    pre = PrewalkResult(
        entries=[Entry("app.py", len(SRC), len(SRC), False), Entry("big.bin", 1, 1, False)],
        entry_count=2,
        declared_bytes=len(SRC) + 1,
    )
    with pytest.raises(BombDetected):
        extract(path, "tgz", pre, tmp_path / "src", LIMITS)


def test_node_modules_symlinks_collapse_into_one_skipped_row(tmp_path):
    path = tmp_path / "links.tar.gz"
    with tarfile.open(path, "w:gz") as tf:
        for i in range(400):
            link = tarfile.TarInfo(f"node_modules/.bin/tool{i}")
            link.type = tarfile.SYMTYPE
            link.linkname = f"../pkg{i}/cli.js"
            tf.addfile(link)
        info = tarfile.TarInfo("app.py")
        info.size = len(SRC)
        tf.addfile(info, io.BytesIO(SRC))
    pre = prewalk(path, "tgz", LIMITS)
    assert [e.name for e in pre.entries] == ["app.py"]
    assert [(s.name, s.reason) for s in pre.skipped] == [
        ("node_modules/", "skipped_dir:node_modules")
    ]


def test_invalid_utf8_name_under_node_modules_is_one_directory_row(tmp_path):
    path = _raw_name_tar(
        tmp_path,
        [(b"app.py", SRC), (b"node_modules/\xfe/a.js", b"1"), (b"node_modules/b\xff.js", b"2")],
    )
    pre = prewalk(path, "tgz", LIMITS)
    assert [(s.name, s.reason) for s in pre.skipped] == [
        ("node_modules/", "skipped_dir:node_modules")
    ]
