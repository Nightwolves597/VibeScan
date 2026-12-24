"""Archive builders shared by backend tests. Nothing here extracts; intake tests do that."""

import io
import struct
import tarfile
import time
import zipfile
from pathlib import Path

from app.db.session import init_db, make_engine


def make_zip(tmp_path: Path, files: dict[str, bytes], *, name: str = "upload.zip") -> Path:
    """Write a deflated zip at tmp_path/name. Keys ending in "/" become directory entries."""
    path = tmp_path / name
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, data in files.items():
            zf.writestr(arcname, data)
    return path


def make_tar(
    tmp_path: Path,
    files: dict[str, bytes],
    *,
    name: str = "upload.tar.gz",
    compress: bool = True,
) -> Path:
    """Write a (gzipped) tar at tmp_path/name containing regular-file members only."""
    path = tmp_path / name
    mode = "w:gz" if compress else "w"
    with tarfile.open(path, mode) as tf:
        for arcname, data in files.items():
            info = tarfile.TarInfo(name=arcname)
            info.size = len(data)
            info.mtime = int(time.time())
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return path


def stamp_schema_version(db_path: Path, version: int) -> None:
    """Create the schema at db_path (if needed) and set PRAGMA user_version to `version`."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    engine = make_engine(db_path)
    try:
        init_db(engine)
        with engine.begin() as conn:
            conn.exec_driver_sql(f"PRAGMA user_version = {int(version)}")
    finally:
        engine.dispose()


def zip_info(name: str, *, external_attr: int | None = None) -> zipfile.ZipInfo:
    """ZipInfo whose filename is stored verbatim (no os.sep translation, no NUL truncation)."""
    info = zipfile.ZipInfo("placeholder")
    info.filename = name
    if external_attr is not None:
        info.external_attr = external_attr
        info.create_system = 3  # Unix, so the high 16 bits are read as st_mode
    return info


def make_zip_infos(
    tmp_path: Path,
    entries: list[tuple[zipfile.ZipInfo, bytes]],
    *,
    name: str = "crafted.zip",
    compression: int = zipfile.ZIP_DEFLATED,
) -> Path:
    """Write a zip from prepared ZipInfo objects (names, attrs and flags under test control)."""
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as zf:
        for info, data in entries:
            zf.writestr(info, data, compress_type=compression)
    return path


def patch_zip_entry(
    path: Path,
    name: str,
    *,
    flag_bits: int | None = None,
    file_size: int | None = None,
    extract_version: int | None = None,
) -> None:
    """Rewrite header fields of one ASCII-named entry in place (local header + central directory).

    zipfile resets flag_bits when writing and always records true sizes, so tests that need an
    "encrypted" flag or a lying uncompressed size patch the bytes afterwards.
    """
    with zipfile.ZipFile(path) as zf:
        info = zf.getinfo(name)
        start_dir = zf.start_dir
    raw = bytearray(path.read_bytes())
    pos = start_dir
    central: int | None = None
    encoded = name.encode("ascii")
    while raw[pos : pos + 4] == b"PK\x01\x02":
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", raw, pos + 28)
        if raw[pos + 46 : pos + 46 + name_len] == encoded:
            central = pos
            break
        pos += 46 + name_len + extra_len + comment_len
    assert central is not None, f"{name} not found in central directory"
    local = info.header_offset
    if flag_bits is not None:
        struct.pack_into("<H", raw, local + 6, flag_bits)
        struct.pack_into("<H", raw, central + 8, flag_bits)
    if file_size is not None:
        struct.pack_into("<I", raw, local + 22, file_size)
        struct.pack_into("<I", raw, central + 24, file_size)
    if extract_version is not None:
        raw[local + 4] = extract_version
        raw[central + 6] = extract_version
    path.write_bytes(bytes(raw))


def zip_project(tmp_path: Path, project_dir: Path, *, name: str | None = None) -> Path:
    """Zip every regular file under project_dir with '/'-separated relative names."""
    files = {
        p.relative_to(project_dir).as_posix(): p.read_bytes()
        for p in sorted(project_dir.rglob("*"))
        if p.is_file()
    }
    return make_zip(tmp_path, files, name=name or f"{project_dir.name}.zip")


def wait_for_scan(client, scan_id: str, timeout_s: float = 300.0) -> dict:
    """Poll GET /api/scans/{id} until the scan finishes; return the final ScanOut body."""
    deadline = time.monotonic() + timeout_s
    body: dict = {}
    while time.monotonic() < deadline:
        response = client.get(f"/api/scans/{scan_id}")
        assert response.status_code == 200, response.text
        body = response.json()
        if body["status"] in ("done", "failed", "cancelled"):
            return body
        time.sleep(0.25)
    raise AssertionError(f"scan {scan_id} did not finish in {timeout_s}s: {body}")
