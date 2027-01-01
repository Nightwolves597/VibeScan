"""Two identical Flutter builds compare equal whatever order the file system lists files in."""

import runpy

from app.config import REPO_ROOT

sort_hashes = runpy.run_path(str(REPO_ROOT / "scripts" / "sort_wasm_hashes.py"))["sort_hashes"]


def test_order_no_longer_matters():
    one = b'a={"engineRevision":"x","wasmHashes":{"b.wasm":"2","a/b.wasm":"1"},"useLocal":true};\n'
    two = b'a={"engineRevision":"x","wasmHashes":{"a/b.wasm":"1","b.wasm":"2"},"useLocal":true};\n'
    assert sort_hashes(one) == sort_hashes(two) == two


def test_a_different_hash_still_differs():
    assert sort_hashes(b'"wasmHashes":{"a":"1"}') != sort_hashes(b'"wasmHashes":{"a":"2"}')


def test_committed_bundle_is_sorted():
    data = (REPO_ROOT / "backend/static/web/flutter_bootstrap.js").read_bytes()
    assert sort_hashes(data) == data and b'"wasmHashes":{' in data
