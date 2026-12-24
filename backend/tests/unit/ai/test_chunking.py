import json

from app.ai import chunking
from app.db.models import Finding


def _f(i, sev="high", file="app.py", ls=12, le=13, **kw):
    base = dict(
        id=i,
        scan_id="s",
        fingerprint=f"fp{i}",
        category="injection",
        title="t",
        severity=sev,
        confidence="high",
        file=file,
        line_start=ls,
        line_end=le,
        source_tool="bandit",
        rule_id="B608",
        status="open",
        context_json="[]",
    )
    return Finding(**{**base, **kw})


def test_eligibility_filters_orders_and_caps():
    rows = [
        _f(1, "low"),
        _f(2, "critical"),
        _f(3, status="fixed"),
        _f(4, sev="info"),
        _f(5, category="meta"),
        _f(6, file=None),
        _f(7, source_tool="ai"),
        _f(8, "high", file="a.py"),
    ]
    assert [f.id for f in chunking.eligible(rows)] == [2, 8, 1]
    assert len(chunking.eligible([_f(i) for i in range(100)])) == 60


def test_read_source_stays_inside_src(tmp_path):
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "a.py").write_bytes(b"one\r\ntwo\r\n")
    (tmp_path / "secret.py").write_text("x")
    assert chunking.read_source(src, "pkg/a.py") == ["one", "two"]
    assert chunking.read_source(src, "../secret.py") is None
    assert (
        chunking.read_source(src, "missing.py") is None
        and chunking.read_source(None, "pkg/a.py") is None
    )


def test_triage_batches_merge_windows_and_fall_back_to_stored_context():
    src = {"app.py": [f"l{i}" for i in range(1, 101)]}
    rows = [_f(i, ls=10 + i, le=10 + i) for i in range(1, 7)]
    batches = chunking.triage_batches(rows, src.get, model="qwen2.5-coder:1.5b")
    assert [len(b.finding_ids) for b in batches] == [5, 1]
    assert len(batches[0].blocks) == 1 and batches[0].windows[1] == (1, 26)
    stored = _f(
        9, ls=30, le=30, file="gone.py", context_json=json.dumps([f"c{i}" for i in range(21)])
    )
    (only,) = chunking.triage_batches([stored], lambda p: None, model="qwen2.5-coder:7b")
    assert only.blocks[0].first_line == 20 and only.windows[1] == (20, 40)


def test_cover_windows_cases():
    assert chunking.cover_windows([(50, 52)], 300) == [(45, 164)]
    assert chunking.cover_windows([(10, 10), (200, 201)], 300) == [(5, 124), (195, 300)]
    assert chunking.cover_windows([(3, 4)], 30) == [(1, 30)]
    assert chunking.cover_windows([(10, 10), (110, 118)], 300) == [(5, 124)]
    assert chunking.cover_windows([(10, 10), (122, 123)], 300) == [(5, 124), (117, 236)]


def test_token_split_and_refs_per_call():
    lines = ["x" * 79] * 120
    assert chunking.estimate_tokens("\n".join(lines)) == 3450
    assert chunking.split_for_tokens((1, 120), lines, 2600) == [(1, 60), (61, 120)]
    assert len(chunking.split_for_tokens((1, 120), lines, 1300)) == 4
    rows = [_f(i, ls=20 + i, le=20 + i) for i in range(1, 6)]
    units = chunking.review_units(
        {"app.py": rows}, {"app.py": ["y"] * 200}.get, model="qwen2.5-coder:7b"
    )
    assert [len(u.finding_ids) for u in units] == [2, 2, 1] and [u.extras for u in units] == [
        True,
        False,
        False,
    ]


def test_marker_windows_need_an_auth_category():
    code = ["@app.post('/login')", "def login():", "    token = make_jwt(password)"] + [
        "pass"
    ] * 200
    assert chunking.marker_units({"auth.py": code}, categories=["injection"]) == []
    (unit,) = chunking.marker_units({"auth.py": code}, categories=None)
    assert (unit.first_line, unit.last_line, unit.marker, unit.finding_ids) == (1, 120, True, ())


def test_marker_windows_are_distinct_and_non_overlapping():
    routes = [f"@app.post('/r{i}')\ndef r{i}(): token = jwt(password)" for i in range(30)]
    code = "\n".join(routes).split("\n")
    far = ["pass"] * 400 + ["@app.get('/admin')", "def admin(): session = auth()"]
    units = chunking.marker_units({"routes.py": code, "other.py": far}, categories=None)
    spans = [(u.file, u.first_line, u.last_line) for u in units]
    assert len(set(spans)) == len(spans)
    for i, (fa, a1, a2) in enumerate(spans):
        for fb, b1, b2 in spans[i + 1 :]:
            assert fa != fb or a2 < b1 or b2 < a1
    assert len([s for s in spans if s[0] == "routes.py"]) == 1
    assert len(units) <= chunking.MARKER_WINDOWS_MAX


def test_marker_windows_skip_overlap_but_keep_distant_clusters():
    near = ["@app.post('/a')", "x = jwt(password)"] + ["pass"] * 500
    far = ["@app.post('/b')", "y = jwt(password)"]
    code = near + far
    units = chunking.marker_units({"r.py": code}, categories=None)
    spans = [(u.first_line, u.last_line) for u in units]
    assert len(spans) >= 2
    for i, (a1, a2) in enumerate(spans):
        for b1, b2 in spans[i + 1 :]:
            assert a2 < b1 or b2 < a1


def test_read_source_counts_only_cr_lf_crlf(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_bytes("one\x0cstill1\ntwo still2\nthree\r\nfour\rfive\r\n".encode())
    assert chunking.read_source(src, "a.py") == [
        "one\x0cstill1",
        "two still2",
        "three",
        "four",
        "five",
    ]
    (src / "b.py").write_bytes(b"one\r\ntwo\r\n")
    assert chunking.read_source(src, "b.py") == ["one", "two"]
    (src / "c.py").write_bytes(b"a\n\n")
    assert chunking.read_source(src, "c.py") == ["a", ""]
