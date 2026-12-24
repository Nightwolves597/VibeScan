import json

from app.db.models import Scan
from tests.seed import seed_finding, seed_scan


def route(
    rid,
    path,
    *,
    auth="none",
    rl="none",
    classes=(),
    mutating=True,
    fw="flask",
    file="app.py",
    line=1,
):
    return {
        "id": rid,
        "app_id": "ap_00000001",
        "framework": fw,
        "kind": "route",
        "methods": ["POST"],
        "path": path,
        "path_status": "resolved",
        "handler": "h",
        "file": file,
        "line": line,
        "handler_line": None,
        "auth": {"state": auth, "evidence": []},
        "rate_limit": {"state": rl, "evidence": []},
        "csrf": {"state": "unknown", "evidence": []},
        "body": [],
        "body_limit": None,
        "flags": {
            "mutating": mutating,
            "classes": list(classes),
            "login_handler": False,
            "test_code": False,
        },
        "confidence": "high",
        "finding_rules": [],
    }


DOC = {
    "version": 1,
    "status": "partial",
    "reason": "framework_unsupported",
    "truncated": False,
    "edge": {"auth": False, "limit": False, "files": []},
    "unsupported": [{"key": "php", "label": "PHP", "files": 3, "sample_file": "a.php"}],
    "apps": [
        {
            "id": "ap_00000001",
            "framework": "flask",
            "root": ".",
            "entry_file": "app.py",
            "entry_line": 3,
            "routes": 3,
            "guards": [],
            "limiters": [],
            "csrf_global": "unknown",
            "mfa_markers": [],
            "idp": [],
        }
    ],
    "routes": [
        route("rt_000000000001", "/login", classes=["login"], line=10),
        route(
            "rt_000000000002",
            "/admin/x",
            auth="explicit",
            classes=["admin"],
            mutating=False,
            line=20,
        ),
        route("rt_000000000003", "/cart", line=30),
    ],
}
SUMMARY = {"status": "partial", "reason": "framework_unsupported", "total": 3, "apps": 1}
ANALYZER_DIAG = {
    "status": "partial",
    "skip_code": None,
    "returncode": 0,
    "duration_s": 1.42,
    "timed_out": False,
    "killed_for_memory": False,
    "truncated": False,
    "errors": [],
    "routes_total": 3,
}


def done_scan(sf, doc=DOC, *, summary=SUMMARY):
    sid = seed_scan(sf, None)
    with sf() as s:
        row = s.get(Scan, sid)
        row.routes_json = json.dumps(doc)
        stored = json.loads(row.summary_json)
        if summary is not None:
            stored["routes"] = summary
        row.summary_json = json.dumps(stored)
        s.commit()
    return sid


def test_statuses(client, session_factory):
    assert client.get("/api/scans/nope/routes").status_code == 404
    queued = seed_scan(session_factory, None, status="queued")
    assert client.get(f"/api/scans/{queued}/routes").json()["status"] == "pending"
    old = seed_scan(session_factory, None)  # routes_json "[]": before M3
    assert client.get(f"/api/scans/{old}/routes").json()["status"] == "not_run"
    net = seed_scan(session_factory, None, kind="network", target={"label": "nas"})
    assert client.get(f"/api/scans/{net}/routes").json()["status"] == "not_run"
    body = client.get(f"/api/scans/{done_scan(session_factory)}/routes").json()
    assert (body["status"], body["reason"], body["total"], body["summary"]["total"]) == (
        "partial",
        "framework_unsupported",
        3,
        3,
    )
    assert body["unsupported"][0]["label"] == "PHP" and len(body["items"]) == 3


def test_not_found_uses_the_scans_error_envelope(client):
    response = client.get("/api/scans/nope/routes")
    assert response.json() == {
        "error": {
            "code": "not_found",
            "message": "No scan nope",
            "hint": "It may have been deleted; refresh",
        }
    }


def test_pending_and_not_run_pages_are_empty(client, session_factory):
    running = seed_scan(session_factory, None, status="running")
    body = client.get(f"/api/scans/{running}/routes").json()
    assert body["summary"]["status"] == "pending"
    assert (body["apps"], body["unsupported"], body["items"], body["total"]) == ([], [], [], 0)
    for status in ("failed", "cancelled"):
        sid = seed_scan(session_factory, None, status=status)
        with session_factory() as s:
            s.get(Scan, sid).routes_json = json.dumps(DOC)  # a stale doc never shows
            s.commit()
        body = client.get(f"/api/scans/{sid}/routes").json()
        assert (body["status"], body["summary"]["status"], body["items"]) == (
            "not_run",
            "not_run",
            [],
        )


def test_summary_falls_back_to_the_doc_when_the_scan_summary_has_none(client, session_factory):
    sid = done_scan(session_factory, summary=None)
    summary = client.get(f"/api/scans/{sid}/routes").json()["summary"]
    assert (summary["status"], summary["reason"], summary["total"], summary["apps"]) == (
        "partial",
        "framework_unsupported",
        3,
        1,
    )


def test_route_items_flatten_the_flags(client, session_factory):
    item = client.get(f"/api/scans/{done_scan(session_factory)}/routes").json()["items"][0]
    assert (item["id"], item["mutating"], item["classes"], item["login_handler"]) == (
        "rt_000000000001",
        True,
        ["login"],
        False,
    )
    assert item["auth"] == {"state": "none", "evidence": []} and item["findings"] == []
    assert "flags" not in item and "finding_rules" not in item


def test_filters_paging_and_validation(client, session_factory):
    sid = done_scan(session_factory)

    def get(**q):
        return client.get(f"/api/scans/{sid}/routes", params=q)

    assert [i["path"] for i in get(flag="unauthenticated").json()["items"]] == ["/login", "/cart"]
    assert [i["path"] for i in get(flag="no_rate_limit").json()["items"]] == ["/login"]
    assert [i["path"] for i in get(flag="admin").json()["items"]] == ["/admin/x"]
    assert [i["path"] for i in get(q="CART").json()["items"]] == ["/cart"]
    page = get(offset=1, limit=1).json()
    assert page["total"] == 3 and [i["path"] for i in page["items"]] == ["/admin/x"]
    assert get(limit=501).status_code == 422 and get(flag="nope").status_code == 422
    assert get(app="bad").status_code == 422 and get(framework="rails").status_code == 422


def test_more_filters(client, session_factory):
    sid = done_scan(session_factory)

    def paths(**q):
        return [i["path"] for i in client.get(f"/api/scans/{sid}/routes", params=q).json()["items"]]

    assert paths(flag="sensitive") == ["/login", "/admin/x"]
    assert paths(flag="mutating") == ["/login", "/cart"]
    assert paths(flag="debug") == [] and paths(flag="unknown") == []
    assert paths(framework="flask") == ["/login", "/admin/x", "/cart"]
    assert paths(framework="express") == []
    assert paths(app="ap_00000001", flag="unauthenticated", q="log") == ["/login"]
    assert paths(app="ap_0000000f") == []
    assert paths(q="APP.PY") == ["/login", "/admin/x", "/cart"]  # file
    assert client.get(f"/api/scans/{sid}/routes", params={"flag": "mutating"}).json()["total"] == 2


def test_findings_link_through_route_ids_including_merged_rows(client, session_factory):
    sid = done_scan(session_factory)
    seed_finding(
        session_factory,
        sid,
        fingerprint="a",
        source_tool="analyzer",
        rule_id="vibescan.rate_limit.login_unlimited",
        category="rate_limit",
        evidence={"route_ids": ["rt_000000000001"]},
    )
    seed_finding(
        session_factory,
        sid,
        fingerprint="b",
        source_tool="bandit",
        rule_id="B104",
        severity="medium",
        category="exposure",
        evidence={"tools": ["analyzer", "bandit"], "route_ids": ["rt_000000000003"]},
    )
    body = client.get(f"/api/scans/{sid}/routes", params={"flag": "has_findings"}).json()
    assert {i["path"]: [f["rule_id"] for f in i["findings"]] for i in body["items"]} == {
        "/login": ["vibescan.rate_limit.login_unlimited"],
        "/cart": ["B104"],
    }


def test_route_findings_are_capped_ordered_and_carry_current_status(client, session_factory):
    sid = done_scan(session_factory)
    other = done_scan(session_factory)
    ids = [
        seed_finding(
            session_factory,
            sid,
            fingerprint=f"f{n}",
            source_tool="analyzer",
            rule_id=f"vibescan.exposure.r{n}",
            category="exposure",
            severity="low" if n % 2 else "critical",
            status="fixed" if n == 0 else "open",
            evidence={"route_ids": ["rt_000000000002"]},
        )
        for n in range(12)
    ]
    seed_finding(  # another scan's row never links here
        session_factory,
        other,
        fingerprint="x",
        source_tool="analyzer",
        rule_id="vibescan.exposure.other",
        evidence={"route_ids": ["rt_000000000002"]},
    )
    seed_finding(  # a plain scanner row without route ids is not linked
        session_factory, sid, fingerprint="plain", evidence={"tool": "bandit"}
    )
    body = client.get(f"/api/scans/{sid}/routes", params={"flag": "has_findings"}).json()
    assert [i["path"] for i in body["items"]] == ["/admin/x"]
    found = body["items"][0]["findings"]
    critical = [i for n, i in enumerate(ids) if n % 2 == 0]
    low = [i for n, i in enumerate(ids) if n % 2]
    assert [f["id"] for f in found] == (critical + low)[:10]
    assert found[0] == {
        "id": ids[0],
        "rule_id": "vibescan.exposure.r0",
        "title": "SQL",
        "severity": "critical",
        "status": "fixed",
    }


def test_malformed_route_ids_are_ignored(client, session_factory):
    sid = done_scan(session_factory)
    for n, evidence in enumerate(({"route_ids": "rt_000000000001"}, {"route_ids": [1, None]})):
        seed_finding(
            session_factory, sid, fingerprint=f"m{n}", source_tool="analyzer", evidence=evidence
        )
    body = client.get(f"/api/scans/{sid}/routes", params={"flag": "has_findings"}).json()
    assert body["items"] == []


def test_scan_out_carries_the_routes_summary(client, session_factory):
    sid = done_scan(session_factory)
    assert client.get(f"/api/scans/{sid}").json()["routes"]["total"] == 3
    assert client.get(f"/api/scans/{seed_scan(session_factory, None)}").json()["routes"] is None


def test_scan_list_carries_the_routes_summary(client, session_factory):
    sid = done_scan(session_factory)
    items = {i["id"]: i for i in client.get("/api/scans").json()["items"]}
    assert items[sid]["routes"] == {
        "status": "partial",
        "reason": "framework_unsupported",
        "total": 3,
        "apps": 1,
        "by_framework": {},
        "auth": {},
        "unprotected_mutating": 0,
        "sensitive_unlimited": 0,
        "unsupported": [],
        "truncated": False,
    }


def _set_diagnostics(sf, sid, *, diagnostics=None, scanner=None):
    with sf() as s:
        row = s.get(Scan, sid)
        if diagnostics is not None:
            row.diagnostics_json = json.dumps(diagnostics)
        if scanner is not None:
            row.summary_json = json.dumps({**json.loads(row.summary_json), "scanner": scanner})
        s.commit()


def test_diagnostics_carry_the_analyzer_block_when_stored(client, session_factory):
    stored = done_scan(session_factory)
    _set_diagnostics(session_factory, stored, diagnostics={"analyzer": ANALYZER_DIAG})
    body = client.get(f"/api/scans/{stored}/diagnostics").json()
    assert body["scanner"]["analyzer"]["routes_total"] == 3 and "analyzer" not in body["extra"]
    from_summary = done_scan(session_factory)
    _set_diagnostics(session_factory, from_summary, scanner={"analyzer": ANALYZER_DIAG})
    body = client.get(f"/api/scans/{from_summary}/diagnostics").json()
    assert body["scanner"]["analyzer"]["status"] == "partial"
    old = seed_scan(session_factory, None)
    assert set(client.get(f"/api/scans/{old}/diagnostics").json()["scanner"]) == {
        "bandit",
        "semgrep",
    }
    malformed = done_scan(session_factory)
    _set_diagnostics(session_factory, malformed, diagnostics={"analyzer": {"ran": True}})
    response = client.get(f"/api/scans/{malformed}/diagnostics")
    assert response.status_code == 200 and "analyzer" not in response.json()["scanner"]
