from datetime import timedelta

import pytest
from sqlalchemy import select

from app.db.models import ProjectAlias
from tests.seed import NOW, seed_finding, seed_project, seed_scan

PROJECT_KEYS = {
    "id",
    "name",
    "created_at",
    "scan_count",
    "latest_scan_id",
    "latest_status",
    "latest_grade",
    "grades",
    "first_grade",
    "last_scanned_at",
    "open_count",
}


def day(n: int):
    return NOW - timedelta(days=10 - n)


def test_list_shape_order_and_latest_fields(client, session_factory):
    sf = session_factory
    old = seed_project(sf, "old")
    for n, grade in ((1, "A"), (2, None), (3, "C")):
        seed_scan(sf, old, grade=grade, created_at=day(n))
    failed = seed_scan(sf, old, status="failed", grade=None, created_at=day(4))
    new = seed_project(sf, "new")
    latest = seed_scan(sf, new, grade="B", created_at=day(5))
    for i, status in enumerate(("open", "open", "confirmed", "fixed", "dismissed")):
        seed_finding(sf, latest, fingerprint=f"n{i}", status=status)
    empty = seed_project(sf, "empty")
    items = client.get("/api/projects").json()["items"]
    assert [i["id"] for i in items] == [new, old, empty]
    assert all(set(i) == PROJECT_KEYS for i in items)
    o = items[1]
    assert o["scan_count"] == 4 and o["latest_scan_id"] == failed
    assert o["latest_status"] == "failed" and o["latest_grade"] == "C"
    assert o["grades"] == ["A", None, "C"] and o["first_grade"] == "A"
    assert o["last_scanned_at"].endswith("Z") and o["created_at"].endswith("Z")
    assert items[0]["open_count"] == 3 and items[0]["latest_grade"] == "B"
    e = items[2]
    assert e["scan_count"] == 0 and e["latest_scan_id"] is None and e["grades"] == []
    assert e["last_scanned_at"] is None and e["open_count"] == 0 and e["first_grade"] is None


def test_grades_keep_the_last_eight_done_scans(client, session_factory):
    pid = seed_project(session_factory, "many")
    grades = ["F", "D", "C", "C", "B", "B", "A", "B", "A", "A"]
    for n, g in enumerate(grades):
        seed_scan(session_factory, pid, grade=g, created_at=day(0) + timedelta(hours=n))
    item = client.get(f"/api/projects/{pid}").json()
    assert item["grades"] == grades[-8:] and item["first_grade"] == "F"


def test_detail_lists_scans_newest_first(client, session_factory):
    pid = seed_project(session_factory, "p")
    a = seed_scan(session_factory, pid, created_at=day(1))
    b = seed_scan(session_factory, pid, status="running", grade=None, created_at=day(2))
    body = client.get(f"/api/projects/{pid}").json()
    assert set(body) == PROJECT_KEYS | {"scans"}
    assert [x["id"] for x in body["scans"]] == [b, a] and body["scans"][0]["events"] == []
    r = client.get("/api/projects/nope")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_rename_trims_and_returns_the_project(client, session_factory):
    pid = seed_project(session_factory, "flask-vibe")
    r = client.patch(f"/api/projects/{pid}", json={"name": "  Shop backend  "})
    assert r.status_code == 200 and r.json()["name"] == "Shop backend"


@pytest.mark.parametrize(
    "name",
    ["", "   ", "x" * 81, "🚀" * 81, "a\u202eb", "a\u200db", "tab\there", "c1\x85", None, 5],
)
def test_rename_rejects_bad_names_with_422(client, session_factory, name):
    pid = seed_project(session_factory, "keep")
    r = client.patch(f"/api/projects/{pid}", json={"name": name})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    assert client.get(f"/api/projects/{pid}").json()["name"] == "keep"


def test_rename_accepts_80_chars_and_own_case_change(client, session_factory):
    pid = seed_project(session_factory, "shop")
    assert client.patch(f"/api/projects/{pid}", json={"name": "SHOP"}).status_code == 200
    assert client.patch(f"/api/projects/{pid}", json={"name": "y" * 80}).status_code == 200
    astral = "🚀" * 80  # 80 code points
    assert client.patch(f"/api/projects/{pid}", json={"name": astral}).json()["name"] == astral


def test_rename_clash_is_409_case_insensitively(client, session_factory):
    seed_project(session_factory, "Shop")
    seed_project(session_factory, "Ümer")
    other = seed_project(session_factory, "x")
    for name in ("shop", "ümer"):
        r = client.patch(f"/api/projects/{other}", json={"name": name})
        assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"
    assert client.patch("/api/projects/nope", json={"name": "z"}).status_code == 404


def test_rename_records_the_old_name_as_alias(client, session_factory):
    pid = seed_project(session_factory, "Flask-Vibe")
    client.patch(f"/api/projects/{pid}", json={"name": "Shop backend"})
    with session_factory() as s:
        aliases = {a.alias_name: a.project_id for a in s.scalars(select(ProjectAlias))}
    assert aliases == {"flask-vibe": pid}


def test_merge_moves_scans_and_aliases_and_deletes_the_source(client, session_factory):
    sf = session_factory
    into = seed_project(sf, "alpha")
    seed_scan(sf, into, created_at=day(1))
    seed_scan(sf, into, created_at=day(2))
    src = seed_project(sf, "B-Name")
    seed_scan(sf, src, created_at=day(3))
    client.patch(f"/api/projects/{src}", json={"name": "beta"})  # alias "b-name" → src
    r = client.post(f"/api/projects/{into}/merge", json={"from": src})
    assert r.status_code == 200 and r.json()["id"] == into and r.json()["scan_count"] == 3
    assert client.get(f"/api/projects/{src}").status_code == 404
    with sf() as s:
        aliases = {a.alias_name: a.project_id for a in s.scalars(select(ProjectAlias))}
    assert aliases == {"b-name": into, "beta": into}


def test_merge_errors(client, session_factory):
    a = seed_project(session_factory, "a")
    b = seed_project(session_factory, "b")
    assert client.post("/api/projects/nope/merge", json={"from": b}).status_code == 404
    assert client.post(f"/api/projects/{a}/merge", json={"from": "nope"}).status_code == 404
    r = client.post(f"/api/projects/{a}/merge", json={"from": a})
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"
    assert client.post(f"/api/projects/{a}/merge", json={}).status_code == 422


def test_mutations_need_the_client_header(client, session_factory):
    a = seed_project(session_factory, "a")
    b = seed_project(session_factory, "b")
    no = {"X-VibeScan": "0"}
    r = client.patch(f"/api/projects/{a}", json={"name": "z"}, headers=no)
    assert r.status_code == 403 and r.json()["error"]["code"] == "missing_client_header"
    r = client.post(f"/api/projects/{a}/merge", json={"from": b}, headers=no)
    assert r.status_code == 403
    assert len(client.get("/api/projects").json()["items"]) == 2


def test_project_routes_come_before_the_api_fallback(client):
    r = client.get("/api/projects/unknown")
    assert r.status_code == 404 and "No API route" not in r.json()["error"]["message"]
