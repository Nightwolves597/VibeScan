import pytest
from sqlalchemy import func, select

from app.db.models import Project, Scan, Upload
from app.ids import new_id
from tests.seed import seed_project


def _upload(sf, display_name: str) -> str:
    uid = new_id()
    with sf() as s:
        s.add(
            Upload(
                id=uid,
                display_name=display_name,
                size_bytes=10,
                sha256="0" * 64,
                kind="zip",
                status="accepted",
                reject_reason=None,
                entry_count=1,
                declared_bytes=1,
                skipped_json="[]",
                stored_path="/nonexistent/x.zip",
            )
        )
        s.commit()
    return uid


def _scan_project(client, sf, display_name: str, **extra) -> tuple[str, str]:
    r = client.post(
        "/api/scans", json={"upload_id": _upload(sf, display_name), "mode": "full", **extra}
    )
    assert r.status_code == 202, r.text
    body = client.get(f"/api/scans/{r.json()['scan_id']}").json()
    return body["project_id"], body["project_name"]


def test_given_project_id_attaches_the_scan(client, session_factory):
    pid = seed_project(session_factory, "Shop")
    assert _scan_project(client, session_factory, "whatever.zip", project_id=pid) == (pid, "Shop")


def test_unknown_project_id_is_404_and_writes_no_scan(client, session_factory):
    uid = _upload(session_factory, "a.zip")
    r = client.post("/api/scans", json={"upload_id": uid, "mode": "full", "project_id": "nope"})
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    assert r.json()["error"]["message"] == "No project nope"
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Scan)) == 0


def test_alias_match_wins_over_name_match(client, session_factory):
    sf = session_factory
    aliased = seed_project(sf, "flask-vibe")
    client.patch(f"/api/projects/{aliased}", json={"name": "alpha"})  # alias "flask-vibe"
    named = seed_project(sf, "Flask-Vibe")  # a second project now owns the plain name
    assert _scan_project(client, sf, "FLASK-VIBE.zip")[0] == aliased != named


def test_name_match_ignores_case_and_the_archive_extension(client, session_factory):
    pid = seed_project(session_factory, "Flask-Vibe")
    assert _scan_project(client, session_factory, "flask-vibe.tar.gz")[0] == pid


def test_no_match_creates_a_project_named_by_the_display_name(client, session_factory):
    first = _scan_project(client, session_factory, "My Shop (1).ZIP")
    assert first[1] == "My Shop"
    assert _scan_project(client, session_factory, "my shop.zip")[0] == first[0]
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Project)) == 1


def test_browser_duplicate_names_join_the_same_project(client, session_factory):
    pid, name = _scan_project(client, session_factory, "flask-vibe.zip")
    assert name == "flask-vibe"
    assert _scan_project(client, session_factory, "flask-vibe (1).zip")[0] == pid
    assert _scan_project(client, session_factory, "Flask-Vibe - Copy.zip")[0] == pid


def test_upload_with_a_renamed_projects_old_name_joins_it(client, session_factory):
    pid, _ = _scan_project(client, session_factory, "flask-vibe.zip")
    client.patch(f"/api/projects/{pid}", json={"name": "Shop backend"})
    assert _scan_project(client, session_factory, "flask-vibe.zip") == (pid, "Shop backend")


def test_non_ascii_names_differing_in_case_join_one_project(client, session_factory):
    pid = seed_project(session_factory, "Ümer-App")
    assert _scan_project(client, session_factory, "ümer-app.ZIP")[0] == pid


def test_list_carries_project_fields(client, session_factory):
    pid, name = _scan_project(client, session_factory, "list.zip")
    item = client.get("/api/scans").json()["items"][0]
    assert (item["project_id"], item["project_name"]) == (pid, name)


def test_project_detail_scans_carry_the_project_name(client, session_factory):
    pid, name = _scan_project(client, session_factory, "detail.zip")
    scans = client.get(f"/api/projects/{pid}").json()["scans"]
    assert [(x["project_id"], x["project_name"]) for x in scans] == [(pid, name)]


@pytest.mark.parametrize(
    "name",
    ["Shop - Copy (2).zip", "backup.zip.zip", "Proj (2) (1).zip", "app.tar.zip"],
)
def test_uploading_a_non_idempotent_name_twice_joins_one_project(client, session_factory, name):
    first = _scan_project(client, session_factory, name)
    second = _scan_project(client, session_factory, name)
    assert first == second
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Project)) == 1


def test_upload_matching_a_renamed_project_name_joins_it(client, session_factory):
    pid = seed_project(session_factory, "Shop (1)")  # e.g. renamed by hand
    assert _scan_project(client, session_factory, "Shop (1) (1).zip")[0] == pid
    assert _scan_project(client, session_factory, "Shop (1) (1).zip")[0] == pid


def test_residual_name_clash_is_a_409_not_a_500(client, session_factory, monkeypatch):
    seed_project(session_factory, "Shop")
    monkeypatch.setattr("app.projects.store.find_project_for_name", lambda s, name: None)
    uid = _upload(session_factory, "Shop.zip")
    r = client.post("/api/scans", json={"upload_id": uid, "mode": "full"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Project)) == 1
        assert s.scalar(select(func.count()).select_from(Scan)) == 0
