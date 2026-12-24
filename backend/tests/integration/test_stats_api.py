from tests.seed import seed_project, seed_scan


def test_overview_shape_on_an_empty_database(client):
    r = client.get("/api/stats/overview")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {
        "has_scans",
        "open_by_severity",
        "fixed_last_7_days",
        "top_rules",
        "projects",
    }
    assert set(body["open_by_severity"]) == {"critical", "high", "medium", "low", "info"}
    assert body["projects"] == {"count": 0, "best_grade": None, "worst_grade": None}


def test_overview_after_a_finished_scan(client, session_factory):
    seed_scan(session_factory, seed_project(session_factory, "p"), grade="C")
    body = client.get("/api/stats/overview").json()
    assert body["has_scans"] is True and body["projects"]["best_grade"] == "C"


def test_overview_is_read_only(client):
    r = client.post("/api/stats/overview", json={})
    assert r.status_code == 405 and r.json()["error"]["code"] == "method_not_allowed"
