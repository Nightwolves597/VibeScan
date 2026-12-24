from tests.seed import seed_finding, seed_project, seed_scan


def test_by_status_reflects_a_patch_without_a_rescan(client, session_factory):
    sid = seed_scan(session_factory, seed_project(session_factory, "p"))
    a = seed_finding(session_factory, sid, fingerprint="a")
    seed_finding(session_factory, sid, fingerprint="b")
    client.patch(f"/api/findings/{a}", json={"status": "fixed"})
    expected = {
        "open": 1,
        "confirmed": 0,
        "fixed": 1,
        "false_positive": 0,
        "accepted_risk": 0,
        "dismissed": 0,
    }
    assert client.get(f"/api/scans/{sid}").json()["summary"]["by_status"] == expected
    assert client.get("/api/scans").json()["items"][0]["summary"]["by_status"] == expected


def test_scans_without_a_summary_stay_null(client, session_factory):
    sid = seed_scan(session_factory, None, status="running", grade=None)
    assert client.get(f"/api/scans/{sid}").json()["summary"] is None


def test_project_detail_scans_carry_live_by_status(client, session_factory):
    pid = seed_project(session_factory, "p")
    sid = seed_scan(session_factory, pid)
    a = seed_finding(session_factory, sid, fingerprint="a")
    client.patch(f"/api/findings/{a}", json={"status": "fixed"})
    detail = client.get(f"/api/projects/{pid}").json()
    by_status = detail["scans"][0]["summary"]["by_status"]
    assert by_status["open"] == 0 and by_status["fixed"] == 1
    assert by_status["open"] + by_status["confirmed"] == detail["open_count"] == 0
