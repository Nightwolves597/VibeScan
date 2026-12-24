import hashlib

import pytest

from app.analyzers.model import (
    CLASSES,
    EVIDENCE_MAX,
    FRAMEWORK_LABELS,
    FRAMEWORKS,
    AnalyzerOutput,
    Manifest,
    RawFinding,
    State,
    app_id_for,
    assign_route_ids,
    cap_evidence,
    route_id_for,
)
from app.analyzers.textutil import LOW_CONFIDENCE_PATH
from app.findings import normalize
from tests.unit.analyzers.factories import app, ev, route, site


def test_ids_follow_the_spec_formula():
    assert app_id_for("flask", "apps/storefront-flask") == (
        "ap_" + hashlib.sha256(b"flask|apps/storefront-flask").hexdigest()[:8]
    )
    r = route(methods=["POST", "GET"])
    raw = b"flask|ap_00000000|/login|GET,POST|app.py|login"
    assert route_id_for(r) == "rt_" + hashlib.sha256(raw).hexdigest()[:12]


def test_collisions_get_suffixes_and_line_moves_keep_the_id():
    a, b, c = route(line=10), route(line=40), route(path="/other")
    assign_route_ids([a, b, c])
    assert b.id == a.id + ".1" and c.id != a.id and "." not in c.id


def test_output_json_never_carries_markers():
    r = route()
    r.markers.add("reads_password")
    assign_route_ids([r])
    doc = AnalyzerOutput(
        "ran", False, [], [r], [], {"auth": False, "limit": False, "files": []}, [], {}
    ).to_json()
    assert doc["version"] == 1 and "markers" not in doc["routes"][0]
    assert set(doc["routes"][0]["flags"]) == {"mutating", "classes", "login_handler", "test_code"}


def test_manifest_round_trips():
    data = {
        "version": 1,
        "src": "/w/src",
        "files": [{"rel": "a.py", "language": "python", "size": 3, "hints": ["flask"]}],
        "selected": None,
        "limits": {"soft_deadline_s": 120},
    }
    assert Manifest.from_json(data).to_json() == data


def test_low_confidence_path_matches_the_normaliser():
    assert LOW_CONFIDENCE_PATH.pattern == normalize.LOW_CONFIDENCE_PATH.pattern


def test_route_json_has_exactly_the_schema_keys():
    r = route(auth=State("explicit", [ev(), ev(), ev(file=None, line=None)]))
    assign_route_ids([r])
    doc = r.to_json()
    assert set(doc) == {
        "id",
        "app_id",
        "framework",
        "kind",
        "methods",
        "path",
        "path_status",
        "handler",
        "file",
        "line",
        "handler_line",
        "auth",
        "rate_limit",
        "csrf",
        "body",
        "body_limit",
        "flags",
        "confidence",
        "finding_rules",
    }
    assert doc["auth"] == {
        "state": "explicit",
        "evidence": [
            {
                "marker": "login_required",
                "scope": "route",
                "strength": "explicit",
                "file": "app.py",
                "line": 1,
            },
            {"marker": "login_required", "scope": "route", "strength": "explicit"},
        ],
    }
    assert doc["csrf"] == {"state": "unknown", "evidence": []}
    assert doc["id"].startswith("rt_") and len(doc["id"]) == 15


def test_cap_evidence_keeps_the_first_six_distinct():
    items = [ev(line=n) for n in (1, 1, 2, 3, 4, 5, 6, 7)]
    assert [e.line for e in cap_evidence(items)] == [1, 2, 3, 4, 5, 6]


def test_findings_and_apps_serialise_for_the_parent():
    f = RawFinding(
        "vibescan.rate_limit.login_unlimited",
        "high",
        "high",
        "app.py",
        4,
        5,
        {"route": "POST /login"},
        "limiter_unapplied",
        "flask",
        ["rt_000000000000"],
        {"class": "login"},
    )
    a = app(guards=[ev(scope="app")], idp=["Auth0"])
    doc = AnalyzerOutput(
        "partial",
        True,
        [a],
        [],
        [],
        {"auth": False, "limit": False, "files": []},
        [f],
        {"files_parsed": 1},
    ).to_json()
    assert list(doc) == [
        "version",
        "status",
        "truncated",
        "apps",
        "routes",
        "unsupported",
        "edge",
        "findings",
        "stats",
    ]
    assert doc["findings"][0] == {
        "rule_id": "vibescan.rate_limit.login_unlimited",
        "category": "rate_limit",
        "severity": "high",
        "confidence": "high",
        "cwe": None,
        "file": "app.py",
        "line_start": 4,
        "line_end": 5,
        "title": "",
        "remediation_key": "vibescan.rate_limit.login_unlimited:limiter_unapplied",
        "fw": "flask",
        "route_ids": ["rt_000000000000"],
        "slots": {"route": "POST /login"},
        "variant": "limiter_unapplied",
        "details": {"class": "login"},
    }
    assert (
        doc["apps"][0]["guards"][0]["scope"] == "app" and doc["apps"][0]["csrf_global"] == "unknown"
    )
    assert set(doc["apps"][0]) == {
        "id",
        "framework",
        "root",
        "entry_file",
        "entry_line",
        "routes",
        "guards",
        "limiters",
        "csrf_global",
        "mfa_markers",
        "idp",
        "has_dockerfile",
    }
    f2 = RawFinding(
        "vibescan.exposure.debug_mode", "high", "high", "app.py", 1, 1, {}, None, None, [], {}
    )
    assert f2.to_json()["remediation_key"] == "vibescan.exposure.debug_mode"
    assert site("debug", file="b.py", value=True).data == {"value": True}


def test_vocabularies_match_the_spec():
    assert FRAMEWORKS == tuple(FRAMEWORK_LABELS) and len(CLASSES) == 10 and EVIDENCE_MAX == 6


def test_manifest_refuses_an_unknown_version():
    with pytest.raises(ValueError):
        Manifest.from_json({"version": 2, "src": "/w", "files": [], "selected": None, "limits": {}})
