# ruff: noqa: F811  (pytest fixtures imported from test_run_scan are redefined as parameters)
"""Rescans through the analyzer (M3 spec §8.2, R50): a fixed route resolves and triage carries,
the no-auth-layer fingerprint is stable, an unparsable route file keeps its findings open, and a
config file read to completion resolves its fixed findings while an unparsable one keeps them."""

from sqlalchemy import select

from app.db.models import Finding
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from tests.helpers import make_zip
from tests.seed import seed_project
from tests.unit.test_run_scan import _seed, sf, tmp_data_dir  # noqa: F401

OPEN = (
    b"from flask import Flask, request\napp = Flask(__name__)\n\n@app.post('/login')\ndef login():\n"
    b"    return verify_password(request.form['password'])\n\n@app.post('/cart')\ndef cart():\n"
    b"    return ''\n"
)
LIMITED = (
    OPEN.replace(
        b"from flask import Flask, request\n",
        b"from flask import Flask, request\nfrom flask_limiter import Limiter\n",
    )
    .replace(b"app = Flask(__name__)\n", b"app = Flask(__name__)\nlimiter = Limiter(app=app)\n")
    .replace(b"@app.post('/login')\n", b"@app.post('/login')\n@limiter.limit('5 per minute')\n")
)
BROKEN = OPEN.replace(b"def cart():", b"def cart(:")


def scan(sf, settings, tmp_path, pid, body, n, extra=None):
    files = {"app.py": body, **(extra or {})}
    sid = _seed(sf, make_zip(tmp_path, files, name=f"s{n}.zip"), project_id=pid)
    run_scan(sid, sf, settings, CancelToken())
    with sf() as s:
        return {
            r.rule_id: r
            for r in s.scalars(
                select(Finding).where(Finding.scan_id == sid, Finding.source_tool == "analyzer")
            )
        }


MFA_OFF = "vibescan.mfa.disabled_by_config"
FLAGS = "config/feature-flags.json"


def test_a_fixed_login_resolves_and_triage_carries(sf, settings, tmp_path):
    pid = seed_project(sf, "shop")
    first = scan(sf, settings, tmp_path, pid, OPEN, 1)
    cart = first["vibescan.api_auth.mutating_route_unauthenticated"]
    with sf() as s:
        s.get(Finding, cart.id).status = "dismissed"
        s.commit()
    second = scan(sf, settings, tmp_path, pid, LIMITED, 2)
    assert "vibescan.rate_limit.login_unlimited" not in second
    assert second["vibescan.api_auth.mutating_route_unauthenticated"].status == "dismissed"
    with sf() as s:
        assert (
            s.get(Finding, first["vibescan.rate_limit.login_unlimited"].id).resolved_at is not None
        )


def test_a_fourth_unprotected_route_keeps_the_no_auth_layer_fingerprint(sf, settings, tmp_path):
    three = b"from fastapi import FastAPI\napp = FastAPI()\n" + b"".join(
        f"@app.post('/r{i}')\ndef r{i}():\n    pass\n".encode() for i in range(3)
    )
    four = three + b"@app.post('/r3')\ndef r3():\n    pass\n"
    pid = seed_project(sf, "svc")
    a = scan(sf, settings, tmp_path, pid, three, 1)["vibescan.api_auth.no_auth_layer"]
    b = scan(sf, settings, tmp_path, pid, four, 2)["vibescan.api_auth.no_auth_layer"]
    assert a.fingerprint == b.fingerprint and a.line_start == b.line_start == 2  # spec §8.2


def test_rescan_with_a_broken_route_file_keeps_its_findings_open(sf, settings, tmp_path):
    pid = seed_project(sf, "shop")
    first = scan(sf, settings, tmp_path, pid, OPEN, 1)
    scan(sf, settings, tmp_path, pid, BROKEN, 2)
    with sf() as s:
        assert all(s.get(Finding, f.id).resolved_at is None for f in first.values())


def test_fixing_mfa_required_in_a_json_config_resolves_its_finding(sf, settings, tmp_path):
    # I7: a JSON config that ``json.loads`` accepted is rechecked, so its fixed finding resolves.
    pid = seed_project(sf, "shop")
    first = scan(sf, settings, tmp_path, pid, OPEN, 1, {FLAGS: b'{\n  "mfaRequired": false\n}\n'})
    assert first[MFA_OFF].file == FLAGS
    second = scan(sf, settings, tmp_path, pid, OPEN, 2, {FLAGS: b'{\n  "mfaRequired": true\n}\n'})
    assert MFA_OFF not in second
    with sf() as s:
        assert s.get(Finding, first[MFA_OFF].id).resolved_at is not None


def test_fixing_mfa_required_in_a_dotenv_resolves_its_finding(sf, settings, tmp_path):
    pid = seed_project(sf, "shop")
    first = scan(sf, settings, tmp_path, pid, OPEN, 1, {".env": b"MFA_REQUIRED=false\n"})
    scan(sf, settings, tmp_path, pid, OPEN, 2, {".env": b"MFA_REQUIRED=true\n"})
    with sf() as s:
        assert s.get(Finding, first[MFA_OFF].id).resolved_at is not None


def test_a_config_file_turned_invalid_json_keeps_its_findings_open(sf, settings, tmp_path):
    pid = seed_project(sf, "shop")
    first = scan(sf, settings, tmp_path, pid, OPEN, 1, {FLAGS: b'{\n  "mfaRequired": false\n}\n'})
    second = scan(sf, settings, tmp_path, pid, OPEN, 2, {FLAGS: b'{\n  "mfaRequired": tru\n'})
    assert MFA_OFF not in second
    with sf() as s:
        assert s.get(Finding, first[MFA_OFF].id).resolved_at is None
