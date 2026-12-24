from app.ai import grounding
from app.ai.schemas import ReviewFinding, TriageItem

LINES = [
    "def login(user, pw):",
    "    if pw == 'admin':",
    "        return True",
    "    return check(user, pw)",
]


def _item(**kw):
    base = dict(
        ref=1,
        verdict="likely_real",
        confidence="high",
        reason="ok",
        evidence_line=12,
        severity_change="keep",
        severity_reason="",
    )
    return TriageItem(**{**base, **kw})


def _extra(ls, le, snippet):
    return ReviewFinding(
        line_start=ls,
        line_end=le,
        snippet=snippet,
        category="api_auth",
        severity="medium",
        cwe="CWE-306",
        title="t",
        explanation="e",
        fix="f",
    )


def test_triage_grounding():
    kw = dict(window=(1, 28), windows=[(1, 28)], path="app/db.py", case_insensitive=False)
    assert grounding.ground_triage(_item(), **kw)
    assert not grounding.ground_triage(_item(evidence_line=40), **kw)
    assert not grounding.ground_triage(_item(reason="see line 99"), **kw)
    assert grounding.ground_triage(_item(reason="same as lines 12-13 in db.py"), **kw)
    assert not grounding.ground_triage(_item(reason="copied from helpers.py"), **kw)
    assert not grounding.ground_triage(_item(reason="in App/DB.py"), **kw)
    assert grounding.ground_triage(_item(reason="in App/DB.py"), **{**kw, "case_insensitive": True})


def test_extra_grounding():
    def g(e):
        return grounding.ground_extra(e, lines=LINES, first_line=10)

    assert g(_extra(11, 11, "if pw == 'admin':")) == grounding.GroundedExtra(
        11, 11, "if pw == 'admin':", "grounded"
    )
    assert g(_extra(11, 11, "if  pw ==   'admin':")).grounding == "grounded"
    assert g(_extra(13, 13, "if pw == 'admin':")) == grounding.GroundedExtra(
        11, 11, "if pw == 'admin':", "adjusted"
    )
    assert g(_extra(11, 11, "0011| if pw == 'admin':")).grounding == "grounded"
    assert g(_extra(11, 11, "os.system(cmd)")) is None
    assert g(_extra(12, 12, "return")) is None
    assert g(_extra(11, 50, "if pw == 'admin':")) is None
