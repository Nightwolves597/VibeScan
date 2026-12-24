from app.ai import carry
from app.db.models import Finding
from app.findings import carry_forward


def _f(i, fp):
    return Finding(id=i, fingerprint=fp)


OLD, NEW = [_f(1, "a"), _f(2, "b")], [_f(10, "b"), _f(11, "c"), _f(12, "a")]


def test_fallback_matches_exact_fingerprints_when_m2_has_not_landed(monkeypatch):
    monkeypatch.delattr(carry_forward, "match_previous", raising=False)
    assert carry.previous_match_map(OLD, NEW) == {10: 2, 12: 1}


def test_m2_matcher_is_used_when_present(monkeypatch):
    seen = []

    def match_previous(previous_rows, new_rows):
        seen.append(([f.id for f in previous_rows], [f.id for f in new_rows]))
        return {11: 1}  # e.g. a line-insensitive match the exact fallback would miss

    monkeypatch.setattr(carry_forward, "match_previous", match_previous, raising=False)
    assert carry.previous_match_map(OLD, NEW) == {11: 1}
    assert seen == [([1, 2], [10, 11, 12])]


def _row(i, fp, file):
    return Finding(
        id=i,
        fingerprint=fp,
        source_tool="semgrep",
        rule_id="python.lang.security.audit.eval",
        file=file,
        line_start=3,
        line_end=3,
        context_json="[]",
        snippet="eval(user_input)",
        evidence_json="{}",
    )


def test_merged_head_uses_m2_match_previous_for_renames():
    # After the M2 + M4 merge the adapter finds M2's tiered matcher: a renamed file carries the
    # AI review (tier 3, rule + matched text), which the exact-fingerprint fallback misses.
    assert callable(getattr(carry_forward, "match_previous", None))
    old = [_row(1, "2:" + "a" * 32, "app/old_name.py")]
    new = [_row(7, "2:" + "b" * 32, "app/new_name.py")]
    assert carry.previous_match_map(old, new) == {7: 1}
    assert carry.previous_match_map(old, new) == carry_forward.match_previous(old, new)
