import pytest

from app.config import get_settings
from app.findings.categories import Category as C
from app.findings.semgrep_map import (
    OVERRIDES_FILE,
    Overrides,
    category_for_semgrep,
    drop_reason,
    load_overrides,
    parse_cwes,
)

SEC = {"category": "security"}


@pytest.mark.parametrize(
    "rule_id,meta,expected",
    [
        (
            "javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret",
            SEC,
            (C.jwt, "prefix"),
        ),
        ("go.jwt-go.security.jwt.jwt-none-alg", SEC, (C.jwt, "prefix")),
        ("problem-based-packs.insecure-transport.js-node.bypass-tls", SEC, (C.protocols, "prefix")),
        ("generic.secrets.security.detected-aws-key.detected-aws-key", SEC, (C.exposure, "prefix")),
        (
            "javascript.express.security.audit.express-cookie-settings.express-cookie-session-no-secure",
            SEC,
            (C.session, "prefix"),
        ),
        ("python.flask.security.audit.debug-enabled.debug-enabled", SEC, (C.exposure, "prefix")),
        ("dockerfile.security.missing-user.missing-user", SEC, (C.exposure, "prefix")),
        (
            "python.lang.security.audit.eval-detected.eval-detected",
            {**SEC, "cwe": "CWE-95: Eval"},
            (C.injection, "cwe"),
        ),
        (
            "ajinabraham.njsscan.deserialization.node_deserialize",
            {"cwe": ["cwe-502: Deserialization"]},
            (C.payload_svg, "cwe"),
        ),
        (
            "python.x.tainted-sql-string",
            {**SEC, "cwe": ["CWE-704: Incorrect Type Conversion"]},
            (C.injection, "keyword"),
        ),
        (
            "javascript.browser.security.insecure-document-method.insecure-innerhtml",
            SEC,
            (C.xss_csrf_ssrf, "keyword"),
        ),
        ("javascript.lang.security.audit.detect-redos.detect-redos", SEC, (C.dos, "keyword")),
        ("solidity.security.compound-borrowfresh-reentrancy", SEC, (C.uncategorised, "none")),
    ],
)
def test_mapping_steps(rule_id, meta, expected):
    assert category_for_semgrep(rule_id, meta) == expected


def test_mapping_order_override_then_vibescan_then_prefix():
    rid = "javascript.jsonwebtoken.security.audit.jwt-exposed-data"
    ov = Overrides({rid: C.exposure}, {"javascript.jsonwebtoken.": C.api_auth})
    assert category_for_semgrep(rid, SEC, ov) == (C.exposure, "override")
    assert category_for_semgrep(rid + "-2", SEC, ov) == (C.api_auth, "override")
    assert category_for_semgrep(rid, {**SEC, "vibescan": {"category": "dos"}}) == (
        C.dos,
        "vibescan",
    )


def test_longest_override_prefix_wins():
    ov = Overrides({}, {"c.": C.exposure, "c.lang.security.": C.injection})
    assert category_for_semgrep("c.lang.security.insecure-use-gets-fn", SEC, ov) == (
        C.injection,
        "override",
    )


def test_parse_cwes_accepts_lists_strings_and_lowercase():
    assert parse_cwes(["CWE-89: SQLi", "cwe-704"]) == [89, 704]
    assert parse_cwes("CWE-95: Eval") == [95] and parse_cwes(None) == [] and parse_cwes(7) == []


def test_drop_reasons():
    assert drop_reason("python.x.y", {"category": "performance"}) == "non_security"
    assert drop_reason("ajinabraham.njsscan.good.good_helmet_xss", {}) == "positive_marker"
    assert drop_reason("python.x.y", SEC) is None and drop_reason("python.x.y", {}) is None


def test_the_committed_override_file_is_ids_and_categories_only():
    path = get_settings().rules_dir / OVERRIDES_FILE
    ov = load_overrides(path)
    assert all(isinstance(v, C) for v in [*ov.exact.values(), *ov.prefixes.values()])
    text = path.read_text(encoding="utf-8")
    for forbidden in ("pattern", "message:", "languages:"):
        assert forbidden not in text


def test_an_unknown_override_category_is_rejected(tmp_path):
    bad = tmp_path / OVERRIDES_FILE
    bad.write_text("overrides:\n  a.b: nonsense\nprefixes: {}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unknown category 'nonsense' for 'a.b'"):
        load_overrides(bad)
