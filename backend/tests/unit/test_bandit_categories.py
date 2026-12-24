import pytest

from app.findings.categories import (
    BANDIT_CATEGORIES,
    BANDIT_TEST_TO_CATEGORY,
    CWE_TO_CATEGORY,
    Category,
    b311_context_matches,
    category_for_bandit,
)
from app.scanners.bandit_runner import BANDIT_CATEGORY_TESTS


@pytest.mark.parametrize(
    "cwe,expected",
    [
        (89, Category.injection),
        (78, Category.injection),
        (1336, Category.injection),
        (79, Category.xss_csrf_ssrf),
        (352, Category.xss_csrf_ssrf),
        (918, Category.xss_csrf_ssrf),
        (22, Category.payload_svg),
        (502, Category.payload_svg),
        (611, Category.payload_svg),
        (321, Category.jwt),
        (347, Category.jwt),
        (330, Category.session),
        (614, Category.session),
        (1004, Category.session),
        (307, Category.rate_limit),
        (799, Category.rate_limit),
        (400, Category.dos),
        (1333, Category.dos),
        (200, Category.exposure),
        (798, Category.exposure),
        (532, Category.exposure),
        (295, Category.protocols),
        (327, Category.protocols),
        (916, Category.protocols),
        (308, Category.mfa),
        (287, Category.api_auth),
        (862, Category.api_auth),
        (639, Category.api_auth),
    ],
)
def test_cwe_table_spot_checks(cwe, expected):
    assert CWE_TO_CATEGORY[cwe] == expected


def test_cwe_table_is_exactly_the_spec_table():
    assert len(CWE_TO_CATEGORY) == 65 + 37  # M2 adds 37 CWEs (spec 6.2 step 3)
    assert 703 not in CWE_TO_CATEGORY  # Bandit's B101 CWE is deliberately unmapped
    assert set(CWE_TO_CATEGORY.values()) <= set(Category)
    assert Category.email_auth not in CWE_TO_CATEGORY.values()


def test_bandit_static_map_only_targets_bandit_categories():
    assert set(BANDIT_TEST_TO_CATEGORY.values()) <= BANDIT_CATEGORIES
    assert BANDIT_TEST_TO_CATEGORY["B608"] == Category.injection
    assert BANDIT_TEST_TO_CATEGORY["B602"] == Category.injection
    assert BANDIT_TEST_TO_CATEGORY["B301"] == Category.payload_svg
    assert BANDIT_TEST_TO_CATEGORY["B506"] == Category.payload_svg
    assert BANDIT_TEST_TO_CATEGORY["B311"] == Category.session
    assert BANDIT_TEST_TO_CATEGORY["B113"] == Category.dos
    assert BANDIT_TEST_TO_CATEGORY["B201"] == Category.exposure
    assert BANDIT_TEST_TO_CATEGORY["B104"] == Category.exposure
    assert BANDIT_TEST_TO_CATEGORY["B105"] == Category.exposure
    assert BANDIT_TEST_TO_CATEGORY["B501"] == Category.protocols
    assert BANDIT_TEST_TO_CATEGORY["B324"] == Category.protocols
    assert "B101" not in BANDIT_TEST_TO_CATEGORY


@pytest.mark.parametrize(
    "test_id,cwe,line,expected",
    [
        ("B608", 89, 'cur.execute(f"SELECT {x}")', Category.injection),
        ("B105", 259, 'JWT_SECRET = "secret123"', Category.jwt),
        ("B106", 259, 'jwt.encode(payload, "abc", algorithm="HS256")', Category.jwt),
        ("B107", 259, 'def login(token="x"):', Category.jwt),
        ("B105", 259, 'password = "hunter2"', Category.exposure),
        ("B311", 330, "token = str(random.random())", Category.session),
        ("B311", 330, "dice = random.randint(1, 6)", Category.session),
        ("B999", 287, "whatever", Category.api_auth),
        ("B999", 798, "whatever", Category.exposure),
        ("B999", None, "whatever", Category.uncategorised),
        ("B101", 703, "assert user.is_admin", Category.uncategorised),
        ("B404", 78, "import subprocess", Category.injection),
    ],
)
def test_category_for_bandit(test_id, cwe, line, expected):
    assert category_for_bandit(test_id, cwe, line) == expected


def test_b311_context():
    assert b311_context_matches("session_token = random.random()") is True
    assert b311_context_matches("otp = random.randint(0, 999999)") is True
    assert b311_context_matches("x = random.choice(colours)") is False


@pytest.mark.parametrize("test_id", ["B701", "B702", "B703", "B704"])
def test_template_xss_tests_map_to_xss_csrf_ssrf(test_id):
    assert BANDIT_TEST_TO_CATEGORY[test_id] == Category.xss_csrf_ssrf
    assert category_for_bandit(test_id, None, "") == Category.xss_csrf_ssrf
    assert test_id in BANDIT_CATEGORY_TESTS["xss_csrf_ssrf"]
