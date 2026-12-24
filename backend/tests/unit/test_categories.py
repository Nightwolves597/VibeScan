from enum import StrEnum

from app.findings.categories import (
    BANDIT_CATEGORIES,
    CATEGORY_META,
    CWE_TO_CATEGORY,
    NO_SEMGREP_RULES,
    REAL_CATEGORIES,
    Category,
    detectors_for,
)

EXPECTED_ORDER = [
    "injection",
    "xss_csrf_ssrf",
    "payload_svg",
    "jwt",
    "session",
    "rate_limit",
    "dos",
    "exposure",
    "protocols",
    "mfa",
    "api_auth",
    "email_auth",
]


def test_category_is_a_str_enum_with_contract_members():
    assert issubclass(Category, StrEnum)
    assert {c.value for c in Category} == set(EXPECTED_ORDER) | {"meta", "uncategorised"}
    assert Category.injection == "injection" and Category("jwt") is Category.jwt


def test_real_categories_are_the_twelve_in_spec_order():
    assert [c.value for c in REAL_CATEGORIES] == EXPECTED_ORDER
    assert Category.meta not in REAL_CATEGORIES and Category.uncategorised not in REAL_CATEGORIES
    orders = [CATEGORY_META[c]["order"] for c in REAL_CATEGORIES]
    assert orders == sorted(orders) == list(range(1, 13))


def test_meta_has_label_owasp_description_order_for_every_member():
    assert set(CATEGORY_META) == set(Category)
    for category, meta in CATEGORY_META.items():
        assert set(meta) == {"label", "owasp", "description", "order"}, category
        assert meta["label"] and meta["description"], category
        assert isinstance(meta["order"], int)
    assert CATEGORY_META[Category.injection]["label"] == "Injection / SQL injection"
    assert CATEGORY_META[Category.injection]["owasp"] == "A03:2021"
    assert CATEGORY_META[Category.meta]["order"] > 12
    assert CATEGORY_META[Category.uncategorised]["order"] > 12


def test_bandit_and_no_semgrep_sets_match_contract():
    assert BANDIT_CATEGORIES == frozenset(
        {
            Category.injection,
            Category.xss_csrf_ssrf,  # Bandit B701-B704 (template autoescape / markupsafe)
            Category.payload_svg,
            Category.jwt,
            Category.session,
            Category.dos,
            Category.exposure,
            Category.protocols,
        }
    )
    assert NO_SEMGREP_RULES == frozenset({Category.rate_limit, Category.mfa, Category.email_auth})


def test_detectors_for_reflects_capabilities():
    assert detectors_for(Category.injection, bandit=True, semgrep=False) == ["bandit"]
    assert detectors_for(Category.injection, bandit=True, semgrep=True) == ["semgrep", "bandit"]
    assert detectors_for(Category.rate_limit, bandit=True, semgrep=True, analyzer=False) == []
    assert detectors_for(Category.api_auth, bandit=True, semgrep=False, analyzer=False) == []
    assert detectors_for(Category.api_auth, bandit=False, semgrep=True, analyzer=False) == [
        "semgrep"
    ]
    assert detectors_for(Category.email_auth, bandit=True, semgrep=True) == []


def test_m2_cwe_additions():
    C = Category
    added = {
        C.injection: (20, 74, 93, 96, 113, 117, 134, 470),
        C.payload_svg: (73, 706, 829, 913),
        C.protocols: (320, 322, 323, 325, 329, 780, 1204),
        C.exposure: (219, 250, 269, 276, 522, 538, 668, 778, 1104),
        C.xss_csrf_ssrf: (346, 1021, 1385),
        C.api_auth: (345, 841, 1220),
        C.session: (521,),
        C.dos: (362, 667),
    }
    for cat, cwes in added.items():
        assert all(CWE_TO_CATEGORY[c] is cat for c in cwes), cat
    assert 704 not in CWE_TO_CATEGORY


def test_detectors_for_lists_the_analyzer_last():
    assert detectors_for(Category.rate_limit, bandit=True, semgrep=True) == ["analyzer"]
    assert detectors_for(Category.exposure, bandit=True, semgrep=True) == [
        "semgrep",
        "bandit",
        "analyzer",
    ]
    assert detectors_for(Category.injection, bandit=True, semgrep=False) == ["bandit"]
    assert detectors_for(Category.mfa, bandit=True, semgrep=True, analyzer=False) == []
