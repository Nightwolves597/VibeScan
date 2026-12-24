import pytest

from app.analyzers.classify import (
    classes_for,
    is_login_call,
    is_mutating,
    is_test_code,
    segment_tokens,
)


@pytest.mark.parametrize(
    "path,methods,classes",
    [
        ("/login", ["POST"], ["login"]),
        ("/auth/sign-in", ["POST"], ["login"]),
        ("/oauth/token", ["POST"], ["login"]),
        ("/api/session", ["POST", "*"], ["login"]),
        ("/api/session", ["GET"], []),
        ("/auth", ["POST"], []),
        ("/catalog", ["GET"], []),
        ("/blog/login-tips", ["GET"], ["login"]),
        ("/password-reset", ["POST"], ["reset"]),
        ("/users/change-password", ["POST"], ["reset", "data"]),
        ("/verify-otp", ["POST"], ["otp"]),
        ("/2fa/verify", ["POST"], ["otp"]),
        ("/magic-link", ["POST"], ["otp"]),
        ("/signup", ["POST"], ["signup"]),
        ("/create-account", ["POST"], ["signup"]),
        ("/checkout", ["POST"], ["payment"]),
        ("/webhooks/payment", ["POST"], ["webhook"]),
        ("/payments/callback", ["POST"], []),
        ("/admin/export", ["GET"], ["admin"]),
        ("/__admin", ["GET"], ["admin"]),
        ("/management/users", ["GET"], ["admin", "data"]),
        ("/debug/seed/", ["*"], ["debug"]),
        ("/diagnostics/ping/", ["*"], ["debug"]),
        ("/docs", ["GET"], []),
        ("/swagger", ["GET"], []),
        ("/me", ["GET"], ["data"]),
        ("/orders/:order_id", ["DELETE"], ["data"]),
        ("/profile", ["GET"], []),
        ("/health", ["GET"], ["public"]),
        ("/logout/", ["*"], ["public"]),
        ("/admin/debug/users", ["GET"], ["admin", "debug", "data"]),
        ("/users/*rest", ["GET"], ["data"]),
    ],
)
def test_classes(path, methods, classes):
    assert classes_for(path, methods) == classes


def test_mutating():
    assert is_mutating(["POST"], [], False) and is_mutating(["*"], ["json"], False)
    assert is_mutating(["*"], [], True) and not is_mutating(["*"], ["query"], False)
    assert not is_mutating(["GET"], ["json"], False)


def test_login_calls_and_test_code():
    assert is_login_call("bcrypt.compare") and is_login_call("auth.verify_password")
    assert is_login_call("supabase.auth.signInWithPassword") and not is_login_call("verify")
    assert is_test_code("tests/test_storefront.py") and is_test_code("web/src/a.spec.ts")
    assert not is_test_code("apps/storefront-flask/app.py")


def test_segment_tokens_skip_params_catch_alls_and_the_unknown_prefix():
    assert segment_tokens("…/API/:id/Sign-In.json/*rest") == [
        ["api", "api"],
        ["sign-in.json", "sign", "in", "json"],
    ]
    assert segment_tokens("/__admin/") == [["__admin", "admin"]]


def test_multi_part_entries_match_whole_segments_only():
    assert classes_for("/auth/sign_in", ["POST"]) == ["login"]
    assert classes_for("/password/reset", ["POST"]) == ["reset"]
    assert classes_for("/my-create-account", ["POST"]) == ["data"]
    assert classes_for("/exports", ["GET"]) == ["data"]
    assert classes_for("/api/sessions", ["DELETE"]) == []
    assert classes_for("/webhooks/status", ["POST"]) == ["public", "webhook"]
    assert not is_login_call("reauthenticate") and is_login_call("authenticate")
