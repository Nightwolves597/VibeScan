import ast

import pytest

from app.analyzers.textutil import NOT_CONST, const_value


def node(src: str) -> ast.AST:
    return ast.parse(src, mode="eval").body


@pytest.mark.parametrize(
    "src,value",
    [
        ("60 * 60 * 24 * 365", 31_536_000),
        ("'a' + 'b'", "ab"),
        ("[1, 'x', None]", [1, "x", None]),
        ("{'debug': True, 'n': -3}", {"debug": True, "n": -3}),
        ("(1, 2)", [1, 2]),
        ("not False", True),
    ],
)
def test_literals_and_constant_arithmetic_fold(src, value):
    assert const_value(node(src)) == value


@pytest.mark.parametrize(
    "src",
    [
        "foo()",
        "x",
        "2 ** 10",
        "'a' * 1000000000",
        "[1] * 3",
        "100000000 * 100000000",
        "{x: 1}",
        "f'{a}'",
    ],
)
def test_names_calls_and_bombs_are_refused(src):
    assert const_value(node(src)) is NOT_CONST


def test_env_names_and_the_depth_cap():
    assert const_value(node("DAY * 30"), env={"DAY": 86_400}) == 2_592_000
    assert const_value(node("[" * 9 + "1" + "]" * 9)) is NOT_CONST
    assert const_value(node("[" * 8 + "1" + "]" * 8)) == [[[[[[[[1]]]]]]]]


def test_huge_literals_never_reach_arithmetic():
    assert const_value(node("10000000000000000 + 1")) is NOT_CONST
    assert const_value(node("1e400 - 1")) is NOT_CONST
    assert const_value(node("7 // 0")) is NOT_CONST
    assert const_value(node("10000000000000000")) == 10**16  # a bare literal is returned as is
