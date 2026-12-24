# Fixture for `semgrep --test rules/custom`. Never imported or executed.
import ast


def bad(expr: str) -> object:
    # ruleid: vibescan-smoke-eval
    return eval(expr)


def good(expr: str) -> object:
    # ok: vibescan-smoke-eval
    return ast.literal_eval(expr)
