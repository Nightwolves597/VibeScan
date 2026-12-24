from app.analyzers.detectors import (
    file_confidence,
    route_confidence,
    route_finding,
    route_span,
    step_down,
)
from tests.unit.analyzers.factories import route


def test_steps_and_spans():
    assert step_down("high") == "medium" and step_down("low", 2) == "low"
    assert route_confidence("high", route(test_code=True, confidence="low")) == "low"
    assert route_confidence("high", route(test_code=True)) == "medium"
    assert file_confidence("medium", "tests/test_a.py") == "low"
    assert route_span(route(line=10, handler_line=11)) == (10, 11)
    assert route_span(route(line=10, handler_line=40)) == (10, 10)


def test_route_finding_fills_slots_ids_and_span():
    r = route(id="rt_aaaaaaaaaaaa", methods=["POST"], path="/login")
    f = route_finding("vibescan.rate_limit.login_unlimited", r, severity="high", confidence="high")
    assert (f.slots["route"], f.slots["fw"], f.route_ids, f.line_start, f.line_end, f.category) == (
        "POST /login",
        "Flask",
        ["rt_aaaaaaaaaaaa"],
        10,
        11,
        "rate_limit",
    )
