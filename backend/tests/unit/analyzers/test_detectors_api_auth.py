from app.analyzers.detectors import DetectorInput
from app.analyzers.detectors.api_auth import run
from app.analyzers.model import State
from tests.unit.analyzers.factories import app, ev, route

# api_auth reads only apps and routes; B05's Corpus / Edge are not on feat/m3-lane yet (same
# wave), so the corpus and edge slots of DetectorInput are left empty here.
CORPUS = None
EDGE = None


def detector_input(apps, routes):
    return DetectorInput(apps, routes, [], [], CORPUS, EDGE)


def found(routes, a=None):
    a = a or app(routes=len(routes))
    return sorted(
        (f.rule_id.split(".")[-1], f.line_start, f.severity, f.confidence, f.slots.get("suffix"))
        for f in run(detector_input([a], routes))
    )


def r(i, **kw):
    return route(id=f"r{i}", line=10 * i, handler_line=10 * i + 1, **kw)


HEURISTIC = r(
    9,
    path="/me",
    methods=["GET"],
    classes=["data"],
    mutating=False,
    auth=State("heuristic", [ev(strength="heuristic")]),
)


def test_per_route_rules_precedence_and_exempt_classes():
    rs = [
        r(1, path="/admin/users", classes=["admin", "data"], methods=["DELETE"]),
        r(2, path="/cart/restore", classes=[]),
        r(3, path="/orders/:id", classes=["data"], methods=["GET"], mutating=False),
        r(4, path="/debug/seed/", classes=["debug"], methods=["*"], mutating=False),
        r(5, path="/login"),
        r(6, path="/health", classes=["public"], methods=["POST"]),
        HEURISTIC,
    ]
    assert found(rs) == [
        ("admin_route_unauthenticated", 10, "high", "medium", None),
        ("mutating_route_unauthenticated", 20, "high", "medium", None),
        ("sensitive_get_unauthenticated", 30, "medium", "medium", None),
        ("sensitive_get_unauthenticated", 40, "medium", "medium", None),
    ]


def test_explicit_elsewhere_raises_confidence_and_silent_states():
    explicit = r(8, path="/x", auth=State("explicit", [ev()]))
    assert found([r(2, path="/cart/restore", classes=[]), explicit]) == [
        ("mutating_route_unauthenticated", 20, "high", "high", None)
    ]
    quiet = [
        r(i, path=f"/p{i}", classes=[], auth=State(s, []))
        for i, s in enumerate(("unknown", "global"), 1)
    ]
    assert found(quiet) == []


def test_collapse_threshold_two_versus_three():
    two = [r(1, path="/a", classes=[]), r(2, path="/b", classes=[])]
    assert [x[0] for x in found(two)] == ["mutating_route_unauthenticated"] * 2
    three = two + [r(3, path="/orders", classes=["data"], methods=["GET"], mutating=False)]
    out = run(
        detector_input(
            [app(routes=3, framework="fastapi", entry_file="main.py", entry_line=19)], three
        )
    )
    (f,) = out
    assert (f.rule_id, f.file, f.line_start, f.line_end, f.severity, f.confidence) == (
        "vibescan.api_auth.no_auth_layer",
        "main.py",
        19,
        19,
        "high",
        "high",
    )
    assert f.slots == {"fw": "FastAPI", "n": "3", "m": "2"} and sorted(f.route_ids) == [
        "r1",
        "r2",
        "r3",
    ]
    assert f.details["routes_total"] == 3 and len(f.details["unprotected"]) == 3
    with_unknown = three + [r(4, path="/z", classes=[], auth=State("unknown", []))]
    assert run(detector_input([app(routes=4)], with_unknown))[0].confidence == "medium"


def test_edge_auth_downgrades_and_webhooks():
    assert found([r(2, path="/cart/restore", classes=[], auth=State("edge", []))]) == [
        ("mutating_route_unauthenticated", 20, "high", "low", "edge_auth")
    ]
    hook = r(5, path="/webhooks/stripe", classes=["webhook"])
    signed = r(6, path="/webhooks/github", classes=["webhook"], markers={"webhook_signature"})
    assert found([hook, signed]) == [("webhook_unverified", 50, "medium", "medium", None)]


def test_collapse_details_edge_apps_and_test_code():
    edge = State("edge", [])
    many = [r(i, path=f"/items/{i}", classes=["data"], auth=edge) for i in range(1, 61)]
    (f,) = run(detector_input([app(routes=60)], many))
    assert (f.confidence, f.slots["suffix"], len(f.route_ids)) == ("low", "edge_auth", 60)
    assert len(f.details["unprotected"]) == 50 and f.details["by_class"] == {"data": 60}
    assert f.details["unprotected"][0] == {
        "method": "POST",
        "path": "/items/1",
        "file": "app.py",
        "line": 10,
    }
    mixed = many[:2] + [r(70, path="/open", classes=[])]
    (g,) = run(detector_input([app(routes=3)], mixed))
    assert (g.confidence, "suffix" in g.slots) == ("high", False)
    in_tests = r(2, path="/cart/restore", classes=[], test_code=True, confidence="low")
    assert found([in_tests]) == [("mutating_route_unauthenticated", 20, "high", "low", None)]
    orphans = [r(i, path=f"/o{i}", classes=[], app_id="ap_elsewhere") for i in range(1, 4)]
    assert [x[0] for x in found(orphans)] == ["mutating_route_unauthenticated"] * 3
