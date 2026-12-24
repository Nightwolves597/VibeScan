import pytest
from pydantic import ValidationError

from app.errors import ApiError
from app.jobs.kinds import AttestationRecord, CreateContext
from app.netpolicy import Decision
from app.network import gate, local
from app.network.gate import validate_payload
from app.network.local import Interface, LocalView
from tests.seed import seed_scan

ATT = {"owned": True, "text_version": "net-v1", "retyped": None, "confirmed_public": False}


def body(host=None, **att):
    target = {"mode": "this_machine"} if host is None else {"mode": "host", "host": host}
    retyped = att.pop("retyped", host)
    return {"kind": "network", "target": target, "attestation": {**ATT, "retyped": retyped, **att}}


@pytest.fixture
def ctx(session_factory, settings, resolver):
    resolver.update(
        {
            "nas.local": ["192.168.1.20"],
            "dual.test": ["::1", "127.0.0.1"],
            "mixed.test": ["10.0.0.5", "169.254.169.254"],
        }
    )
    return lambda **app: CreateContext(
        session_factory, settings, {"network_enabled": True, "network_allowlist": [], **app}
    )


@pytest.mark.parametrize(
    ("payload", "stored", "status", "code"),
    [
        (body("nas.local"), {"network_enabled": False}, 403, "network_disabled"),
        ({**body("nas.local"), "attestation": None}, {}, 422, "attestation_required"),
        (body("nas.local", text_version="net-v0"), {}, 409, "attestation_outdated"),
        ({**body("nas.local"), "project_id": "p1"}, {}, 422, "validation_error"),
        (body("http://nas.local"), {}, 422, "invalid_target"),
        (body("nas.local", retyped="nas.lan"), {}, 422, "target_mismatch"),
        (body("169.254.169.254"), {}, 403, "target_forbidden"),
        (body("www.github.com"), {}, 403, "third_party_target"),
        (body("MyApp.Vercel.App."), {}, 403, "hosted_platform"),
        (body("ghost.lan"), {}, 422, "target_unresolved"),
        (body("203.0.113.5"), {}, 403, "public_not_allowed"),
        (
            body("203.0.113.5"),
            {"network_allowlist": ["203.0.113.5"]},
            409,
            "public_confirmation_required",
        ),
    ],
)
async def test_refusals_in_check_order(ctx, payload, stored, status, code):
    with pytest.raises(Exception) as exc:
        await validate_payload(ctx(**stored), payload)
    err = exc.value
    got = (err.status, err.code) if isinstance(err, ApiError) else (422, "validation_error")
    assert got == (status, code)


async def test_hard_off_wins_over_everything(ctx, settings, monkeypatch):
    monkeypatch.setattr(settings, "network_off", True)
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), {"kind": "network"})
    assert (exc.value.code, exc.value.message) == (
        "network_disabled",
        "Network checks are turned off on this computer",
    )


async def test_public_confirmation_names_the_address_then_passes(ctx):
    app = {"network_allowlist": ["203.0.113.5"]}
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(**app), body("203.0.113.5"))
    assert exc.value.message == "203.0.113.5 is a public address (203.0.113.5)"
    plan = await validate_payload(ctx(**app), body("203.0.113.5", confirmed_public=True))
    assert plan.target["scope"] == "public" and plan.attestation.confirmed_public is True


async def test_host_target_json_attestation_and_resolve_row(ctx):
    plan = await validate_payload(ctx(), body("NAS.local."))
    t = plan.target
    assert {k: t[k] for k in ("mode", "label", "host", "target_key", "ip", "ips", "scope")} == {
        "mode": "host",
        "label": "nas.local",
        "host": "nas.local",
        "target_key": "nas.local",
        "ip": "192.168.1.20",
        "ips": ["192.168.1.20"],
        "scope": "private",
    }
    assert t["resolved_at"].endswith("Z") and plan.mode == "network"
    assert plan.categories == ["exposure", "protocols", "api_auth", "rate_limit", "dos"]
    assert plan.attestation == AttestationRecord("nas.local", True, False, "net-v1")
    assert [r.message.split(" (")[0] for r in plan.egress] == ["resolve nas.local → ok"]


async def test_dual_stack_name_pins_the_first_ipv4_and_never_touches_the_other(ctx, settings):
    from app.network.plan import build_plan

    plan = await validate_payload(ctx(), body("dual.test"))
    assert (plan.target["ip"], plan.target["ips"], plan.target["scope"]) == (
        "127.0.0.1",
        ["::1", "127.0.0.1"],
        "loopback",
    )
    net = build_plan("s1", plan.target, settings)
    assert (
        net.ips == ("127.0.0.1",)
        and {p.ip for p in net.ports} == {"127.0.0.1"}
        and net.host == "dual.test"
    )


async def test_one_bad_address_refuses_the_name(ctx):
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), body("mixed.test"))
    assert (exc.value.status, exc.value.code) == (403, "target_forbidden")


async def test_this_computer_needs_no_retype(ctx):
    plan = await validate_payload(ctx(), body())
    assert (plan.target["label"], plan.target["target_key"], plan.target["scope"]) == (
        "This computer",
        "this_machine",
        "loopback",
    )
    assert plan.attestation.retyped is None and plan.egress == ()


async def test_a_queued_check_of_the_same_target_conflicts(ctx, session_factory):
    seed_scan(
        session_factory,
        None,
        status="queued",
        kind="network",
        target={"label": "nas.local", "target_key": "nas.local"},
    )
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), body("nas.local"))
    assert (exc.value.status, exc.value.code) == (409, "conflict")


async def test_a_long_name_gets_a_120_character_label(ctx, resolver):
    name = ".".join(["a" * 60] * 4) + ".lan"
    resolver[name] = ["10.0.0.7"]
    plan = await validate_payload(ctx(), body(name))
    assert len(plan.target["label"]) == 120 and plan.target["label"].endswith("…")


# Beyond the brief: exact copy, the helpers, and the paths the table above does not reach.


async def test_an_unknown_body_member_is_a_pydantic_error(ctx):
    with pytest.raises(ValidationError):
        await validate_payload(ctx(), {**body("nas.local"), "project_id": "p1"})


@pytest.mark.parametrize(
    ("payload", "stored", "message", "hint"),
    [
        (
            body("nas.local"),
            {"network_enabled": False},
            "Network checks are turned off in Settings",
            "Turn on Allow network checks under Settings → Network checks",
        ),
        (
            body("nas.local", retyped="nas.lan"),
            {},
            "The two addresses differ",
            "Type the same address twice",
        ),
        (
            body("169.254.169.254"),
            {},
            "VibeScan never checks link-local or cloud metadata addresses",
            "Type the address of one device you own",
        ),
        (
            body("www.github.com"),
            {},
            "This address belongs to a large online service, not to you",
            "Check a device or server you run yourself",
        ),
        (
            body("myapp.vercel.app"),
            {},
            "Sites on this hosting platform run on the hosting company's machines; "
            "VibeScan only checks machines you run yourself",
            "Check the server you run yourself instead",
        ),
        (
            body("ghost.lan"),
            {},
            "This computer cannot find ghost.lan",
            "Check the name or use its IP address",
        ),
        (
            body("203.0.113.5"),
            {},
            "203.0.113.5 is on the internet and not on your list of allowed servers",
            "Add it under Settings → Network checks → Allowed servers",
        ),
        (
            body("203.0.113.5"),
            {"network_allowlist": ["203.0.113.5"]},
            "203.0.113.5 is a public address (203.0.113.5)",
            "Confirm that this server is yours",
        ),
    ],
)
async def test_refusal_copy(ctx, payload, stored, message, hint):
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(**stored), payload)
    assert (exc.value.message, exc.value.hint) == (message, hint)


async def test_hard_off_hint(ctx, settings, monkeypatch):
    monkeypatch.setattr(settings, "network_off", True)
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), body("nas.local"))
    assert (exc.value.status, exc.value.hint) == (
        403,
        "VIBESCAN_NETWORK_OFF is set; ask whoever set up this computer",
    )


@pytest.mark.parametrize("retyped", [None, "", "nas"])
async def test_a_host_target_must_be_retyped(ctx, retyped):
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), body("nas.local", retyped=retyped))
    assert exc.value.code == "target_mismatch"


async def test_the_retype_is_compared_after_the_same_normalisation(ctx):
    plan = await validate_payload(ctx(), body("nas.local", retyped=" NAS.Local. "))
    assert plan.target["target_key"] == "nas.local" and plan.attestation.retyped is True


@pytest.mark.parametrize(
    ("host", "ip", "scope"),
    [
        ("localhost", "127.0.0.1", "loopback"),
        ("api.localhost", "127.0.0.1", "loopback"),
        ("10.0.0.5", "10.0.0.5", "private"),
        ("[::1]", "::1", "loopback"),
    ],
)
async def test_ip_literals_and_localhost_names_resolve_nothing(ctx, resolver, host, ip, scope):
    resolver.clear()  # any lookup would fail
    plan = await validate_payload(ctx(), body(host))
    assert (plan.target["ip"], plan.target["ips"], plan.target["scope"]) == (ip, [ip], scope)
    assert plan.egress == ()


async def test_a_private_target_never_records_a_public_confirmation(ctx):
    plan = await validate_payload(ctx(), body("nas.local", confirmed_public=True))
    assert plan.attestation.confirmed_public is False


async def test_an_allow_listed_name_passes_by_name_or_by_its_address(ctx, resolver):
    resolver["shop.example"] = ["203.0.113.9"]
    for entry in ("shop.example", "203.0.113.9"):
        plan = await validate_payload(
            ctx(network_allowlist=[entry]), body("shop.example", confirmed_public=True)
        )
        assert (plan.target["ip"], plan.target["scope"], plan.target["host"]) == (
            "203.0.113.9",
            "public",
            "shop.example",
        )
        assert [r.message.split(" (")[0] for r in plan.egress] == ["resolve shop.example → ok"]


async def test_probes_and_custom_ports_are_stored(ctx):
    payload = {
        **body("nas.local"),
        "probes": {"tls": False, "rate_limit": True},
        "custom_ports": [40001, 8081],
    }
    plan = await validate_payload(ctx(), payload)
    assert plan.target["probes"] == {
        "banners": True,
        "http": True,
        "tls": False,
        "rate_limit": True,
    }
    assert plan.target["custom_ports"] == [40001, 8081]


async def test_this_computer_lists_its_lan_addresses(ctx, monkeypatch):
    view = LocalView((Interface("en0", "192.168.1.14"), Interface("en0", "fd00::14")), (), None)
    monkeypatch.setattr(local, "local_view", lambda settings: view)
    plan = await validate_payload(ctx(), body())
    t = plan.target
    assert t == {
        "mode": "this_machine",
        "label": "This computer",
        "host": None,
        "target_key": "this_machine",
        "ip": "127.0.0.1",
        "ips": ["127.0.0.1", "192.168.1.14", "fd00::14"],
        "scope": "loopback",
        "resolved_at": None,
        "probes": {"banners": True, "http": True, "tls": True, "rate_limit": False},
        "custom_ports": [],
    }
    assert plan.attestation == AttestationRecord("this_machine", None, False, "net-v1")


async def test_a_running_check_of_this_computer_conflicts_and_a_done_one_does_not(
    ctx, session_factory, monkeypatch
):
    monkeypatch.setattr(local, "local_view", lambda settings: LocalView((), (), None))
    seed_scan(
        session_factory,
        None,
        status="done",
        kind="network",
        target={"label": "This computer", "target_key": "this_machine"},
    )
    seed_scan(
        session_factory,
        None,
        status="queued",
        kind="network",
        target={"label": "nas.local", "target_key": "nas.local"},
    )
    await validate_payload(ctx(), body())
    seed_scan(
        session_factory,
        None,
        status="running",
        kind="network",
        target={"label": "This computer", "target_key": "this_machine"},
    )
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), body())
    assert (exc.value.message, exc.value.hint) == (
        "A check of This computer is already queued or running",
        "Wait for it to finish or stop it",
    )


@pytest.mark.parametrize(
    ("host", "resolves_to"),
    [
        ("127.1", "127.0.0.1"),
        ("0x7f000001", "127.0.0.1"),
        ("010.0.0.1", "8.0.0.1"),
        ("192.168.010.1", "192.168.8.1"),
        ("2852039166", "169.254.169.254"),
    ],
)
async def test_a_legacy_numeric_host_is_refused_before_any_lookup(ctx, resolver, host, resolves_to):
    # I3: with a matching table, 127.1 and 0x7f000001 used to pass as loopback targets keyed
    # "127.1"; libc would dial the octal/hex reading, not the text the user attested.
    resolver[host] = [resolves_to]
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), body(host))
    assert (exc.value.status, exc.value.code, exc.value.hint) == (
        422,
        "invalid_target",
        "Type the address as four numbers from 0 to 255, like 192.168.1.20",
    )


@pytest.mark.parametrize(("host", "retyped"), [("[nas.local]", "nas.local"), ("[127.0.0.1]", None)])
async def test_brackets_around_a_name_or_ipv4_are_refused(ctx, host, retyped):
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), body(host, retyped=retyped or host))
    assert (exc.value.code, exc.value.hint) == ("invalid_target", "Check the spelling")


async def test_a_bracketed_retype_of_a_name_does_not_match(ctx):
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), body("nas.local", retyped="[nas.local]"))
    assert exc.value.code == "target_mismatch"


def test_pin_prefers_the_first_ipv4_address():
    assert gate.pin(["::1", "10.0.0.2", "10.0.0.1"]) == "10.0.0.2"
    assert gate.pin(["fd00::2", "fd00::1"]) == "fd00::2"


def test_classify_addresses_takes_the_widest_scope_and_refuses_any_bad_address():
    assert gate.classify_addresses(["127.0.0.1", "::1"]) == "loopback"
    assert gate.classify_addresses(["127.0.0.1", "10.0.0.1"]) == "private"
    assert gate.classify_addresses(["10.0.0.1", "203.0.113.5", "::1"]) == "public"
    with pytest.raises(ApiError) as exc:
        gate.classify_addresses(["203.0.113.5", "8.8.8.8"])
    assert exc.value.code == "third_party_target"
    with pytest.raises(ApiError) as exc:
        gate.classify_addresses(["10.0.0.1", "not-an-address"])
    assert exc.value.code == "target_forbidden"


def test_allowlisted_matches_the_normalised_host_or_the_pinned_ip():
    app = {"network_allowlist": ["shop.example", "2001:db8::1"]}
    assert gate.allowlisted(app, "SHOP.example.", "203.0.113.9")
    assert gate.allowlisted(app, "other.example", "2001:db8:0::1")
    assert not gate.allowlisted(app, "other.example", "203.0.113.9")
    assert not gate.allowlisted({}, "shop.example", "203.0.113.9")
    assert not gate.allowlisted({"network_allowlist": "shop.example"}, "shop.example", "1.2.3.4")


def test_refusal_adds_the_hint_and_refuses_an_allowed_decision():
    err = gate.refusal(Decision(False, "invalid", False))
    assert (err.status, err.code, err.message, err.hint) == (
        422,
        "invalid_target",
        "Check the spelling",
        "Check the spelling",
    )
    with pytest.raises(ValueError):
        gate.refusal(Decision(True, "private", False))


def test_gate_constants():
    assert gate.NET_CATEGORIES == ["exposure", "protocols", "api_auth", "rate_limit", "dos"]
    assert (gate.LABEL_MAX, gate.THIS_MACHINE_KEY) == (120, "this_machine")
