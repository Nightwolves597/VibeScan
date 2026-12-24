"""The TLS phase (`net_tls`): up to eight handshakes per port, certificate facts and a grade.

Each handshake of spec §7.2 is its own connection through `NetTransport.connect` (counted
against the `tls` cap), closed right after the handshake: nothing is sent inside the session.
Handshake 1 (`default`) proves the port speaks TLS and yields the leaf certificate; when it
fails the port is graded `?` and no other row runs. Handshake 2 (`verify`) decides `trusted`
(plan decision 10); rows 3-8 learn which versions and weak ciphers the server accepts.

A row the local TLS library cannot offer (OpenSSL 3 may refuse TLS 1.0/1.1 or the broken
ciphers outright) is `unavailable`, not `not_offered`, and costs no connection: the ClientHello
is built in memory first, and `local_tls()` says once per process what this machine can offer.
The grade gets a `?` suffix then, and the phase is `partial` / `tls_probe_limited`.

`grade` is deterministic (spec §7.4 plus plan decision 10) and a display summary only.
"""

from __future__ import annotations

import functools
import ipaddress
import logging
import ssl
import warnings
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import UTC, datetime

import certifi
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from app.netpolicy import EgressDenied
from app.network.observations import (
    CertFacts,
    NetScanPlan,
    PhaseResult,
    PortObs,
    Progress,
    ScanObs,
    TlsObs,
)
from app.network.transport import NetTransport, Stream

_log = logging.getLogger(__name__)

PHASE = "net_tls"
HANDSHAKE_TIMEOUT_S = 5.0
EXTRA_CA_PEM: bytes | None = None  # tests put the fake CA here; app code never sets it
MAX_SANS = 20

VERSION_ROWS = ("tls1_3", "tls1_2", "tls1_1", "tls1_0")
WEAK_ROWS = ("broken", "static_rsa")
LEGACY_ROWS = frozenset({"tls1_1", "tls1_0"})
LIMITED_ROWS = ("tls1_1", "tls1_0", "broken", "static_rsa")  # rows 5-8

# Verify errors that leave the chain itself trusted (plan decision 10): not yet valid (9),
# expired (10), hostname mismatch (62), IP address mismatch (64).
TRUSTED_VERIFY_CODES = frozenset({9, 10, 62, 64})
# The local library refused to build a ClientHello: nothing reached the server.
LOCAL_REFUSALS = frozenset(
    {"NO_PROTOCOLS_AVAILABLE", "UNSUPPORTED_PROTOCOL", "NO_CIPHERS_AVAILABLE", "NO_CIPHER_MATCH"}
)
# EgressDenied codes that end this phase early instead of the scan.
_STOP_REASONS = {"cap_reached": "cap_reached", "wall_exceeded": "time_limit"}

_CURVES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
_ALL_WEAK = "ALL:@SECLEVEL=0"
_BROKEN = "RC4:3DES:NULL:EXPORT:aNULL:eNULL:@SECLEVEL=0"
_STATIC_RSA = "kRSA:@SECLEVEL=0"


def _noop(_fraction: float) -> None:
    return None


# ---- contexts --------------------------------------------------------------------------------


def _client(
    *,
    ciphers: str | None = None,
    minimum: ssl.TLSVersion | None = None,
    maximum: ssl.TLSVersion | None = None,
) -> ssl.SSLContext:
    """A client context that verifies nothing (rows 1 and 3-8 observe, they do not judge)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # TLS 1.0 / 1.1 on purpose
        if minimum is not None:
            ctx.minimum_version = minimum
        if maximum is not None:
            ctx.maximum_version = maximum
    if ciphers is not None:
        ctx.set_ciphers(ciphers)
    return ctx


def _default() -> ssl.SSLContext:
    # Security level 0 so weak servers (an RSA-1024 key) can still be observed.
    return _client(ciphers="DEFAULT:@SECLEVEL=0", minimum=ssl.TLSVersion.TLSv1_2)


def _verify() -> ssl.SSLContext:
    """Default security level, system store + certifi (+ the tests' CA)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # CERT_REQUIRED, check_hostname=True
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_default_certs()
    ctx.load_verify_locations(cafile=certifi.where())
    if EXTRA_CA_PEM:
        ctx.load_verify_locations(cadata=EXTRA_CA_PEM.decode("ascii"))
    return ctx


def _only(version: ssl.TLSVersion, ciphers: str | None = None) -> Callable[[], ssl.SSLContext]:
    def build() -> ssl.SSLContext:
        return _client(ciphers=ciphers, minimum=version, maximum=version)

    return build


def _weak(ciphers: str) -> Callable[[], ssl.SSLContext]:
    def build() -> ssl.SSLContext:
        return _client(
            ciphers=ciphers, minimum=ssl.TLSVersion.TLSv1, maximum=ssl.TLSVersion.TLSv1_2
        )

    return build


HANDSHAKES: tuple[tuple[str, Callable[[], ssl.SSLContext]], ...] = (
    ("default", _default),
    ("verify", _verify),
    ("tls1_3", _only(ssl.TLSVersion.TLSv1_3)),
    ("tls1_2", _only(ssl.TLSVersion.TLSv1_2)),
    ("tls1_1", _only(ssl.TLSVersion.TLSv1_1, _ALL_WEAK)),
    ("tls1_0", _only(ssl.TLSVersion.TLSv1, _ALL_WEAK)),
    ("broken", _weak(_BROKEN)),
    ("static_rsa", _weak(_STATIC_RSA)),
)
_FACTORIES = dict(HANDSHAKES)


def _refused_locally(ctx: ssl.SSLContext, sni: str | None) -> bool:
    """True when the library cannot build this context's ClientHello (in memory, no socket)."""
    obj = ctx.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_hostname=sni)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        return False  # the ClientHello is written and waits for an answer: it can be offered
    except ssl.SSLError as exc:
        _log.debug("TLS context refused locally: %s", exc.reason or exc)
        return True
    return False


def _buildable(factory: Callable[[], ssl.SSLContext]) -> ssl.SSLContext | None:
    """The context, or None when the local library cannot build or offer it."""
    try:
        ctx = factory()
    except (ssl.SSLError, ValueError) as exc:
        _log.debug("TLS context cannot be built here: %s", exc)
        return None
    return None if _refused_locally(ctx, None) else ctx


@dataclass(frozen=True)
class LocalTls:
    legacy_versions: bool  # TLS 1.0 and 1.1 can be offered from this machine
    weak_ciphers: bool  # the broken cipher list can be offered from this machine


@functools.cache
def local_tls() -> LocalTls:
    """What this machine's TLS library can offer; builds contexts only, never connects."""
    legacy = (
        ssl.HAS_TLSv1
        and ssl.HAS_TLSv1_1
        and _buildable(_FACTORIES["tls1_1"]) is not None
        and _buildable(_FACTORIES["tls1_0"]) is not None
    )
    weak = _buildable(_FACTORIES["broken"]) is not None
    return LocalTls(legacy_versions=bool(legacy), weak_ciphers=weak)


def _locally_offered(row: str, cap: LocalTls) -> bool:
    if row in LEGACY_ROWS:
        return cap.legacy_versions
    if row in WEAK_ROWS:
        return cap.weak_ciphers
    return True


# ---- certificate facts -----------------------------------------------------------------------


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if attrs:
        value = attrs[0].value
        return value if isinstance(value, str) else value.decode("utf-8", "replace")
    return name.rfc4514_string()


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    names: list[str] = []
    for entry in ext:
        if isinstance(entry, x509.DNSName):
            names.append(entry.value)
        elif isinstance(entry, x509.IPAddress):
            names.append(str(entry.value))
    return names[:MAX_SANS]


def _key(cert: x509.Certificate) -> tuple[str, int | None]:
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return "unknown", None
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {_CURVES.get(key.curve.name, key.curve.name)}", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size}", key.key_size
    return type(key).__name__, None


def _sig_hash(cert: x509.Certificate) -> str | None:
    try:
        algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return None
    return algorithm.name.lower() if algorithm is not None else None


def _self_signed(cert: x509.Certificate) -> bool:
    if cert.issuer != cert.subject:
        return False
    try:
        cert.verify_directly_issued_by(cert)
    except Exception:  # InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm
        return False
    return True


def cert_facts(der: bytes, *, now: datetime) -> CertFacts | None:
    """The leaf's facts (spec §7.3); None when the DER does not parse.

    `trusted` and `name_ok` are left None: handshake 2 and `name_matches` decide them.
    """
    try:
        cert = x509.load_der_x509_certificate(der)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        key, bits = _key(cert)
        return CertFacts(
            subject=_cn(cert.subject),
            issuer=_cn(cert.issuer),
            sans=_sans(cert),
            serial=format(cert.serial_number, "x"),
            not_before=_iso(not_before),
            not_after=_iso(not_after),
            days_left=(not_after - now).days,
            key=key,
            key_bits=bits,
            sig_hash=_sig_hash(cert),
            self_signed=_self_signed(cert),
            trusted=None,
            name_ok=None,
        )
    except Exception as exc:  # a malformed certificate: never fail the scan over it
        _log.warning("The server's certificate could not be read: %s", exc)
        return None


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def name_matches(facts: CertFacts, name: str) -> bool:
    """`name` is one of the SANs: exact DNS or IP, or a one-label `*.` wildcard."""
    wanted_ip = _ip(name)
    if wanted_ip is not None:
        return any(_ip(san) == wanted_ip for san in facts.sans)
    wanted = name.rstrip(".").lower()
    for san in facts.sans:
        pattern = san.rstrip(".").lower()
        if pattern == wanted:
            return True
        if pattern.startswith("*.") and "." in wanted:
            label, rest = wanted.split(".", 1)
            if label and rest == pattern[2:] and "*" not in rest:
                return True
    return False


# ---- grade -----------------------------------------------------------------------------------


def _not_yet_valid(c: CertFacts, now: datetime) -> bool:
    try:
        start = datetime.fromisoformat(c.not_before.replace("Z", "+00:00"))
    except ValueError:
        return False
    if start.tzinfo is None:
        start = start.replace(tzinfo=UTC)
    return start > now


def _key_kind(c: CertFacts) -> str:
    return c.key.split(" ", 1)[0].upper() if c.key else ""


def _letter(t: TlsObs, *, missing_hsts: bool, now: datetime) -> str:
    c = t.cert
    kind = _key_kind(c) if c is not None else ""
    bits = c.key_bits if c is not None else None
    if t.weak.get("broken") == "offered":
        return "F"
    if c is not None and (c.days_left < 0 or _not_yet_valid(c, now)):
        return "F"
    if kind == "RSA" and bits is not None and bits < 1024:
        return "F"
    if any(t.versions.get(row) == "offered" for row in LEGACY_ROWS):
        return "C"
    if c is None:
        return "?"  # nothing to judge the certificate by
    weak_key = bits is not None and (
        (kind in ("RSA", "DSA") and bits < 2048) or (kind == "EC" and bits < 256)
    )
    if (
        c.self_signed
        or c.trusted is False
        or c.name_ok is False
        or weak_key
        or (c.sig_hash or "").lower() == "sha1"
    ):
        return "C"
    if (
        t.weak.get("static_rsa") == "offered"
        or c.days_left < 30
        or missing_hsts
        or t.versions.get("tls1_3") != "offered"  # plan decision 10: no TLS 1.3, at most B
        or c.trusted is not True
    ):
        return "B"
    return "A"


def grade(t: TlsObs, *, missing_hsts: bool, now: datetime | None = None) -> str:
    """`A`/`B`/`C`/`F` (first match wins) or `?` when not assessed.

    A letter gets a `?` suffix when any of rows 5-8 was `unavailable` on this machine.
    `missing_hsts`: public scope and the HTTPS root sent no HSTS header.
    """
    if t.error is not None and t.error != "cert_unreadable":
        return "?"
    letter = _letter(t, missing_hsts=missing_hsts, now=now or datetime.now(UTC))
    if letter == "?":
        return letter
    rows = {**t.versions, **t.weak}
    return letter + ("?" if any(rows.get(r) == "unavailable" for r in LIMITED_ROWS) else "")


# ---- handshakes ------------------------------------------------------------------------------


def _not_tested() -> tuple[dict[str, str], dict[str, str]]:
    return dict.fromkeys(VERSION_ROWS, "not_tested"), dict.fromkeys(WEAK_ROWS, "not_tested")


def not_assessed(error: str) -> TlsObs:
    """A port the phase did not reach (`cap_reached`) or could not handshake with."""
    versions, weak = _not_tested()
    return TlsObs("?", versions, {}, weak, None, error, False)


def _row_outcome(exc: OSError) -> str:
    """A failed handshake: refused by the server, refused locally, or not answered."""
    if isinstance(exc, ssl.SSLError):
        return "unavailable" if exc.reason in LOCAL_REFUSALS else "not_offered"
    if isinstance(exc, ConnectionError):
        return "not_offered"  # reset or EOF right after the ClientHello
    return "not_tested"  # no answer in time, or the port went away


async def assess_port(
    t: NetTransport, ip: str, port: int, *, sni: str | None, name: str, missing_hsts: bool
) -> TlsObs:
    """Run the eight handshakes of spec §7.2 against `ip:port` (`port` is the real port)."""
    timeout = t.caps.connect_timeout_s + HANDSHAKE_TIMEOUT_S

    def connect(ctx: ssl.SSLContext) -> AbstractAsyncContextManager[Stream]:
        return t.connect(
            ip,
            port,
            purpose="tls",
            ssl_ctx=ctx,
            server_hostname=sni,
            timeout=timeout,
            count_tls=True,
        )

    versions, weak = _not_tested()
    try:
        async with connect(_default()) as stream:
            der = stream.peer_der
            obj = stream.ssl_object
            cipher = obj.cipher() if obj is not None else None
            negotiated = {
                "version": (obj.version() or "") if obj is not None else "",
                "cipher": cipher[0] if cipher else "",
            }
    except EgressDenied:
        raise
    except OSError as exc:
        _log.debug("TLS handshake 1 with %s (%s:%d) failed: %s", name, ip, port, exc)
        return not_assessed("handshake_failed")

    now = datetime.now(UTC)
    cert = cert_facts(der, now=now) if der else None
    error = None if cert is not None else "cert_unreadable"

    verify = _verify()
    if sni is None:
        verify.check_hostname = False  # an IP target: the SAN IP compare decides name_ok
    trusted: bool | None
    try:
        async with connect(verify):
            trusted = True
    except EgressDenied:
        raise
    except ssl.SSLCertVerificationError as exc:
        trusted = exc.verify_code in TRUSTED_VERIFY_CODES
        _log.debug("TLS verify of %s: %s (%s)", name, exc.verify_message, exc.verify_code)
    except OSError as exc:
        trusted = None  # the server hung up on the verifying client: nothing learned
        _log.debug("TLS handshake 2 with %s failed: %s", name, exc)
    if cert is not None:
        cert.trusted = trusted
        cert.name_ok = name_matches(cert, sni or ip)

    cap = local_tls()
    for row, factory in HANDSHAKES[2:]:
        rows = versions if row in versions else weak
        ctx = _buildable(factory) if _locally_offered(row, cap) else None
        if ctx is None:
            rows[row] = "unavailable"  # no connection
            continue
        try:
            async with connect(ctx):
                rows[row] = "offered"
        except EgressDenied:
            raise
        except OSError as exc:
            rows[row] = _row_outcome(exc)

    limited = any({**versions, **weak}.get(r) == "unavailable" for r in LIMITED_ROWS)
    obs = TlsObs("", versions, negotiated, weak, cert, error, limited)
    obs.grade = grade(obs, missing_hsts=missing_hsts, now=now)
    return obs


# ---- the phase -------------------------------------------------------------------------------


def _speaks_tls(port: PortObs) -> bool:
    return port.http is not None and port.http.scheme == "https"


def _silent_custom(port: PortObs) -> bool:
    return port.custom and port.banner is None and port.http is None


def tls_ports(plan: NetScanPlan, obs: ScanObs) -> list[tuple[str, PortObs]]:
    """Open ports to assess, in order: plan `tls` ports, ports whose HTTP phase used https,
    then silent custom ports. Connect-only (never-send) ports are never touched.
    """
    usable = [
        (planned, obs.targets[planned.ip].ports[planned.spec.port])
        for planned in plan.ports
        if planned.ip in obs.targets and planned.spec.port in obs.targets[planned.ip].ports
    ]
    usable = [(p, o) for p, o in usable if o.state == "open" and not p.spec.connect_only]
    ordered = [
        *((p, o) for p, o in usable if p.spec.tls),
        *((p, o) for p, o in usable if _speaks_tls(o)),
        *((p, o) for p, o in usable if _silent_custom(o)),
    ]
    seen: set[tuple[str, int]] = set()
    out: list[tuple[str, PortObs]] = []
    for planned, port in ordered:
        if (planned.ip, port.port) not in seen:
            seen.add((planned.ip, port.port))
            out.append((planned.ip, port))
    return out


async def run_tls(
    t: NetTransport, plan: NetScanPlan, obs: ScanObs, *, progress: Progress = _noop
) -> PhaseResult:
    """Assess every TLS port until fewer than eight handshakes are left under the cap."""
    if not plan.probes.tls:
        return PhaseResult("skipped", "probe_off", 0, 0)
    ports = tls_ports(plan, obs)
    total = len(ports)
    if total == 0:
        return PhaseResult("ran", None, 0, 0)
    stop: str | None = None
    limited = False
    done = 0
    for index, (ip, port) in enumerate(ports):
        if stop is None and t.remaining("tls") < len(HANDSHAKES):
            stop = "cap_reached"
        if stop is not None:
            port.tls = not_assessed(stop)
            progress((index + 1) / total)
            continue
        http = port.http
        missing_hsts = plan.scope == "public" and http is not None and not http.hsts
        try:
            port.tls = await assess_port(
                t,
                ip,
                port.real_port,
                sni=plan.host,
                name=plan.label,
                missing_hsts=missing_hsts,
            )
        except EgressDenied as exc:
            reason = _STOP_REASONS.get(exc.code)
            if reason is None:
                raise  # cancelled, killed, not_allowed: the scan ends
            stop = reason
            port.tls = not_assessed(reason)
        else:
            if port.tls.error != "handshake_failed":
                port.probed.add(PHASE)
                done += 1
            limited = limited or port.tls.limited
        progress((index + 1) / total)
    if stop is not None:
        return PhaseResult("partial", stop, done, total)
    if limited:
        return PhaseResult("partial", "tls_probe_limited", done, total)
    return PhaseResult("ran", None, done, total)
