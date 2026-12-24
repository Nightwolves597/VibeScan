"""DKIM (RFC 6376 §3.6.1, RFC 8301, RFC 8463): read one key record and list its issues
(spec §5.4).

Pure and stdlib only: the RSA key size comes from a minimal, bounds-checked DER reader
(`rsa_bits`), never from a crypto package. A record the reader cannot follow is malformed; the
reader itself never raises.
"""

import base64
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from app.email.dmarc import _tag_list
from app.email.model import (
    PARAM_MAX,
    SNIPPET_MAX,
    Issue,
    Observations,
    RecordObs,
    clean_text,
)

DER_MAX = 4096
DER_MAX_DEPTH = 4
MIN_BITS = 1024  # RFC 8301 §3.2
STRONG_BITS = 2048
ED25519_BYTES = 32
UNNAMED = "(unnamed selector)"
UNREADABLE = "the key could not be read"
KEY_TYPES = ("rsa", "ed25519")

_SEQUENCE, _INTEGER, _BIT_STRING, _NULL, _OID = 0x30, 0x02, 0x03, 0x05, 0x06
RSA_ENCRYPTION_OID = bytes.fromhex("2A864886F70D010101")  # 1.2.840.113549.1.1.1
_FWS = re.compile(r"[ \t\r\n]+")


# --- the DER reader ---------------------------------------------------------------------------


class _BadDer(Exception):
    """Internal: the DER cannot be followed (never leaves `rsa_bits`)."""


@dataclass(frozen=True)
class _Tlv:
    tag: int
    start: int  # first content byte
    stop: int  # one past the last content byte


def _read(buf: bytes, pos: int, end: int) -> _Tlv:
    """One tag-length-value at `pos`, its content bounded by `end`."""
    if end - pos < 2:
        raise _BadDer
    tag, first = buf[pos], buf[pos + 1]
    pos += 2
    if tag & 0x1F == 0x1F:  # a multi-byte tag is never part of an RSA key
        raise _BadDer
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if not 1 <= count <= 4 or end - pos < count:
            raise _BadDer
        length = int.from_bytes(buf[pos : pos + count])
        pos += count
    if length > end - pos:
        raise _BadDer
    return _Tlv(tag, pos, pos + length)


def _children(buf: bytes, tlv: _Tlv, depth: int) -> list[_Tlv]:
    """The TLVs that exactly fill `tlv`'s content, at nesting `depth`."""
    if depth > DER_MAX_DEPTH:
        raise _BadDer
    out: list[_Tlv] = []
    pos = tlv.start
    while pos < tlv.stop:
        child = _read(buf, pos, tlv.stop)
        out.append(child)
        pos = child.stop
    return out


def _modulus_bits(buf: bytes, seq: _Tlv, depth: int) -> int:
    """`SEQUENCE { INTEGER n, INTEGER e }` → the bit length of `n`."""
    if seq.tag != _SEQUENCE:
        raise _BadDer
    parts = _children(buf, seq, depth)
    if len(parts) != 2 or any(p.tag != _INTEGER or p.stop == p.start for p in parts):
        raise _BadDer
    modulus = buf[parts[0].start : parts[0].stop]
    if modulus[0] & 0x80:  # a negative modulus
        raise _BadDer
    bits = int.from_bytes(modulus.lstrip(b"\0")).bit_length()
    if bits == 0:
        raise _BadDer
    return bits


def _spki_bits(buf: bytes, parts: list[_Tlv]) -> int:
    """`SEQUENCE { SEQUENCE { OID rsaEncryption, NULL? }, BIT STRING { RSAPublicKey } }`."""
    if len(parts) != 2:
        raise _BadDer
    algorithm, key = parts
    if algorithm.tag != _SEQUENCE or key.tag != _BIT_STRING:
        raise _BadDer
    alg = _children(buf, algorithm, 3)
    if not alg or alg[0].tag != _OID or buf[alg[0].start : alg[0].stop] != RSA_ENCRYPTION_OID:
        raise _BadDer
    if len(alg) > 2 or (len(alg) == 2 and (alg[1].tag != _NULL or alg[1].stop != alg[1].start)):
        raise _BadDer
    if key.stop == key.start or buf[key.start] != 0:  # 0 unused bits
        raise _BadDer
    inner = _read(buf, key.start + 1, key.stop)
    if inner.stop != key.stop:
        raise _BadDer
    return _modulus_bits(buf, inner, 3)


def rsa_bits(der: bytes) -> int | None:
    """The modulus size of an RSA public key in SPKI or bare PKCS#1 DER, else `None`.

    Never raises: lengths are checked against the remaining buffer, long-form lengths are
    1..4 bytes, nesting is at most `DER_MAX_DEPTH` and the input at most `DER_MAX` bytes.
    """
    if not der or len(der) > DER_MAX:
        return None
    try:
        outer = _read(der, 0, len(der))
        if outer.tag != _SEQUENCE or outer.stop != len(der):
            return None
        parts = _children(der, outer, 2)
        if parts and parts[0].tag == _INTEGER:
            return _modulus_bits(der, outer, 2)
        return _spki_bits(der, parts)
    except _BadDer:
        return None


# --- the record -------------------------------------------------------------------------------


@dataclass(frozen=True)
class DkimKey:
    raw: str
    tags: Mapping[str, str]
    errors: tuple[str, ...]
    key_type: str
    bits: int | None
    revoked: bool
    testing: bool
    sha1_only: bool


def _flags(value: str | None) -> list[str]:
    if value is None:
        return []
    return [f.strip().lower() for f in value.split(":") if f.strip()]


def _add(errors: list[str], error: str) -> None:
    if error not in errors:
        errors.append(error)


def parse_dkim(value: str) -> DkimKey:
    """Parse one DKIM key record; never raises. Any `errors` entry makes it `dkim.malformed`."""
    pairs, errors = _tag_list(value)
    tags: dict[str, str] = {}
    for name, tag in pairs:
        if name in tags:
            _add(errors, f"{name}= appears more than once")
            continue
        tags[name] = tag
    if "v" in tags:
        if pairs[0][0] != "v":
            errors.append("v=DKIM1 is not the first tag")
        elif tags["v"] != "DKIM1":
            errors.append(f"v={tags['v']} is not DKIM1")
    key_type = tags.get("k", "rsa").lower()
    if key_type not in KEY_TYPES:
        errors.append(f"k={tags['k']} is not rsa or ed25519")
    bits: int | None = None
    revoked = False
    if "p" not in tags:
        errors.append("p= is missing")
    else:
        encoded = _FWS.sub("", tags["p"])
        if not encoded:
            revoked = True
        else:
            try:
                key = base64.b64decode(encoded, validate=True)
            except ValueError:  # binascii.Error, or a non-ASCII character
                key = None
            if key is None or not key:
                errors.append(UNREADABLE)
            elif key_type == "ed25519":
                if len(key) != ED25519_BYTES:
                    errors.append(f"the ed25519 key is {len(key)} bytes, not {ED25519_BYTES}")
            elif key_type == "rsa":
                bits = rsa_bits(key)
                if bits is None:
                    errors.append(UNREADABLE)
    hashes = _flags(tags.get("h"))
    return DkimKey(
        raw=value,
        tags=tags,
        errors=tuple(errors),
        key_type=key_type,
        bits=bits,
        revoked=revoked,
        testing="y" in _flags(tags.get("t")),
        sha1_only="h" in tags and "sha256" not in hashes,
    )


def usable(key: DkimKey) -> bool:
    """A key receivers can verify with: readable, not revoked, RSA ≥ 1024 bits or ed25519."""
    if key.errors or key.revoked:
        return False
    if key.key_type == "ed25519":
        return True
    return key.key_type == "rsa" and key.bits is not None and key.bits >= MIN_BITS


# --- issues ------------------------------------------------------------------------------------


def _p(value: str) -> str:
    return clean_text(value, PARAM_MAX)


def _owned(rec: RecordObs, domain: str) -> bool:
    """`rec` is a key record of `domain` itself (a selector of a sub-domain is not)."""
    if rec.selector is None:
        return rec.name == UNNAMED
    return rec.name.lower().removesuffix(".") == f"{rec.selector}._domainkey.{domain}"


def _key_value(rec: RecordObs) -> str:
    """The value to read when a name answers several TXT strings: the first with a `p=`."""
    for value in rec.values:
        if any(name == "p" for name, _ in _tag_list(value)[0]):
            return value
    return rec.values[0]


def _key_issue(
    domain: str, rec: RecordObs, key: DkimKey, rule: str, params: Mapping[str, str]
) -> Issue:
    return Issue(
        rule=rule,
        domain=domain,
        record="dkim",
        name=rec.name,
        params={
            "domain": _p(domain),
            "selector": _p(rec.selector or UNNAMED),
            **{k: _p(v) for k, v in params.items()},
        },
        raw=clean_text(key.raw, SNIPPET_MAX),
        source=rec.source,
        state=rec.state,
        selector=rec.selector,
    )


def _key_rules(key: DkimKey) -> list[tuple[str, dict[str, str]]]:
    """The issues of one readable, unrevoked key."""
    out: list[tuple[str, dict[str, str]]] = []
    if key.testing:
        out.append(("dkim.testing", {}))
    if key.sha1_only:
        out.append(("dkim.sha1_only", {"value": key.tags.get("h", "")}))
    if key.bits is not None and key.bits < MIN_BITS:
        out.append(("dkim.key_weak", {"bits": str(key.bits)}))
    elif key.bits is not None and key.bits < STRONG_BITS:
        out.append(("dkim.key_1024", {"bits": str(key.bits)}))
    return out


_NOT_ANSWERED = frozenset(("lookup_failed", "refused", "not_sent"))


def _all_answered_missing(recs: Sequence[RecordObs]) -> bool:
    """`dkim.none_found` needs evidence: a selector answered missing and none failed (spec §2:
    a lookup that timed out or got SERVFAIL is "lookup failed", never "missing")."""
    states = {rec.state for rec in recs}
    return "missing" in states and "found" not in states and not states & _NOT_ANSWERED


def dkim_issues(domain: str, obs: Observations, *, live: bool, selectors_tried: int) -> list[Issue]:
    """The DKIM issues of `domain` (spec §5.4, §8.3), one selector at a time."""
    base = domain.lower().removesuffix(".")
    recs = [rec for rec in obs.all() if rec.type == "dkim" and _owned(rec, base)]
    found = [
        (rec, parse_dkim(_key_value(rec))) for rec in recs if rec.state == "found" and rec.values
    ]
    if not found:
        if live and selectors_tried > 0 and _all_answered_missing(recs):
            return [
                Issue(
                    rule="dkim.none_found",
                    domain=domain,
                    record="dkim",
                    name=f"_domainkey.{base}",
                    params={"domain": _p(domain), "count": str(selectors_tried)},
                    raw=f"(no DKIM key at the {selectors_tried} selectors tried)",
                    source="live",
                    state="missing",
                )
            ]
        return []
    out: list[Issue] = []
    for rec, key in found:
        if key.errors:
            rules = [("dkim.malformed", {"value": "; ".join(key.errors)})]
        elif key.revoked:
            rotated = any(usable(other) for r, other in found if r is not rec)
            rules = [("dkim.revoked_rotated" if rotated else "dkim.revoked", {})]
        else:
            rules = _key_rules(key)
        out += [_key_issue(domain, rec, key, rule, params) for rule, params in rules]
    return out
