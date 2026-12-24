"""Plain-English meanings of each record's terms, for the results cards (spec §8.5).

Pure. `explain_record` splits one record value the way its check module reads it and gives
every term (an SPF mechanism or modifier, a DMARC/DKIM/MTA-STS/TLS-RPT/BIMI tag, an MX entry,
a policy-file line) a fixed meaning of at most `MEANING_MAX` characters. A term's `rule` is the
short id of the issue it caused, so the card can highlight it.
"""

import ipaddress
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from app.email.dkim import ED25519_BYTES, UNREADABLE, parse_dkim
from app.email.model import Issue, RecordType, clean_text
from app.email.mx import NULL_HOST, parse_mx
from app.email.spf import SpfTerm, SpfWalk, is_spf, parse_spf

MAX_RECORD_TERMS = 40
MEANING_MAX = 200
TERM_TEXT_MAX = 120
NAME_SHOWN_MAX = 60

PROVIDER_INCLUDES: dict[str, str] = {
    "_spf.google.com": "Google Workspace",
    "spf.protection.outlook.com": "Microsoft 365",
    "sendgrid.net": "SendGrid",
    "mailgun.org": "Mailgun",
    "amazonses.com": "Amazon SES",
    "spf.mandrillapp.com": "Mailchimp Transactional",
    "zoho.com": "Zoho",
    "zohomail.com": "Zoho",
    "spf.brevo.com": "Brevo",
    "mail.zendesk.com": "Zendesk",
    "_spf.salesforce.com": "Salesforce",
}

UNKNOWN_TAG = "Unknown tag; receivers ignore it."
NOT_A_TAG = "Not a name=value tag; receivers may ignore the whole record."


@dataclass(frozen=True)
class Term:
    """One term of a record as written, what it means, its SPF lookups and the rule it caused."""

    text: str
    meaning: str
    lookups: int | None = None
    rule: str | None = None


def _short(name: str) -> str:
    """A name from a record, shortened for a sentence."""
    return name if len(name) <= NAME_SHOWN_MAX else name[: NAME_SHOWN_MAX - 1] + "…"


def _shown(text: str) -> str:
    """A term's text as shown on the card (a long DKIM key is cut)."""
    head = text if len(text) <= TERM_TEXT_MAX else text[: TERM_TEXT_MAX - 1] + "…"
    return clean_text(head, TERM_TEXT_MAX)


# --- SPF ---------------------------------------------------------------------------------------

_ALL_MEANINGS = {
    "-": "Mail from any other server: fail (receivers should reject it).",
    "~": "Mail from any other server: soft fail (usually delivered, marked suspicious).",
    "?": "Mail from any other server: neutral (SPF says nothing about it).",
    "+": "Mail from any other server: pass. Anyone can send mail as this domain.",
}
_QUALIFIER_TAIL = {
    "-": " Mail from them fails.",
    "~": " Mail from them soft-fails.",
    "?": " Mail from them is neutral.",
}
_MACRO_TAIL = " It uses a macro, filled in for each message, so it is not checked here."
SPF_VERSION = (
    "Marks this TXT record as an SPF record: the list of servers allowed to send mail for this "
    "domain."
)


def _target(spec: str) -> str:
    return spec.lower().removesuffix(".")


def _followed(term: SpfTerm, walk: SpfWalk | None) -> tuple[str, int | None]:
    """The lookup sentence of an include or a followed redirect, and its lookup count."""
    value = term.value or ""
    if "%{" in value:
        return "1 lookup." + _MACRO_TAIL, 1
    if walk is None:
        return "1 lookup.", 1
    target = _target(value)
    count = walk.per_include.get(target, 1)
    why = next((w for t, w in walk.unverified if t == target), None)
    if why is not None:
        return f"1 lookup; what it lists was not checked ({why}).", count
    if target in walk.loops:
        return "1 lookup; it leads back to a record already on the path (a loop).", count
    if target in walk.missing:
        return "1 lookup; it has no SPF record, which is an error.", count
    inner = count - 1
    return ("1 lookup." if inner <= 0 else f"1 lookup, plus {inner} inside it."), count


def _ip_meaning(term: SpfTerm) -> str:
    spec = term.value or ""
    net = ipaddress.ip_network(spec, strict=False)
    host = spec.partition("/")[0]
    if net.num_addresses == 1:
        text = f"Allows the server at {host}."
    elif net.version == 4:
        text = f"Allows the {net.num_addresses:,} addresses in {net}."
    else:
        text = f"Allows the IPv6 network {net}."
    if term.note is not None:
        text += f" Host bits are set; receivers read it as {net}."
    return text


def _spf_term(term: SpfTerm, record_has_all: bool, walk: SpfWalk | None) -> Term:
    kind, tail = term.kind, _QUALIFIER_TAIL.get(term.qualifier, "")
    where = _short(term.value) if term.value else "this domain"
    lookups: int | None = None
    if kind == "all":
        meaning = _ALL_MEANINGS.get(term.qualifier, _ALL_MEANINGS["+"])
    elif kind == "include":
        provider = PROVIDER_INCLUDES.get(_target(term.value or ""))
        named = f"{where} ({provider})" if provider else where
        sentence, lookups = _followed(term, walk)
        meaning = f"Also allows the servers listed by {named}. {sentence}{tail}"
    elif kind == "redirect":
        if record_has_all:
            meaning = f"Ignored: this record already ends in an all term, so {where} is not used."
        else:
            sentence, lookups = _followed(term, walk)
            meaning = f"Use the SPF record of {where} for all mail this record does not match. "
            meaning += sentence
    elif kind in ("a", "mx"):
        lookups = 1
        wide = f" (each widened to a /{term.prefix} network)" if term.prefix is not None else ""
        if kind == "a":
            meaning = f"Allows the server at the address of {where}{wide}. 1 lookup.{tail}"
        else:
            meaning = f"Allows the incoming mail servers (MX hosts) of {where}{wide} to send. "
            meaning += f"1 lookup.{tail}"
    elif kind == "ptr":
        lookups = 1
        meaning = (
            f"Allows servers whose reverse DNS name ends in {where}. Slow, unreliable and "
            f"discouraged by RFC 7208. 1 lookup.{tail}"
        )
    elif kind in ("ip4", "ip6"):
        meaning = _ip_meaning(term) + tail
    elif kind == "exists":
        lookups = 1
        meaning = f"Allows a server when {where} has an address record. 1 lookup.{tail}"
        if "%{" in (term.value or ""):
            meaning += _MACRO_TAIL
    elif kind == "exp":
        meaning = f"Where receivers find the text to show when they reject mail ({where})."
        meaning += " It does not change who may send."
    elif kind == "modifier":
        meaning = "Unknown setting; receivers ignore it."
    else:
        meaning = "Not valid SPF: receivers treat the whole record as an error, so it protects "
        meaning += "nothing."
    return Term(term.text, meaning, lookups)


def _spf_terms(value: str, walk: SpfWalk | None) -> list[Term]:
    if not is_spf(value):
        return []
    record = parse_spf(value)
    has_all = record.all_qualifier is not None
    head = value.split()[0]
    return [Term(head, SPF_VERSION), *(_spf_term(t, has_all, walk) for t in record.terms)]


# --- tag lists ---------------------------------------------------------------------------------


def _pieces(value: str, sep: str = ";") -> list[tuple[str, str, str]]:
    """`(text, name, value)` of each non-empty piece; `name` is "" for a piece without `=`."""
    out: list[tuple[str, str, str]] = []
    for piece in value.split(sep):
        text = piece.strip()
        if not text:
            continue
        name, eq, tag = text.partition("=")
        out.append((text, name.strip().lower() if eq else "", tag.strip()))
        if len(out) >= MAX_RECORD_TERMS:
            break
    return out


_POLICY_WORDS = {
    "none": "only report failures, deliver anyway.",
    "quarantine": "put mail that fails the checks in the spam folder.",
    "reject": "refuse mail that fails the checks.",
}
_ALIGNMENT_WORDS = {
    "r": "relaxed (a sub-domain or the parent of the From domain also counts).",
    "s": "strict (it must be exactly the From domain).",
}
_FO_WORDS = {
    "0": "when every check failed",
    "1": "when any check failed",
    "d": "when DKIM failed",
    "s": "when SPF failed",
}


def _addresses(tag: str) -> str:
    shown: list[str] = []
    for entry in (e.strip() for e in tag.split(",")):
        if not entry:
            continue
        if entry.lower().startswith("mailto:"):
            entry = entry[len("mailto:") :].split("!", 1)[0]
        shown.append(_short(entry))
    if not shown:
        return "nobody"
    return shown[0] if len(shown) == 1 else ", ".join(shown[:-1]) + " and " + shown[-1]


def _policy(prefix: str, tag: str) -> str:
    words = _POLICY_WORDS.get(tag.lower())
    if words is None:
        return f"{prefix}: an unknown value; receivers then apply no DMARC at all."
    return f"{prefix}: {words}"


def _dmarc_meaning(name: str, tag: str) -> str:
    if name == "v":
        text = "Marks this TXT record as a DMARC policy."
        return text if tag == "DMARC1" else text + " Some receivers require exactly DMARC1."
    if name == "p":
        return _policy("Policy", tag)
    if name == "sp":
        return _policy("Policy for sub-domains", tag)
    if name == "np":
        return _policy("Policy for sub-domains that do not exist", tag)
    if name == "pct":
        if tag == "100":
            return "Apply the policy to all failing mail."
        return f"Apply the policy to {_short(tag)}% of failing mail; the rest gets a softer policy."
    if name == "rua":
        return f"Send daily summary reports to {_addresses(tag)}."
    if name == "ruf":
        return (
            f"Send copies of single failing messages to {_addresses(tag)}. Few receivers send "
            "these."
        )
    if name in ("adkim", "aspf"):
        what = "DKIM signing domain" if name == "adkim" else "SPF bounce (envelope) domain"
        words = _ALIGNMENT_WORDS.get(tag.lower(), "an unknown value; it must be r or s.")
        return f"How closely the {what} must match the From domain: {words}"
    if name == "fo":
        chosen = (x.strip().lower() for x in tag.split(":"))
        flags = [_FO_WORDS[f] for f in chosen if f in _FO_WORDS]
        when = ", or ".join(flags) if flags else "an unknown choice"
        return f"Send failure reports {when}."
    if name == "rf":
        return f"Format of failure reports ({_short(tag)})."
    if name == "ri":
        return f"Ask for summary reports every {_short(tag)} seconds; most receivers send daily."
    if name == "t":
        if tag.lower() == "y":
            return "Testing mode: receivers apply a policy one step softer."
        return "Not in testing mode: receivers apply the policy as written."
    if name == "psd":
        return "Marks a public suffix domain policy (DMARCbis)."
    return UNKNOWN_TAG


_DKIM_FLAGS = {
    "y": "testing (receivers may treat failures as passes)",
    "s": "strict (the signing domain must be exactly this domain, not a sub-domain)",
}


def _dkim_key(value: str) -> str:
    key = parse_dkim(value)
    if key.revoked:
        return "Empty key: this selector has been revoked."
    wrong_size = f"not {ED25519_BYTES}"
    unreadable = any(e == UNREADABLE or e.endswith(wrong_size) for e in key.errors)
    if key.key_type == "ed25519" and not unreadable:
        return "Ed25519 public key."
    if key.key_type == "rsa" and key.bits is not None:
        return f"RSA public key, {key.bits} bits."
    return "The key could not be read, so signatures made with it cannot be checked."


def _dkim_meaning(name: str, tag: str, value: str) -> str:
    if name == "v":
        return "Marks this TXT record as a DKIM key."
    if name == "h":
        hashes = [h.strip().lower() for h in tag.split(":") if h.strip()]
        text = f"Hash algorithms this key may be used with: {_short(', '.join(hashes)) or 'none'}."
        return text if "sha256" in hashes else text + " sha1 alone is broken; add sha256."
    if name == "k":
        known = {"rsa": "RSA", "ed25519": "Ed25519"}.get(tag.lower())
        return f"Key type: {known}." if known else "Key type: unknown; receivers cannot use it."
    if name == "n":
        return "A note for people; receivers ignore it."
    if name == "p":
        return _dkim_key(value)
    if name == "s":
        return "Service type: email." if tag.lower() == "email" else "Service type: any."
    if name == "t":
        flags = [f.strip().lower() for f in tag.split(":") if f.strip()]
        words = [_DKIM_FLAGS[f] for f in flags if f in _DKIM_FLAGS]
        return f"Flags: {'; '.join(words)}." if words else "Flags: none that receivers know."
    return UNKNOWN_TAG


def _sts_meaning(name: str, tag: str) -> str:
    if name == "v":
        return "Marks this TXT record as MTA-STS: senders should fetch this domain's policy file."
    if name == "id":
        return "Policy version: senders fetch the policy file again when this changes."
    return UNKNOWN_TAG


def _tlsrpt_meaning(name: str, tag: str) -> str:
    if name == "v":
        return "Marks this TXT record as a TLS reporting (TLS-RPT) record."
    if name == "rua":
        return f"Send daily reports of TLS problems delivering mail here to {_addresses(tag)}."
    return UNKNOWN_TAG


def _bimi_meaning(name: str, tag: str) -> str:
    if name == "v":
        return "Marks this TXT record as BIMI: a brand logo shown next to your mail."
    if name == "l":
        if not tag:
            return "No logo is published."
        return f"The brand logo (an SVG file) is published at {_short(tag)}; it is not fetched."
    if name == "a":
        if not tag:
            return "No mark certificate is published."
        return f"The certificate proving the logo is yours is at {_short(tag)}; it is not fetched."
    return UNKNOWN_TAG


def _tag_terms(value: str, meaning: Callable[[str, str], str]) -> list[Term]:
    return [
        Term(text, meaning(name, tag) if name else NOT_A_TAG) for text, name, tag in _pieces(value)
    ]


# --- MX and the MTA-STS policy file ------------------------------------------------------------

_MODE_WORDS = {
    "enforce": "Senders must deliver over verified TLS, or not deliver at all.",
    "testing": "Senders report TLS problems but still deliver.",
    "none": "The policy is switched off.",
}
_DAY = 86_400


def _mx_terms(value: str) -> list[Term]:
    out: list[Term] = []
    for line in (v.strip() for v in value.split("\n")):
        if not line:
            continue
        entry = parse_mx(line)
        if entry is None:
            meaning = "Not a valid MX value (a preference number, then a host name)."
        elif entry.host == NULL_HOST:
            meaning = "Null MX: this domain says it accepts no mail."
        else:
            meaning = (
                f"Incoming mail goes to {_short(entry.host)} (preference {entry.pref}; lower "
                "numbers are tried first)."
            )
        out.append(Term(line, meaning))
    return out


def _policy_line(key: str, tag: str) -> str:
    if key == "version":
        return "Policy file format version."
    if key == "mode":
        return _MODE_WORDS.get(tag.lower(), "Unknown mode; senders treat the policy as invalid.")
    if key == "mx":
        return f"{_short(tag)} may receive mail for this domain over TLS."
    if key == "max_age":
        if tag.isascii() and tag.isdigit():
            days = int(tag) // _DAY
            return f"Senders remember this policy for {tag} seconds (about {days} days)."
        return "How long senders remember this policy; it must be a whole number of seconds."
    return "Unknown line; senders ignore it."


def _policy_terms(value: str) -> list[Term]:
    out: list[Term] = []
    for line in (v.strip() for v in value.split("\n")):
        if not line:
            continue
        key, colon, tag = line.partition(":")
        meaning = _policy_line(key.strip().lower(), tag.strip()) if colon else NOT_A_TAG
        out.append(Term(line, meaning))
        if len(out) >= MAX_RECORD_TERMS:
            break
    return out


# --- linking terms to rules --------------------------------------------------------------------


def _spf_kind(text: str) -> str:
    body = text.lstrip("+-?~").lower()
    return "all" if body == "all" else ""


def _tag_name(text: str) -> str:
    return text.partition("=")[0].strip().lower()


def _line_key(text: str) -> str:
    return text.partition(":")[0].strip().lower()


_DKIM_KEY_RULES = frozenset(
    ("dkim.key_weak", "dkim.key_1024", "dkim.revoked", "dkim.revoked_rotated", "dkim.malformed")
)


def _names_it(rule: str, text: str) -> bool:
    """For a record-level issue: does this term best name it?"""
    if rule.startswith("spf.all_") or rule == "spf.no_all":
        return _spf_kind(text) == "all"
    if rule in ("dmarc.p_none", "dmarc.p_quarantine"):
        return _tag_name(text) == "p"
    if rule == "dmarc.pct_partial":
        return _tag_name(text) == "pct"
    if rule == "dmarc.sp_none":
        return _tag_name(text) == "sp"
    if rule == "dmarc.alignment_invalid":
        return _tag_name(text) in ("adkim", "aspf")
    if rule in _DKIM_KEY_RULES:
        return _tag_name(text) == "p"
    if rule == "dkim.testing":
        return _tag_name(text) == "t"
    if rule == "dkim.sha1_only":
        return _tag_name(text) == "h"
    if rule in ("mta_sts.testing", "mta_sts.disabled"):
        return _line_key(text) == "mode"
    if rule == "mx.null":
        return text.split() == ["0", "."]
    return False


def _link(terms: list[Term], issues: Sequence[Issue]) -> list[Term]:
    rules: list[str | None] = [None] * len(terms)
    for issue in issues:
        for index, term in enumerate(terms):
            if rules[index] is not None:
                continue
            if issue.terms:
                if term.text in issue.terms:
                    rules[index] = issue.rule
            elif _names_it(issue.rule, term.text):
                rules[index] = issue.rule
                break
    return [
        Term(_shown(t.text), clean_text(t.meaning, MEANING_MAX), t.lookups, rule)
        for t, rule in zip(terms, rules, strict=True)
    ]


def explain_record(
    view_type: RecordType, value: str, issues: Sequence[Issue], *, walk: SpfWalk | None = None
) -> tuple[Term, ...]:
    """The explained terms of one record value (at most `MAX_RECORD_TERMS`)."""
    if view_type == "spf":
        terms = _spf_terms(value, walk)
    elif view_type == "dmarc":
        terms = _tag_terms(value, _dmarc_meaning)
    elif view_type == "dkim":
        terms = _tag_terms(value, lambda name, tag: _dkim_meaning(name, tag, value))
    elif view_type == "mx":
        terms = _mx_terms(value)
    elif view_type == "mta_sts":
        terms = _tag_terms(value, _sts_meaning)
    elif view_type == "mta_sts_policy":
        terms = _policy_terms(value)
    elif view_type == "tls_rpt":
        terms = _tag_terms(value, _tlsrpt_meaning)
    else:
        terms = _tag_terms(value, _bimi_meaning)
    return tuple(_link(terms[:MAX_RECORD_TERMS], issues))
