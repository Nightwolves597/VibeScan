"""Pasted text (spec §5.1): dig, Windows nslookup, Resolve-DnsName, zone, bare values, headers.

Pure and offline. The text is read in one pass: at each line the recognisers are tried in spec
order (dig answer/zone line, dig header + question, Windows nslookup, Resolve-DnsName table,
email header block, bare value) and the first that matches consumes its lines and yields
candidates. Attribution then turns the candidates into one `RecordObs` per
`(type, name, selector)`, keeping only the records of the scan's domains and the SPF include
chain those records point to. Every regex is bounded and applied to one line at a time.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

from app.email.dkim import UNNAMED
from app.email.dmarc import looks_like_dmarc
from app.email.headers import HEADER_NAMES, HeaderFacts, parse_headers
from app.email.model import (
    MAX_LINES,
    MAX_PASTE_CHARS,
    MAX_RECORDS,
    MAX_VALUE_CHARS,
    PARAM_MAX,
    RecordObs,
    RecordState,
    RecordType,
    Source,
    clean_text,
)
from app.email.names import OwnerPrefix, is_under, owner_name, valid_selector
from app.email.spf import include_targets, is_spf, parse_spf

LINES_WARNING = f"Only the first {MAX_LINES} lines were read"
RECORDS_WARNING = f"Only the first {MAX_RECORDS} records were used"
TOO_LONG_NOTE = f"longer than {MAX_VALUE_CHARS} characters"
CUT_OFF_NOTE = "cut off by PowerShell"
UNATTRIBUTED_SHOWN = 80
MAX_CNAME_HOPS = 8
DIG_LOOKAHEAD = 16  # lines between a dig `->>HEADER<<-` line and its question

_N = MAX_PASTE_CHARS  # bound for "rest of the line"
_NAME = r"[A-Za-z0-9_*-][A-Za-z0-9_.*-]{0,253}"
_NAME_OK = re.compile(r"[a-z0-9_*-]{1,63}(?:\.[a-z0-9_*-]{1,63}){1,126}")

# 1. dig answer / zone line (`IN` optional), and any other RR type (then `IN` is required).
_RR = re.compile(
    rf"({_NAME})[ \t]{{1,64}}(?:\d{{1,10}}[ \t]{{1,64}})?(?:IN[ \t]{{1,64}})?"
    rf"(TXT|SPF|MX|CNAME)[ \t]{{1,64}}(\S.{{0,{_N}}})",
    re.IGNORECASE,
)
_OTHER_RR = re.compile(
    rf"{_NAME}[ \t]{{1,64}}(?:\d{{1,10}}[ \t]{{1,64}})?IN[ \t]{{1,64}}[A-Za-z0-9]{{1,10}}"
    rf"(?:[ \t].{{0,{_N}}})?",
    re.IGNORECASE,
)
_MX_RDATA = re.compile(r"(\d{1,5})[ \t]{1,64}(\S{1,255})")
_CNAME_RDATA = re.compile(r"\S{1,255}")

# 2. dig header and question.
_DIG_HEADER = re.compile(r";; ->>HEADER<<-.{0,200}?status:[ \t]{0,8}([A-Za-z]{1,12})")
_DIG_FLAGS = re.compile(r";; flags:.{0,200}?ANSWER:[ \t]{0,8}(\d{1,6})")
_DIG_QUESTION = re.compile(
    rf";({_NAME})[ \t]{{1,64}}(?:\d{{1,10}}[ \t]{{1,64}})?IN[ \t]{{1,64}}"
    r"([A-Za-z]{1,10})[ \t]{0,64}"
)
_DIG_MARKERS = ("; <<>> DiG", ";; ->>HEADER<<-", ";; ANSWER SECTION:", ";; QUESTION SECTION:")

# 3. Windows nslookup.
_NS_SKIP = re.compile(
    rf"(?:Server|Address|Addresses|Aliases|Non-authoritative answer"
    rf"|Authoritative answers can be found from)[ \t]{{0,8}}:.{{0,{_N}}}",
    re.IGNORECASE,
)
_NS_ADDRESS_MORE = re.compile(r"[ \t]{1,64}[0-9A-Fa-f:.%]{2,64}")
_NS_NAME = re.compile(r"Name:[ \t]{1,64}(\S{1,254})")
_NS_TEXT = re.compile(rf"(\S{{1,254}})[ \t]{{1,64}}text[ \t]{{0,8}}=[ \t]{{0,64}}(.{{0,{_N}}})")
_NS_MX = re.compile(
    r"(\S{1,254})[ \t]{1,64}MX preference[ \t]{0,8}=[ \t]{0,8}(\d{1,5}),"
    r"[ \t]{0,8}mail exchanger[ \t]{0,8}=[ \t]{0,8}(\S{1,255})",
    re.IGNORECASE,
)
_NS_CNAME = re.compile(
    r"(\S{1,254})[ \t]{1,64}canonical name[ \t]{0,8}=[ \t]{0,8}(\S{1,255})", re.IGNORECASE
)
_NS_INFO = re.compile(
    rf"\S{{1,254}}[ \t]{{1,64}}(?:internet address|AAAA IPv6 address|nameserver)"
    rf"[ \t]{{0,8}}=.{{0,{_N}}}",
    re.IGNORECASE,
)
_NS_CANT_FIND = re.compile(
    r"\*\*\* .{0,300}?can't find ([^\s:]{1,254}):[ \t]{0,8}"
    r"(Non-existent domain|No answer|Server failed|Query refused)",
    re.IGNORECASE,
)
# The command line nslookup ran with (Windows prompt, PowerShell or shell), or an interactive
# `set type=` line: the query type a later "No answer" refers to.
_NS_COMMAND = re.compile(
    r"(?:.{0,200}?[>$%#][ \t]{0,8})?nslookup(?:\.exe)?(?:[ \t]{1,64}(.{0,300}))?",
    re.IGNORECASE,
)
_NS_TYPE_OPTION = re.compile(
    r"(?:^|[ \t])-(?:type|q|querytype)[ \t]{0,8}=[ \t]{0,8}([A-Za-z]{1,10})\b", re.IGNORECASE
)
_NS_SET_TYPE = re.compile(
    r"(?:>[ \t]{0,8})?set[ \t]{1,8}(?:type|q|querytype)[ \t]{0,8}=[ \t]{0,8}([A-Za-z]{1,10})",
    re.IGNORECASE,
)
_NS_DEFAULT_TYPE = "a"  # nslookup without -type asks for addresses
_NS_NONE = re.compile(
    r"\*\*\* No (text|mail exchanger) \(\w{1,10}\) records available for ([^\s:]{1,254})",
    re.IGNORECASE,
)

# 4. PowerShell Resolve-DnsName table.
_PS_HEADER = re.compile(
    rf"Name[ \t]{{1,200}}Type[ \t]{{1,200}}TTL[ \t]{{1,200}}Section(?:[ \t].{{0,{_N}}})?"
)
_PS_DASHES = re.compile(rf"-{{2,64}}[ \t-]{{0,{_N}}}")
_PS_TXT = re.compile(
    rf"(\S{{1,254}})[ \t]{{1,200}}TXT[ \t]{{1,200}}\d{{1,10}}[ \t]{{1,200}}Answer[ \t]{{1,200}}"
    rf"\{{(.{{0,{_N}}})"
)
_PS_MX = re.compile(
    r"(\S{1,254})[ \t]{1,200}MX[ \t]{1,200}\d{1,10}[ \t]{1,200}Answer[ \t]{1,200}"
    r"(\S{1,255})[ \t]{1,200}(\d{1,5})"
)
_ELLIPSES = ("...", "…")

# 5. Email header block.
_FIELD = re.compile(rf"([A-Za-z][A-Za-z0-9-]{{0,76}}):(?:[ \t].{{0,{_N}}})?")
_WANTED_FIELDS = frozenset(name.lower() for name in HEADER_NAMES)

# 6. Bare values, with an optional owner name in front.
_BARE = re.compile(
    r'"?[ \t]{0,8}(v=spf1(?=[ \t"]|$)|v=DMARC1|v=DKIM1|k=(?:rsa|ed25519)[ \t]{0,8};|p=|v=STSv1'
    r"|v=TLSRPTv1|v=BIMI1)",
    re.IGNORECASE,
)
_OWNER = re.compile(
    rf"({_NAME})[ \t]{{0,64}}[:=]?[ \t]{{1,64}}(?:\d{{1,10}}[ \t]{{1,64}})?(?:IN[ \t]{{1,64}})?"
    r'(?:TXT[ \t]{1,64})?(?="?[ \t]{0,8}(?:v=|k=|p=))',
    re.IGNORECASE,
)
_POLICY_START = re.compile(r"version[ \t]{0,8}:[ \t]{0,8}STSv1[ \t]{0,64}", re.IGNORECASE)
_POLICY_LINE = re.compile(rf"[A-Za-z_][A-Za-z0-9_-]{{0,31}}[ \t]{{0,8}}:.{{0,{_N}}}")

# Version tags of the non-SPF, non-DMARC types; lenient so a malformed record still shows.
_VERSION_TAG: dict[RecordType, re.Pattern[str]] = {
    "mta_sts": re.compile(r"[ \t]{0,64}v[ \t]{0,8}=[ \t]{0,8}STSv1", re.IGNORECASE),
    "tls_rpt": re.compile(r"[ \t]{0,64}v[ \t]{0,8}=[ \t]{0,8}TLSRPTv1", re.IGNORECASE),
    "bimi": re.compile(r"[ \t]{0,64}v[ \t]{0,8}=[ \t]{0,8}BIMI1", re.IGNORECASE),
}
_DKIM_VERSION = re.compile(r"[ \t]{0,64}v[ \t]{0,8}=[ \t]{0,8}DKIM1", re.IGNORECASE)
_DKIM_KEY_TAG = re.compile(r"(?:^|;)[ \t]{0,64}[pk][ \t]{0,8}=")

_DECLARABLE: dict[str, OwnerPrefix] = {
    "spf": "apex",
    "dmarc": "dmarc",
    "mx": "apex",
    "mta_sts": "mta_sts",
    "tls_rpt": "tls_rpt",
    "bimi": "bimi",
}
_TYPE_SHOWN: dict[str, str] = {
    "spf": "SPF",
    "dmarc": "DMARC",
    "mx": "MX",
    "mta_sts": "MTA-STS",
    "tls_rpt": "TLS-RPT",
    "bimi": "BIMI",
}
_BARE_TYPE: dict[str, RecordType] = {
    "v=spf1": "spf",
    "v=dmarc1": "dmarc",
    "v=dkim1": "dkim",
    "k=": "dkim",
    "p=": "dkim",
    "v=stsv1": "mta_sts",
    "v=tlsrptv1": "tls_rpt",
    "v=bimi1": "bimi",
}


@dataclass(frozen=True)
class PasteResult:
    records: tuple[RecordObs, ...]
    headers: HeaderFacts | None
    unattributed: tuple[str, ...]
    unrecognised_lines: int
    warnings: tuple[str, ...]


NO_ANSWER_UNTYPED = "untyped"

CandKind = Literal["txt", "mx", "cname", "negative", "bare", "policy"]


@dataclass(frozen=True)
class _Cand:
    """One RR (or one negative answer, or one bare value) as read, before attribution.

    `name` is None for a bare value or policy file without an owner; `bare_type` is then the
    type its prefix says. `qtype` is `"txt"`, `"mx"` or None (unknown) for a negative answer;
    `NO_ANSWER_UNTYPED` for an nslookup "No answer" with no command line saying the type.
    """

    kind: CandKind
    name: str | None
    value: str = ""
    source: Source = "pasted"
    state: RecordState = "found"
    note: str | None = None
    qtype: str | None = None
    bare_type: RecordType | None = None


def decode_txt(rdata: str) -> str:
    """The `"…"` character-strings of one TXT RR joined with no separator (RFC 7208 §3.3).

    `\\"`, `\\\\` and `\\DDD` are decoded; text outside quotes (blanks, parentheses) is
    skipped. Rdata without any quote is returned stripped.
    """
    if '"' not in rdata:
        return rdata.strip()
    out = bytearray()
    inside = False
    i, n = 0, len(rdata)
    while i < n:
        char = rdata[i]
        if char == '"':
            inside = not inside
            i += 1
        elif not inside:
            i += 1
        elif char == "\\" and i + 1 < n:
            digits = rdata[i + 1 : i + 4]
            if len(digits) == 3 and digits.isascii() and digits.isdigit() and int(digits) < 256:
                out.append(int(digits))
                i += 4
            else:
                out += rdata[i + 1].encode("utf-8", "replace")
                i += 2
        else:
            out += char.encode("utf-8", "replace")
            i += 1
    return out.decode("utf-8", "replace")


def _strip_comment(text: str) -> str:
    """`text` without a zone-file `; comment` outside quotes."""
    inside = escaped = False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            inside = not inside
        elif char == ";" and not inside:
            return text[:index]
    return text


def _paren_depth(text: str) -> int:
    """Open minus closed parentheses outside quotes."""
    depth = 0
    inside = escaped = False
    for char in text:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            inside = not inside
        elif not inside and char == "(":
            depth += 1
        elif not inside and char == ")":
            depth -= 1
    return depth


def _name(raw: str) -> str | None:
    """A pasted owner name, lower-case without the trailing dot, or None when it is not one."""
    name = raw.strip().lower().removesuffix(".")
    return name if len(name) <= 253 and _NAME_OK.fullmatch(name) else None


def _mx_value(pref: str, host: str) -> str:
    name = host.lower()
    return f"{int(pref)} {name if name == '.' else name.removesuffix('.')}"


def _txt(
    kind: CandKind,
    name: str | None,
    value: str,
    source: Source,
    bare_type: RecordType | None = None,
) -> _Cand:
    """A found candidate; a value over `MAX_VALUE_CHARS` is cut and marked truncated."""
    if len(value) > MAX_VALUE_CHARS:
        cut = value[:MAX_VALUE_CHARS]
        return _Cand(kind, name, cut, source, "truncated", TOO_LONG_NOTE, bare_type=bare_type)
    return _Cand(kind, name, value, source, bare_type=bare_type)


def _bare_type(token: str) -> RecordType:
    key = token.lower()
    for prefix, rtype in _BARE_TYPE.items():
        if key.startswith(prefix):
            return rtype
    return "dkim"  # unreachable: every `_BARE` alternative has a prefix above


type _Step = tuple[int, list[_Cand]] | None


@dataclass
class _Reader:
    lines: list[str]
    dig: bool
    warnings: list[str] = field(default_factory=list)
    header_blocks: list[str] = field(default_factory=list)
    address_names: list[str] = field(default_factory=list)  # nslookup `Name:` lines
    ns_type: str | None = None  # the query type the last nslookup command line shows

    def warn(self, text: str) -> None:
        if text not in self.warnings:
            self.warnings.append(text)

    # 1. dig answer / zone line ------------------------------------------------------------
    def rr_line(self, i: int) -> _Step:
        line = self.lines[i].strip()
        m = _RR.fullmatch(line)
        if m is None:
            return (1, []) if _OTHER_RR.fullmatch(line) else None
        name = _name(m.group(1))
        rtype, rdata = m.group(2).upper(), _strip_comment(m.group(3)).strip()
        source: Source = "dig" if self.dig else "pasted"
        if name is None:
            return None
        if rtype in ("TXT", "SPF"):
            if not rdata.startswith(('"', "(")):
                return None
            used = 1
            while _paren_depth(rdata) > 0 and i + used < len(self.lines):
                rdata += " " + _strip_comment(self.lines[i + used]).strip()
                used += 1
            return used, [_txt("txt", name, decode_txt(rdata), source)]
        if rtype == "MX":
            mx = _MX_RDATA.fullmatch(rdata)
            return None if mx is None else (1, [_Cand("mx", name, _mx_value(*mx.groups()), source)])
        target = _name(rdata) if _CNAME_RDATA.fullmatch(rdata) else None
        return 1, [] if target is None else [_Cand("cname", name, target, source)]

    # 2. dig header + question -------------------------------------------------------------
    def dig_header(self, i: int) -> _Step:
        line = self.lines[i].strip()
        if not line.startswith(";"):
            return None
        head = _DIG_HEADER.match(line)
        if head is None:
            return 1, []  # any other dig or zone comment line
        status, answers = head.group(1).upper(), None
        end = min(len(self.lines), i + 1 + DIG_LOOKAHEAD)
        for j in range(i + 1, end):
            text = self.lines[j].strip()
            if _DIG_HEADER.match(text) or (text and not text.startswith(";")):
                break
            flags = _DIG_FLAGS.match(text)
            if flags is not None:
                answers = int(flags.group(1))
            question = _DIG_QUESTION.fullmatch(text)
            if question is None:
                continue
            return j - i + 1, self._dig_negative(status, answers, *question.groups())
        return 1, []

    @staticmethod
    def _dig_negative(status: str, answers: int | None, raw: str, qtype: str) -> list[_Cand]:
        name, kind = _name(raw), qtype.lower()
        if name is None or kind not in ("txt", "spf", "mx"):
            return []
        if status == "NXDOMAIN" or (status == "NOERROR" and answers == 0):
            state: RecordState = "missing"
        elif status in ("SERVFAIL", "REFUSED"):
            state = "lookup_failed"
        else:
            return []
        qtype_key = "mx" if kind == "mx" else "txt"
        return [_Cand("negative", name, "", "dig", state, qtype=qtype_key)]

    # 3. Windows nslookup ------------------------------------------------------------------
    def nslookup(self, i: int) -> _Step:
        line = self.lines[i].rstrip()
        text = line.strip()
        if (command := _NS_COMMAND.fullmatch(text)) is not None:
            options = _NS_TYPE_OPTION.findall(command.group(1) or "")
            self.ns_type = options[-1].lower() if options else _NS_DEFAULT_TYPE
            return 1, []
        if (chosen := _NS_SET_TYPE.fullmatch(text)) is not None:
            self.ns_type = chosen.group(1).lower()
            return 1, []
        if (named := _NS_NAME.fullmatch(text)) is not None:
            name = _name(named.group(1))
            if name is not None and name not in self.address_names:
                self.address_names.append(name)
            return 1, []
        if _NS_SKIP.fullmatch(text):
            used = 1
            while i + used < len(self.lines) and _NS_ADDRESS_MORE.fullmatch(
                self.lines[i + used].rstrip()
            ):
                used += 1
            return used, []
        if (m := _NS_TEXT.fullmatch(line)) is not None:
            return self._ns_text(i, m)
        if (m := _NS_MX.fullmatch(text)) is not None:
            name = _name(m.group(1))
            cands = (
                [] if name is None else [_Cand("mx", name, _mx_value(*m.groups()[1:]), "nslookup")]
            )
            return 1, cands
        if (alias := _NS_CNAME.fullmatch(text)) is not None:
            owner, target = _name(alias.group(1)), _name(alias.group(2))
            if owner is None or target is None:
                return 1, []
            return 1, [_Cand("cname", owner, target, "nslookup")]
        if _NS_INFO.fullmatch(text):
            return 1, []
        if not text.startswith("***"):
            return None
        return 1, self._ns_negative(text)

    def _ns_text(self, i: int, m: re.Match[str]) -> _Step:
        name = _name(m.group(1))
        inline = m.group(2).strip()
        if inline:
            cands = [] if name is None else [_txt("txt", name, decode_txt(inline), "nslookup")]
            return 1, cands
        j = i + 1
        while j < len(self.lines) and not self.lines[j].strip():
            j += 1
        parts: list[str] = []
        while j < len(self.lines) and self.lines[j][:1] in (" ", "\t") and self.lines[j].strip():
            parts.append(self.lines[j].strip())
            j += 1
        if not parts:
            return 1, []
        cands = [] if name is None else [_txt("txt", name, decode_txt(" ".join(parts)), "nslookup")]
        return j - i, cands

    def _ns_negative(self, text: str) -> list[_Cand]:
        cant = _NS_CANT_FIND.match(text)
        none = _NS_NONE.match(text)
        if cant is not None:
            name, why = _name(cant.group(1)), cant.group(2).lower()
            state: RecordState = (
                "lookup_failed" if why in ("server failed", "query refused") else "missing"
            )
            qtype = None
            if why == "no answer":  # no data for the type asked: evidence for that type only
                if self.ns_type is None:
                    qtype = NO_ANSWER_UNTYPED
                elif self.ns_type in ("txt", "mx"):
                    qtype = self.ns_type
                else:
                    return []  # an address (or other) query says nothing about TXT or MX
        elif none is not None:
            name, state = _name(none.group(2)), "missing"
            qtype = "mx" if none.group(1).lower() == "mail exchanger" else "txt"
        else:
            return []  # another `***` line: a timeout or an unsupported type
        return [] if name is None else [_Cand("negative", name, "", "nslookup", state, qtype=qtype)]

    # 4. Resolve-DnsName table -------------------------------------------------------------
    def resolve_dnsname(self, i: int) -> _Step:
        if not _PS_HEADER.fullmatch(self.lines[i].strip()):
            return None
        j = i + 1
        if j < len(self.lines) and _PS_DASHES.fullmatch(self.lines[j].strip()):
            j += 1
        cands: list[_Cand] = []
        while j < len(self.lines) and self.lines[j].strip():
            cand = self._ps_row(self.lines[j].strip())
            if cand is not None:
                cands.append(cand)
            j += 1
        return j - i, cands

    def _ps_row(self, row: str) -> _Cand | None:
        if (mx := _PS_MX.fullmatch(row)) is not None:
            name = _name(mx.group(1))
            return (
                None if name is None else _Cand("mx", name, _mx_value(mx[3], mx[2]), "powershell")
            )
        txt = _PS_TXT.fullmatch(row)
        if txt is None or (name := _name(txt.group(1))) is None:
            return None
        inner = txt.group(2).rstrip()
        inner = inner.removesuffix("}")
        cut = inner.endswith(_ELLIPSES)
        for ellipsis in _ELLIPSES:
            inner = inner.removesuffix(ellipsis)
        value = "".join(inner.split(", "))
        if not cut:
            return _txt("txt", name, value, "powershell")
        self.warn(
            f"Run Resolve-DnsName {clean_text(name, PARAM_MAX)} -Type TXT"
            " | Select-Object -ExpandProperty Strings"
        )
        return _Cand("txt", name, value[:MAX_VALUE_CHARS], "powershell", "truncated", CUT_OFF_NOTE)

    # 5. Email header block ----------------------------------------------------------------
    def header_block(self, i: int) -> _Step:
        if _FIELD.fullmatch(self.lines[i].rstrip()) is None:
            return None
        j, wanted = i, False
        while j < len(self.lines):
            line = self.lines[j].rstrip()
            if j > i and line[:1] in (" ", "\t") and line.strip():
                j += 1
                continue
            m = _FIELD.fullmatch(line)
            if m is None:
                break
            wanted = wanted or m.group(1).lower() in _WANTED_FIELDS
            j += 1
        if not wanted:
            return None
        self.header_blocks.append("\n".join(self.lines[i:j]))
        return j - i, []

    # 6. Bare value ------------------------------------------------------------------------
    def bare_value(self, i: int) -> _Step:
        text = self.lines[i].strip()
        if _POLICY_START.fullmatch(text):
            j = i + 1
            while j < len(self.lines) and _POLICY_LINE.fullmatch(self.lines[j].strip()):
                j += 1
            policy = "\n".join(line.strip() for line in self.lines[i:j])
            return j - i, [_txt("policy", None, policy, "pasted", bare_type="mta_sts_policy")]
        owner: str | None = None
        rest = text
        named = _OWNER.match(text)
        if named is not None and "." in named.group(1):
            owner, rest = _name(named.group(1)), text[named.end() :]
            if owner is None:
                return None
        bare = _BARE.match(rest)
        if bare is None:
            return None
        rtype = _bare_type(bare.group(1))
        parts = [rest]
        j = i + 1
        while j < len(self.lines):
            line = self.lines[j].strip()
            if not line or self._starts_record(line, rtype):
                break
            parts.append(line)
            j += 1
        joined = " ".join(parts)
        value = decode_txt(joined) if joined.startswith('"') else joined
        if owner is not None:
            return j - i, [_txt("txt", owner, value, "pasted")]
        return j - i, [_txt("bare", None, value, "pasted", bare_type=rtype)]

    def _starts_record(self, line: str, current: RecordType) -> bool:
        """Whether `line` starts a new record rather than continuing a bare value."""
        if line.startswith((";", "***")) or _POLICY_START.fullmatch(line):
            return True
        if _RR.fullmatch(line) or _OTHER_RR.fullmatch(line) or _PS_HEADER.fullmatch(line):
            return True
        if any(p.fullmatch(line) for p in (_NS_TEXT, _NS_MX, _NS_SKIP, _NS_NAME)):
            return True
        field_match = _FIELD.fullmatch(line)
        if field_match is not None and field_match.group(1).lower() in _WANTED_FIELDS:
            return True
        named = _OWNER.match(line)
        if named is not None and "." in named.group(1):
            return True
        bare = _BARE.match(line)
        if bare is None:
            return False
        rtype = _bare_type(bare.group(1))
        version = bare.group(1).lower().startswith("v=")
        return not (rtype == "dkim" and current == "dkim" and not version)


def _normalise(text: str) -> tuple[list[str], list[str]]:
    clean = text[:MAX_PASTE_CHARS].replace("\ufeff", "").replace("\x00", "")
    lines = clean.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if len(lines) > MAX_LINES:
        return lines[:MAX_LINES], [LINES_WARNING]
    return lines, []


def _read(reader: _Reader) -> tuple[list[_Cand], int]:
    steps = (
        reader.rr_line,
        reader.dig_header,
        reader.nslookup,
        reader.resolve_dnsname,
        reader.header_block,
        reader.bare_value,
    )
    cands: list[_Cand] = []
    unrecognised = 0
    i = 0
    while i < len(reader.lines):
        if not reader.lines[i].strip():
            i += 1
            continue
        for step in steps:
            got = step(i)
            if got is not None:
                used, found = got
                cands += found
                i += max(used, 1)
                break
        else:
            unrecognised += 1
            i += 1
    return cands, unrecognised


# Attribution ------------------------------------------------------------------------------

_PREFIXES: tuple[tuple[str, RecordType], ...] = (
    ("_dmarc.", "dmarc"),
    ("_mta-sts.", "mta_sts"),
    ("_smtp._tls.", "tls_rpt"),
)


def _name_type(name: str) -> tuple[RecordType, str | None] | None:
    """The record type a fixed owner-name pattern implies, or None for a plain name."""
    for prefix, rtype in _PREFIXES:
        if name.startswith(prefix):
            return rtype, None
    if "._domainkey." in name:
        selector = name.split("._domainkey.", 1)[0]
        return ("dkim", selector) if valid_selector(selector) else None
    if "._bimi." in name:
        return "bimi", None
    return None


def _value_fits(rtype: RecordType, value: str) -> bool:
    if rtype == "dmarc":
        return looks_like_dmarc(value)
    if rtype == "dkim":
        return _DKIM_VERSION.match(value) is not None or _DKIM_KEY_TAG.search(value) is not None
    return _VERSION_TAG[rtype].match(value) is not None


def _classify(cand: _Cand, name: str) -> tuple[RecordType, str | None] | None:
    """The `(type, selector)` of a named candidate, or None when it is no record we check."""
    if cand.kind == "mx" or (cand.kind == "negative" and cand.qtype == "mx"):
        return "mx", None
    by_name = _name_type(name)
    if by_name is None and "._domainkey." in name:
        return None  # a DKIM name with an invalid selector
    lenient = cand.kind == "negative" or cand.state == "truncated"
    if by_name is not None:
        return by_name if lenient or _value_fits(by_name[0], cand.value) else None
    if cand.kind == "negative" and cand.qtype == NO_ANSWER_UNTYPED:
        return None  # "No answer" is per query type: at the apex it is no SPF evidence
    if cand.kind == "negative" or is_spf(cand.value):
        return "spf", None
    return None


def _base(rtype: RecordType, name: str) -> str:
    """The domain a record of `rtype` at `name` belongs to."""
    if rtype == "dkim":
        return name.split("._domainkey.", 1)[1]
    if rtype == "bimi":
        return name.split("._bimi.", 1)[1]
    if rtype == "mta_sts_policy":
        return name.removeprefix("mta-sts.")
    for prefix, kind in _PREFIXES:
        if kind == rtype:
            return name.removeprefix(prefix)
    return name


_BARE_PREFIX: dict[str, OwnerPrefix] = {
    "spf": "apex",
    "dmarc": "dmarc",
    "mta_sts": "mta_sts",
    "tls_rpt": "tls_rpt",
    "bimi": "bimi",
}


def _bare_owner(rtype: RecordType, domain: str) -> str:
    """The owner name of a bare value of `rtype` pasted for the scan's only domain."""
    if rtype == "dkim":
        return UNNAMED
    if rtype == "mta_sts_policy":
        return f"mta-sts.{domain}"
    return owner_name(domain, _BARE_PREFIX[rtype])


@dataclass(eq=False)
class _Group:
    first: int
    type: RecordType
    name: str
    selector: str | None
    source: Source
    cands: list[_Cand] = field(default_factory=list)
    _targets: list[str] | None = None

    def obs(self) -> RecordObs:
        values = tuple(c.value for c in self.cands if c.state in ("found", "truncated"))
        cut = next((c for c in self.cands if c.state == "truncated"), None)
        if cut is not None:
            state: RecordState = "truncated"
        elif values:
            state = "found"
        else:
            states = [c.state for c in self.cands]
            state = "missing" if "missing" in states else states[0]
        note = cut.note if cut is not None else None
        return RecordObs(self.type, self.name, state, self.source, values, self.selector, note)

    def targets(self) -> list[str]:
        """The include/redirect targets of a fully found SPF record (parsed once)."""
        if self._targets is None:
            self._targets = []
            if self.type == "spf" and all(c.state == "found" for c in self.cands):
                for cand in self.cands:
                    if is_spf(cand.value):
                        self._targets += include_targets(parse_spf(cand.value))
        return self._targets

    def in_scan(self, domains: Sequence[str]) -> bool:
        """A record of one of the scan's domains itself (the unnamed DKIM key included)."""
        return self.name == UNNAMED or _base(self.type, self.name) in domains


def _aliases(cands: list[_Cand]) -> dict[str, str]:
    """CNAME target -> owner (the first owner wins)."""
    out: dict[str, str] = {}
    for cand in cands:
        if cand.kind == "cname" and cand.name is not None:
            out.setdefault(cand.value, cand.name)
    return out


def _owner_of(name: str, aliases: Mapping[str, str], domains: Sequence[str]) -> str:
    """`name`, or the scan-domain name that reaches it through pasted CNAMEs."""
    current = name
    for _ in range(MAX_CNAME_HOPS):
        if any(is_under(current, d) for d in domains):
            break
        parent = aliases.get(current)
        if parent is None:
            break
        current = parent
    return current if any(is_under(current, d) for d in domains) else name


def _attribute(cands: list[_Cand], domains: Sequence[str]) -> tuple[list[RecordObs], list[str]]:
    aliases = _aliases(cands)
    groups: dict[tuple[RecordType, str, str | None], _Group] = {}
    loose: list[tuple[int, str]] = []
    for index, cand in enumerate(cands):
        if cand.kind == "cname":
            continue
        if cand.name is None:
            assert cand.bare_type is not None
            if len(domains) != 1:
                loose.append((index, clean_text(cand.value, UNATTRIBUTED_SHOWN)))
                continue
            name, selector = _bare_owner(cand.bare_type, domains[0]), None
            rtype: RecordType = cand.bare_type
        else:
            name = _owner_of(cand.name, aliases, domains)
            typed = _classify(cand, name)
            if typed is None:
                continue
            rtype, selector = typed
        key = (rtype, name, selector)
        if key not in groups:
            groups[key] = _Group(index, rtype, name, selector, cand.source)
        group = groups[key]
        # An RRset is a set (RFC 2181 section 5): the same RR pasted twice is one record.
        if not any(c.state == cand.state and c.value == cand.value for c in group.cands):
            group.cands.append(cand)

    kept: list[_Group] = []
    pending: list[_Group] = []
    for group in groups.values():
        (kept if group.in_scan(domains) else pending).append(group)
    for _ in range(MAX_RECORDS):  # the include chain, one level per round
        targets = {t for group in kept for t in group.targets()}
        joined = [g for g in pending if g.type == "spf" and g.name in targets]
        if not joined:
            break
        kept += joined
        pending = [g for g in pending if g not in joined]
    for group in pending:
        if not any(is_under(group.name, d) for d in domains):
            loose.append((group.first, clean_text(group.name, UNATTRIBUTED_SHOWN)))
    unattributed: list[str] = []
    for _, label in sorted(loose):
        if label not in unattributed:
            unattributed.append(label)
    return [g.obs() for g in sorted(kept, key=lambda g: g.first)], unattributed


def _declared(
    records: list[RecordObs],
    domains: Sequence[str],
    declared_absent: Mapping[str, Sequence[RecordType]],
    warnings: list[str],
) -> list[RecordObs]:
    out: list[RecordObs] = []
    for raw_domain, types in declared_absent.items():
        domain = raw_domain.lower().removesuffix(".")
        if domain not in domains:
            continue
        for rtype in types:
            prefix = _DECLARABLE.get(rtype)
            if prefix is None:
                continue  # DKIM (and the policy file) cannot be declared absent
            owner = owner_name(domain, prefix)
            pasted = [
                r
                for r in records
                if r.type == rtype
                and (r.name == owner or (rtype == "bimi" and _base("bimi", r.name) == domain))
            ]
            if not pasted:
                if all(r.type != rtype or r.name != owner for r in out):
                    out.append(RecordObs(rtype, owner, "missing", "declared_absent"))
            elif any(r.state != "missing" for r in pasted):
                shown = _TYPE_SHOWN[rtype]
                text = f"You said there is no {shown} record for {domain}, but one was pasted"
                if text not in warnings:
                    warnings.append(text)
    return out


def parse_paste(
    text: str,
    domains: Sequence[str],
    *,
    declared_absent: Mapping[str, Sequence[RecordType]] | None = None,
) -> PasteResult:
    """Read pasted DNS output and header blocks for `domains`; never raises, opens no connection."""
    scan_domains = [d.lower().removesuffix(".") for d in domains]
    lines, warnings = _normalise(text)
    reader = _Reader(lines, dig=any(line.startswith(_DIG_MARKERS) for line in lines))
    cands, unrecognised = _read(reader)
    for name in reader.address_names:  # nslookup printed only addresses for this name
        if all(c.name != name for c in cands):
            reader.warn(f"Run nslookup -type=txt {clean_text(name, PARAM_MAX)}")
    records, unattributed = _attribute(cands, scan_domains)
    warnings += reader.warnings
    if len(records) > MAX_RECORDS:
        records = records[:MAX_RECORDS]
        warnings.append(RECORDS_WARNING)
    records += _declared(records, scan_domains, declared_absent or {}, warnings)
    headers = parse_headers("\n".join(reader.header_blocks)) if reader.header_blocks else None
    return PasteResult(
        records=tuple(records),
        headers=headers,
        unattributed=tuple(unattributed),
        unrecognised_lines=unrecognised,
        warnings=tuple(warnings),
    )


def found_types(result: PasteResult, domain: str) -> set[RecordType]:
    """The types with a record (in any state) for `domain` itself in `result`."""
    base = domain.lower().removesuffix(".")
    out: set[RecordType] = set()
    for rec in result.records:
        if rec.name == UNNAMED or _base(rec.type, rec.name) == base:
            out.add(rec.type)
    return out
