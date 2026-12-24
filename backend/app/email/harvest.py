"""Candidate sending domains read from a code scan's tree (spec §7); nothing is looked up.

A post-inventory step (contract R74): byte-level text matching over the inventory's readable
files, like the inventory's framework hints. Nothing is parsed as code, imported or executed,
and no name is resolved: `normalise_domain(live=True)` only applies the outbound policy's
pure name rules, so reserved names are dropped. Every pattern is linear: `[ \\t]` instead of
`\\s`, every quantifier bounded, and at most `MAX_ANCHORS_PER_LINE` anchors are followed per
line. Only domains are kept; a local part is never stored.
"""

import os
import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from app.email.model import clean_text
from app.email.names import NameRefused, is_under, normalise_domain, registrable
from app.intake.inventory import FileInfo
from app.intake.workspace import fs_path
from app.jobs.hooks import PostInventoryContext

HARVEST_MAX_FILES = 2000
HARVEST_MAX_BYTES = 4 * 1024 * 1024
HARVEST_FILE_HEAD = 256 * 1024
MAX_DOMAINS = 10
MAX_EVIDENCE = 3
HARVEST_SOFT_DEADLINE_S = 2.5
MAX_ANCHORS_PER_LINE = 32
FILE_SHOWN_MAX = 300

MAILBOX_PROVIDERS: frozenset[str] = frozenset(
    (
        "gmail.com googlemail.com outlook.com hotmail.com live.com msn.com yahoo.com ymail.com "
        "icloud.com me.com mac.com aol.com proton.me protonmail.com pm.me gmx.com gmx.de "
        "gmx.net web.de mail.ru yandex.ru yandex.com qq.com 163.com 126.com zohomail.com "
        "fastmail.com hey.com tutanota.com"
    ).split()
)
SENDING_PLATFORMS: frozenset[str] = frozenset(
    (
        "sendgrid.net sendgrid.com mailgun.org mailgun.net amazonses.com amazonaws.com "
        "sparkpostmail.com mandrillapp.com mailchimp.com mcsv.net postmarkapp.com mtasv.net "
        "resend.dev brevo.com sendinblue.com mailjet.com vercel.app herokuapp.com netlify.app "
        "github.io pages.dev web.app firebaseapp.com appspot.com onrender.com fly.dev "
        "railway.app supabase.co azurewebsites.net cloudfront.net"
    ).split()
)
PLACEHOLDER_DOMAINS: frozenset[str] = frozenset(
    (
        "domain.com yourdomain.com your-domain.com mydomain.com company.com yourcompany.com "
        "email.com mail.com test.com foo.com bar.com acme.com website.com site.com"
    ).split()
)
PLACEHOLDER_WORDS = ("xxx", "changeme", "placeholder")
TEMPLATE_MARKERS = ("${", "{{", "<%", "%s", "%(", "<domain>", "{domain}")
TEMPLATE_LOOKBACK = 40

# Provider hints pick the DKIM selector order only; they never name a candidate domain.
# The names are the keys of `selectors.PROVIDER_SELECTORS` (M6-B13 asserts they match).
PROVIDER_HINTS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(rx, re.I), name)
    for rx, name in (
        (r"smtp\.sendgrid\.net|@sendgrid/mail", "sendgrid"),
        (r"mailgun", "mailgun"),
        (r"smtp\.gmail\.com|googlemail", "google"),
        (r"smtp\.office365\.com|outlook", "microsoft"),
        (
            r"email-smtp\.[a-z0-9-]{1,40}\.amazonaws\.com|@aws-sdk/client-ses"
            r"|boto3\.client\([ \t]{0,8}[\"']ses(?:v2)?[\"']",
            "ses",
        ),
        (r"smtp\.postmarkapp\.com", "postmark"),
        (r"smtp\.resend\.com|[\"']resend[\"']|\bimport[ \t]{1,8}resend\b", "resend"),
        (r"smtp\.zoho\.[a-z]{2,6}", "zoho"),
        (r"mandrillapp", "mandrill"),
    )
)

EXCLUDED_DIRS = frozenset(
    (
        "node_modules vendor .git dist build .next coverage __pycache__ site-packages tests test "
        "__tests__ spec fixtures examples docs"
    ).split()
)
EXCLUDED_FILES = frozenset(
    (
        "package-lock.json yarn.lock pnpm-lock.yaml poetry.lock uv.lock pipfile.lock "
        "composer.lock gemfile.lock go.sum"
    ).split()
)
EXCLUDED_PREFIXES = ("license", "authors", "contributors", "changelog")
EXCLUDED_SUFFIXES = (".md", ".min.js")
DOTENV_SUFFIXES = (".env", ".env.example", ".env.sample")
CONFIG_PY_PREFIXES = ("settings", "config", "conf")
CONFIG_EXTS = frozenset((".toml", ".ini", ".cfg", ".yaml", ".yml", ".json"))
CONFIG_DIR_EXTS = frozenset((".js", ".ts"))
SOURCE_EXTS = frozenset(".py .js .mjs .cjs .ts .tsx .jsx .php .rb .go .java .kt .dart".split())
MAIL_CONTEXT_LINES = 3

_DOM = r"(?P<dom>[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8})(?![\w-])"
_ADDRESS = r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@" + _DOM
# An address starting within N characters of an anchor's end (`match` at the anchor's end).
_ADDRESS_WITHIN_200 = re.compile(r"[^\n]{0,200}?" + _ADDRESS)
_ADDRESS_WITHIN_80 = re.compile(r"[^\n]{0,80}?<?" + _ADDRESS)

_KEY_PREFIX = r"(?<![A-Za-z0-9_])(?P<key>(?:[A-Za-z][A-Za-z0-9]{0,30}_){0,3}"
_KEY_END = r")(?![A-Za-z0-9_])[\"']?[ \t]{0,8}[:=][ \t]{0,8}"
_ADDRESS_KEYS = (
    r"(?:MAIL|EMAIL|SMTP|SENDGRID|MAILGUN|POSTMARK|RESEND|SES|SPARKPOST|BREVO|MAILJET)_?"
    r"(?:DEFAULT_)?(?:FROM_ADDRESS|FROM_EMAIL|FROM|SENDER|REPLY_TO|USERNAME|USER)"
    r"|DEFAULT_FROM_EMAIL|SERVER_EMAIL|NOREPLY_EMAIL|SUPPORT_EMAIL|CONTACT_EMAIL"
)
_KEY_ADDRESS = re.compile(_KEY_PREFIX + "(?:" + _ADDRESS_KEYS + ")" + _KEY_END, re.I)
_KEY_DOMAIN = re.compile(
    _KEY_PREFIX + r"(?:MAILGUN|MAIL|EMAIL|SENDING)_DOMAIN" + _KEY_END + r"[\"']?" + _DOM, re.I
)
_SENDER = re.compile(
    r"\bfrom[\"']?[ \t]{0,8}[:=][ \t]{0,8}[\"'`]"
    r"|[\"']From[\"'][ \t]{0,8}\][ \t]{0,8}="
    r"|\bsender[\"']?[ \t]{0,8}[:=]"
    r"|\bfrom_email[ \t]{0,8}="
    r"|\bsetFrom[ \t]{0,8}\("
    r"|->from[ \t]{0,8}\("
    r"|\bsend_mail[ \t]{0,8}\(",
    re.I,
)
_HEADER = re.compile(r"(?:[\"'`]|\\n)[ \t]{0,4}From:[ \t]{0,8}")  # a header inside a literal
_PACKAGE_AUTHOR = re.compile(r"\"author\"[ \t]{0,8}:[ \t]{0,8}\"")
_PACKAGE_EMAIL = re.compile(r"\"email\"[ \t]{0,8}:[ \t]{0,8}\"")
_PACKAGE_AUTHOR_KEY = re.compile(r"\"author\"")
_MAIL_CONTEXT = re.compile(
    r"(?:mail|smtp|sendgrid|mailgun|nodemailer|postmark|resend|ses|email)", re.I
)

KIND_CONFIDENCE = {
    "key": "high",
    "domain_key": "high",
    "sender": "medium",
    "header": "medium",
    "package": "low",
}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class _Row:
    rank: int
    file: str
    line: int
    kind: str
    key: str | None


def _scope(rel_path: str, language: str | None) -> str | None:
    """`dotenv`, `config`, `package`, `source` or None (out of scope or excluded)."""
    parts = rel_path.split("/")
    lower = parts[-1].lower()
    dirs = [part.lower() for part in parts[:-1]]
    if any(part in EXCLUDED_DIRS for part in dirs):
        return None
    if (
        lower in EXCLUDED_FILES
        or lower.startswith(EXCLUDED_PREFIXES)
        or lower.endswith(EXCLUDED_SUFFIXES)
    ):
        return None
    if (
        language == "dotenv"
        or lower == ".env"
        or lower.startswith(".env.")
        or lower.endswith(DOTENV_SUFFIXES)
    ):
        return "dotenv"
    if lower == "package.json":
        return "package"
    ext = os.path.splitext(lower)[1]
    if ext == ".py" and lower.startswith(CONFIG_PY_PREFIXES):
        return "config"
    if ext in CONFIG_EXTS or (ext in CONFIG_DIR_EXTS and "config" in dirs):
        return "config"
    return "source" if ext in SOURCE_EXTS else None


def _templated(line: str, start: int, end: int) -> bool:
    window = line[max(0, start - TEMPLATE_LOOKBACK) : end]
    return any(marker in window for marker in TEMPLATE_MARKERS)


class _Harvest:
    def __init__(self) -> None:
        self.rows: dict[str, dict[tuple[str, int], _Row]] = {}
        self.providers: set[str] = set()
        self._kept: dict[str, str | None] = {}

    def keep(self, raw: str) -> str | None:
        """The candidate's normalised name, or None when §7.4 drops it."""
        if raw in self._kept:
            return self._kept[raw]
        name: str | None
        try:
            name = normalise_domain(raw, live=True)
        except NameRefused:
            name = None
        if name is not None:
            reg = registrable(name)
            if (
                name in MAILBOX_PROVIDERS
                or reg in MAILBOX_PROVIDERS
                or any(is_under(name, platform) for platform in SENDING_PLATFORMS)
                or name in PLACEHOLDER_DOMAINS
                or reg in PLACEHOLDER_DOMAINS
                or any(word in name for word in PLACEHOLDER_WORDS)
            ):
                name = None
        self._kept[raw] = name
        return name

    def add(self, raw: str, file: str, line_no: int, kind: str, key: str | None) -> None:
        name = self.keep(raw)
        if name is None:
            return
        row = _Row(CONFIDENCE_RANK[KIND_CONFIDENCE[kind]], file, line_no, kind, key)
        rows = self.rows.setdefault(name, {})
        seen = rows.get((file, line_no))
        if seen is None or row.rank < seen.rank:
            rows[(file, line_no)] = row

    def hints(self, text: str) -> None:
        for rx, name in PROVIDER_HINTS:
            if name not in self.providers and rx.search(text):
                self.providers.add(name)

    def read_lines(self, text: str, file: str, scope: str) -> None:
        lines = text.split("\n")
        context = [bool(_MAIL_CONTEXT.search(line)) for line in lines] if scope == "source" else []
        author = (
            [bool(_PACKAGE_AUTHOR_KEY.search(line)) for line in lines] if scope == "package" else []
        )
        for index, line in enumerate(lines):
            if "@" not in line and "domain" not in line.lower():
                continue
            low = max(0, index - MAIL_CONTEXT_LINES)
            if scope == "source" and not any(context[low : index + 1]):
                continue
            self._read_line(line, file, index + 1, scope, any(author[low : index + 1]))

    def _read_line(self, line: str, file: str, line_no: int, scope: str, author: bool) -> None:
        budget = MAX_ANCHORS_PER_LINE
        anchors: list[tuple[re.Pattern[str], re.Pattern[str], str]] = [
            (_KEY_ADDRESS, _ADDRESS_WITHIN_200, "key"),
            (_SENDER, _ADDRESS_WITHIN_200, "sender"),
            (_HEADER, _ADDRESS_WITHIN_80, "header"),
        ]
        if scope == "package":
            anchors.append((_PACKAGE_AUTHOR, _ADDRESS_WITHIN_200, "package"))
            if author:
                anchors.append((_PACKAGE_EMAIL, _ADDRESS_WITHIN_200, "package"))
        for index, (anchor, address, kind) in enumerate(anchors):
            for found in anchor.finditer(line):
                budget -= 1
                if budget < 0:
                    return
                hit = address.match(line, found.end())
                if hit is not None and not _templated(line, hit.start("dom") - 1, hit.end()):
                    key = found.group("key") if kind == "key" else None
                    self.add(hit.group("dom"), file, line_no, kind, key)
            if index == 0:  # key = domain ranks with key = address, before the sender calls
                for found in _KEY_DOMAIN.finditer(line):
                    budget -= 1
                    if budget < 0:
                        return
                    if not _templated(line, found.start("dom"), found.end("dom")):
                        self.add(found.group("dom"), file, line_no, "domain_key", found["key"])

    def result(self) -> list[dict]:
        providers = sorted(self.providers)
        out: list[dict] = []
        for name, by_line in self.rows.items():
            rows = sorted(by_line.values(), key=lambda r: (r.rank, r.file, r.line))
            out.append(
                {
                    "domain": name,
                    "registrable": registrable(name),
                    "confidence": KIND_CONFIDENCE[rows[0].kind],
                    "evidence": [
                        {"file": r.file, "line": r.line, "kind": r.kind, "key": r.key}
                        for r in rows[:MAX_EVIDENCE]
                    ],
                    "count": len(rows),
                    "providers": list(providers),
                }
            )
        out.sort(key=lambda d: (CONFIDENCE_RANK[d["confidence"]], -d["count"], d["domain"]))
        return out[:MAX_DOMAINS]


def harvest(
    src: Path,
    files: Sequence[FileInfo],
    *,
    check: Callable[[], None],
    clock: Callable[[], float] = time.monotonic,
) -> list[dict]:
    """Candidate sending domains in `files` (inventory order), best first; no lookups.

    Reads at most `HARVEST_MAX_FILES` in-scope files and `HARVEST_MAX_BYTES` in total, the
    first `HARVEST_FILE_HEAD` bytes of each; stops after `HARVEST_SOFT_DEADLINE_S` and returns
    what was found. `check()` runs before every file (it raises `ScanCancelled`).
    """
    state = _Harvest()
    root = fs_path(src)
    started = clock()
    read_files = 0
    read_bytes = 0
    for info in files:
        check()
        if info.skipped_reason is not None:
            continue
        scope = _scope(info.rel_path, info.language)
        if scope is None:
            continue
        if clock() - started >= HARVEST_SOFT_DEADLINE_S:
            break
        if read_files >= HARVEST_MAX_FILES or read_bytes >= HARVEST_MAX_BYTES:
            break
        want = min(HARVEST_FILE_HEAD, HARVEST_MAX_BYTES - read_bytes)
        try:
            with open(os.path.join(root, *info.rel_path.split("/")), "rb") as fh:
                data = fh.read(want)
        except OSError:
            continue
        read_files += 1
        read_bytes += len(data)
        text = data.decode("utf-8", "replace")
        state.hints(text)
        state.read_lines(text, clean_text(info.rel_path, FILE_SHOWN_MAX), scope)
    return state.result()


def harvest_step(ctx: PostInventoryContext) -> dict[str, object]:
    """The `email_domains` post-inventory step (R74): one info event when something is found."""
    found = harvest(ctx.src, ctx.files, check=ctx.check)
    if found:
        n = len(found)
        noun = "domain" if n == 1 else "domains"
        ctx.events.log("inventory", f"Found {n} possible sending {noun} (nothing was looked up)")
    return {"email_domains": found}
