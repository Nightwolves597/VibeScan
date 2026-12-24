"""Observations -> `FindingDraft`s for the forty network rules (spec §8, plan decisions 4 and 9).

Pure: no I/O except reading the remediation templates once. Every rule fires at most once per
`(port, path)`; every discovered string is escaped before it reaches a title, snippet, evidence
value or remediation. Subjects are keyed by `target_key`, never by the address, so a device that
moved to another address keeps its findings' identity.
"""

import functools
import hashlib
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.findings.categories import CATEGORY_META, Category
from app.findings.schema import FindingDraft
from app.netpolicy import Scope
from app.network.observations import HttpObs, HttpPath, PortObs, RateLimitObs, TargetObs, TlsObs
from app.network.ports import PORT_PLAN
from app.network.rules import RULE_PREFIX, RULES, TITLES, Rule, rule_id
from app.textcheck import FORBIDDEN_CONTROLS

SUBJECT_MAX = 300
SUBJECT_HEAD = 283  # + "#" + 16 hex = SUBJECT_MAX (plan decision 4, R94)
TEXT_MAX = 200
REMEDIATION_DIR = Path(__file__).with_name("remediation")

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_COLUMNS: tuple[Scope, ...] = ("loopback", "private", "public")

_PLAN = {p.port: p for p in PORT_PLAN}
_DB_PORTS = frozenset(p.port for p in PORT_PLAN if p.family == "database")
_DB_SERVICES = frozenset(p.service for p in PORT_PLAN if p.family == "database")
_STRONGER_THAN_DB = frozenset(
    {
        "datastore_no_auth",
        "container_api_exposed",
        "remote_debugger_exposed",
        "admin_console_exposed",
    }
)
_AUTH_REQUIRED_REDIS = frozenset({"noauth", "denied"})  # -NOAUTH, -DENIED (protected mode)
_IDENTIFIED_REDIS = frozenset({"pong", *_AUTH_REQUIRED_REDIS})  # "other" is not Redis
_PLACEHOLDER = re.compile(r"\{(host|port|service|keys)\}")
_DEFAULTS = {"host": "this device", "port": "this port", "service": "this service"}
_DEFAULT_KEYS = "every key the file lists"
_DIGIT = re.compile(r"\d")

SERVICE_NAMES = {
    "amqp": "AMQP (RabbitMQ)",
    "clickhouse": "ClickHouse",
    "consul": "Consul",
    "couchdb": "CouchDB",
    "debugpy": "debugpy",
    "docker": "Docker",
    "docker-tls": "Docker (TLS)",
    "elasticsearch": "Elasticsearch",
    "etcd": "etcd",
    "ftp": "FTP",
    "http": "Web server",
    "https": "Web server",
    "imap": "IMAP",
    "imaps": "IMAPS",
    "influxdb": "InfluxDB",
    "jupyter": "Jupyter",
    "kafka": "Kafka",
    "kibana": "Kibana",
    "kube-apiserver": "Kubernetes API",
    "kubelet": "Kubelet",
    "lm-studio": "LM Studio",
    "memcached": "Memcached",
    "minio-console": "MinIO console",
    "mongodb": "MongoDB",
    "mssql": "SQL Server",
    "mysql": "MySQL",
    "neo4j": "Neo4j",
    "node-inspector": "Node inspector",
    "ollama": "Ollama",
    "oracle": "Oracle",
    "pop3": "POP3",
    "pop3s": "POP3S",
    "postgres": "PostgreSQL",
    "prometheus": "Prometheus",
    "qdrant": "Qdrant",
    "rabbitmq-management": "RabbitMQ management",
    "rdp": "Remote Desktop (RDP)",
    "redis": "Redis",
    "smb": "Windows file sharing (SMB)",
    "smtp": "SMTP",
    "smtps": "SMTPS",
    "ssh": "SSH",
    "submission": "SMTP submission",
    "telnet": "Telnet",
    "vault": "Vault",
    "vnc": "VNC",
}

# Landing signatures of the root page (M5-B08 ROOT_SIGNATURES) -> rule, display name.
_LANDINGS: dict[str, tuple[str, str]] = {
    "django_debug": ("debug_endpoint_exposed", "Django debug page"),
    "laravel_debug": ("debug_endpoint_exposed", "Laravel debug page"),
    "werkzeug_debugger": ("remote_debugger_exposed", "Werkzeug debugger"),
    "directory_listing": ("directory_listing", "Directory listing"),
    "gradio": ("local_ai_exposed", "Gradio"),
    "streamlit": ("local_ai_exposed", "Streamlit"),
    **{
        name: ("admin_console_exposed", label)
        for name, label in (
            ("phpmyadmin", "phpMyAdmin"),
            ("adminer", "Adminer"),
            ("pgadmin", "pgAdmin"),
            ("grafana", "Grafana"),
            ("jenkins", "Jenkins"),
            ("kibana", "Kibana"),
            ("rabbitmq", "RabbitMQ management"),
            ("minio", "MinIO console"),
            ("portainer", "Portainer"),
        )
    },
}

# Exposed well-known paths (spec §6.5) -> rule; `None` defers to the signature.
_PATH_RULES: dict[str, str] = {
    **dict.fromkeys(("/.env", "/.env.local", "/.env.production"), "secret_file_exposed"),
    **dict.fromkeys(
        ("/.git/HEAD", "/.git/config", "/.svn/entries", "/.DS_Store"), "source_repo_exposed"
    ),
    **dict.fromkeys(
        ("/docs", "/openapi.json", "/swagger-ui/", "/redoc", "/swagger.json", "/v3/api-docs"),
        "api_docs_public",
    ),
    "/api-docs": "api_docs_public",
    **dict.fromkeys(("/graphql", "/graphiql"), "graphql_explorer_public"),
    **dict.fromkeys(
        (
            "/actuator",
            "/actuator/env",
            "/actuator/heapdump",
            "/__debug__/",
            "/server-status",
            "/debug/pprof/",
            "/_profiler",
            "/telescope",
            "/phpinfo.php",
            "/elmah.axd",
        ),
        "debug_endpoint_exposed",
    ),
    **dict.fromkeys(
        ("/admin", "/phpmyadmin/", "/adminer.php", "/console", "/h2-console", "/manager/html"),
        "admin_console_exposed",
    ),
    "/wp-admin/": "admin_console_exposed",
    "/metrics": "metrics_exposed",
    **dict.fromkeys(("/api/users", "/api/admin"), "admin_api_unauth"),
    **dict.fromkeys(("/backup.sql", "/db.sqlite3"), "backup_file_exposed"),
}
# A signature wins over the path's default rule (a Werkzeug console is a debugger, not an admin
# tool) and maps paths the table does not list.
_SIGNATURE_RULES: dict[str, str] = {
    "werkzeug_debugger": "remote_debugger_exposed",
    "directory_listing": "directory_listing",
    "dotenv": "secret_file_exposed",
    "git_head": "source_repo_exposed",
    "git_config": "source_repo_exposed",
    "openapi": "api_docs_public",
    "swagger_ui": "api_docs_public",
    "graphql_explorer": "graphql_explorer_public",
    "prometheus_metrics": "metrics_exposed",
    "actuator_env": "debug_endpoint_exposed",
}
_CRITICAL_DEBUG = frozenset({"/actuator/env", "/actuator/heapdump"})
_NO_LOGIN = "__no_login__"  # resolved per column in _severity: private high, public critical


# --- text helpers --------------------------------------------------------------------------------


def _escape_char(ch: str) -> str:
    code = ord(ch)
    if code < 0x100:
        return f"\\x{code:02x}"
    if code < 0x10000:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def escape_text(value: object, limit: int | None = None) -> str:
    """`value` as text with control and bidi characters escaped (`\\xNN` / `\\uNNNN`), cut to
    `limit` characters (the last one becomes "…")."""
    text = FORBIDDEN_CONTROLS.sub(lambda m: _escape_char(m.group()), str(value))
    if limit is not None and len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def _clip(text: str, limit: int = TEXT_MAX) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def subject_for(target_key: str, port: int, path: str, discriminator: str = "") -> str:
    """`f"{target_key}:{port}{path}"` (+ `#discriminator`), capped at 300 characters: a longer
    one keeps its first 283 characters, then `#` and the first 16 hex of its sha1."""
    subject = f"{target_key}:{port}{path}" + (f"#{discriminator}" if discriminator else "")
    if len(subject) <= SUBJECT_MAX:
        return subject
    return subject[:SUBJECT_HEAD] + "#" + hashlib.sha1(subject.encode()).hexdigest()[:16]


def _address(ip: str) -> str:
    return f"[{ip}]" if ":" in ip else ip


@functools.cache
def _template(name: str) -> str:
    return (REMEDIATION_DIR / f"{name}.md").read_text(encoding="utf-8").strip()


def render_remediation(name: str, values: Mapping[str, str]) -> str:
    """`remediation/<name>.md` with `{host}` `{port}` `{service}` `{keys}` filled with escaped
    values (sensible words when one is missing). First paragraph = why, the rest = fix."""

    def fill(m: re.Match[str]) -> str:
        key = m.group(1)
        raw = values.get(key)
        if raw is None or raw == "":
            return _DEFAULT_KEYS if key == "keys" else _DEFAULTS[key]
        return escape_text(raw, TEXT_MAX)

    return _PLACEHOLDER.sub(fill, _template(name))


# --- severity ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class MapContext:
    target_key: str
    host: str | None
    scope: Scope
    this_machine: bool


def _column(scope: Scope, bind: str | None) -> Scope:
    if bind == "exposed":
        return "private"
    if bind == "loopback":
        return "loopback"
    return scope


def severity_for(
    rule: Rule, scope: Scope, *, bind: str | None = None, raise_to: str | None = None
) -> str | None:
    """The rule's severity in the column for `scope` (this computer: an `exposed` bind reads the
    private column, a `loopback` bind the loopback one). `raise_to` lifts a non-loopback,
    non-None value to at least that severity; it never lowers one."""
    column = _column(scope, bind)
    severity = rule.severity[_COLUMNS.index(column)]
    if (
        severity is not None
        and raise_to is not None
        and column != "loopback"
        and RANK[raise_to] > RANK[severity]
    ):
        return raise_to
    return severity


# --- hits ----------------------------------------------------------------------------------------


@dataclass
class _Hit:
    name: str
    path: str = ""
    observed: list[str] = field(default_factory=list)
    service: str | None = None  # display override (a console's product name)
    raise_to: str | None = None
    set_to: str | None = None  # replaces a non-loopback, non-None severity (lowering variants)
    confidence: str | None = None
    probe: str | None = None
    http: HttpObs | None = None
    http_path: HttpPath | None = None
    tls: TlsObs | None = None
    keys: list[str] | None = None
    key_count: int | None = None


def _identified(p: PortObs) -> bool:
    """The protocol was positively recognised (spec §8.2 "H when identified"). A negative fact
    (`es_open: False`, `redis: "other"`, Qdrant `open: False`, `silent`) is not identification."""
    f = p.facts
    return bool(
        p.product
        or p.version
        or f.get("es_open")  # 200 with `cluster_name`
        or "couch_admin_party" in f  # set only after a CouchDB welcome body
        or f.get("redis") in _IDENTIFIED_REDIS
        or f.get("memcached_version")
        or "pg_ssl" in f
        or "mysql_ssl" in f
    )


def _is_db(p: PortObs) -> bool:
    return p.port in _DB_PORTS or p.service in _DB_SERVICES


def _auth_confirmed(p: PortObs) -> bool:
    """The service showed it needs a password (spec §8.2: only "auth not confirmed" ports; §6.4
    "401 = secured": the HTTP identifications record `auth_required` on a 401/403)."""
    return p.facts.get("auth_required") is True or p.facts.get("redis") in _AUTH_REQUIRED_REDIS


def _service_hits(p: PortObs) -> Iterator[_Hit]:
    f, svc, port = p.facts, p.service, p.port
    probe = _PLAN[port].id_probe if port in _PLAN else None
    if f.get("redis") == "pong":
        yield _Hit("datastore_no_auth", observed=["PING → +PONG"], probe=probe)
    if f.get("memcached_version"):
        yield _Hit(
            "datastore_no_auth",
            observed=[f"version → VERSION {f['memcached_version']}"],
            probe=probe,
        )
    if f.get("es_open"):
        yield _Hit("datastore_no_auth", observed=["GET / → 200 cluster info"], probe=probe)
    if f.get("couch_admin_party"):
        yield _Hit("datastore_no_auth", observed=["GET /_all_dbs → 200"], probe=probe)
    if f.get("open") and (port == 6333 or svc == "qdrant"):
        yield _Hit("datastore_no_auth", observed=["GET /collections → 200"], probe=probe)
    if f.get("etcd_open"):
        yield _Hit("datastore_no_auth", observed=["GET /version → 200 without TLS"], probe=probe)
    if f.get("docker_open"):
        engine = f.get("engine_version")
        seen = ["GET /_ping → OK"] + ([f"engine {engine}"] if engine else [])
        yield _Hit("container_api_exposed", observed=seen, probe=probe)
    if f.get("kubelet_pods_status") == 200:
        yield _Hit("container_api_exposed", observed=["GET /pods → 200"], probe=probe)
    if f.get("inspector_open"):
        yield _Hit("remote_debugger_exposed", observed=["GET /json/version → 200"], probe=probe)
    if f.get("jupyter_no_token"):
        yield _Hit("remote_debugger_exposed", observed=["GET /api/kernels → 200"], probe=probe)
    if port == 5678 or svc == "debugpy":
        yield _Hit("remote_debugger_exposed", observed=["port open"], confidence="medium")
    if f.get("local_ai"):
        yield _Hit("local_ai_exposed", observed=["model server answered"], probe=probe)
    if f.get("api_open") and (port in (8500, 9090) or svc in ("consul", "prometheus")):
        yield _Hit("metrics_exposed", observed=["status API answered without a password"])
    if port in (3389, 445) or svc in ("rdp", "smb"):
        yield _Hit("remote_access_exposed", observed=["port open"])
    if port == 5900 or svc == "vnc":
        rfb = f.get("rfb")
        yield _Hit(
            "remote_access_exposed",
            observed=[f"RFB {rfb}" if rfb else "port open"],
            confidence="high" if rfb else None,
        )
    if port in (5672, 9092, 8500, 8200) or svc in ("amqp", "kafka", "consul", "vault"):
        yield _Hit("infra_port_exposed", observed=["port open"])
    if (port == 2379 or svc == "etcd") and not f.get("etcd_open"):
        yield _Hit("infra_port_exposed", observed=["port open"])
    if f.get("telnet"):
        yield _Hit("telnet_exposed", observed=["Telnet negotiation or login prompt"])
    if "auth_tls" in f:
        tls_offered = bool(f["auth_tls"])
        yield _Hit(
            "ftp_plaintext",
            observed=["FEAT → AUTH TLS offered" if tls_offered else "FEAT → no AUTH TLS"],
            set_to="low" if tls_offered else None,
            probe=probe,
        )
    smtp = port in (25, 587) or svc in ("smtp", "submission")
    if smtp and f.get("starttls") is False:
        clear = bool(f.get("auth_clear"))
        yield _Hit(
            "smtp_no_starttls",
            observed=["EHLO → no STARTTLS"] + (["AUTH offered before TLS"] if clear else []),
            raise_to="high" if clear else None,
            probe=probe,
        )
    if f.get("stls") is False:
        yield _Hit("mail_plaintext", observed=["CAPA → no STLS"], probe=probe)
    if (port == 143 or svc == "imap") and f.get("starttls") is False:
        yield _Hit("mail_plaintext", observed=["CAPABILITY → no STARTTLS"], probe=probe)
    if f.get("pg_ssl") == "N":
        yield _Hit("db_no_tls", observed=["SSLRequest → N"], probe=probe)
    if f.get("mysql_ssl") is False:
        yield _Hit("db_no_tls", observed=["greeting without the SSL flag"])


def _versions(p: PortObs) -> list[str]:
    seen: list[str] = []
    if p.version and _DIGIT.search(p.version):
        seen.append(" ".join(x for x in (p.product, p.version) if x))
    if p.http is not None and p.http.status is not None:
        for header, value in (("Server", p.http.server), ("X-Powered-By", p.http.x_powered_by)):
            if value and _DIGIT.search(value):
                seen.append(f"{header}: {value}")
    return seen


def _path_rule(hp: HttpPath) -> str | None:
    by_signature = _SIGNATURE_RULES.get(hp.signature or "")
    if by_signature in ("remote_debugger_exposed", "directory_listing"):
        return by_signature
    return _PATH_RULES.get(hp.path) or by_signature


def _http_hits(p: PortObs, target: TargetObs) -> Iterator[_Hit]:
    h = p.http
    if h is None or h.status is None:  # the root failed: nothing to say about this service
        return
    if h.landing in _LANDINGS:
        name, label = _LANDINGS[h.landing]
        no_login = name == "admin_console_exposed" and h.status == 200 and not h.password_form
        yield _Hit(
            name,
            path="/",
            observed=[f"GET / → {h.status} {label}"],
            service=label,
            raise_to=_NO_LOGIN if no_login else None,
            http=h,
            probe="GET /",
        )
    if h.scheme == "http" and h.password_form:
        yield _Hit(
            "http_login_plaintext",
            path="/",
            observed=["password field on an http:// page"],
            http=h,
            probe="GET /",
        )
    if h.scheme == "https" and not h.hsts:
        yield _Hit("hsts_missing", observed=["no Strict-Transport-Security"], http=h, probe="GET /")
    if p.port == 80 and h.scheme == "http" and not _redirects_to_https(h) and _serves_https(target):
        yield _Hit(
            "http_no_https_redirect",
            observed=[f"GET / → {h.status}, no redirect to https"],
            http=h,
            probe="GET /",
        )
    for hp in h.paths:
        if hp.cls != "exposed":
            continue
        name = _path_rule(hp)
        if name is None:
            continue
        yield from _path_hit(name, hp, h)


def _path_hit(name: str, hp: HttpPath, h: HttpObs) -> Iterator[_Hit]:
    shown = f"{hp.method} {hp.path} → {hp.status}" + (f" {hp.signature}" if hp.signature else "")
    hit = _Hit(name, path=hp.path, observed=[shown], http=h, http_path=hp, probe=hp.method)
    if name == "secret_file_exposed":
        count = hp.extra.get("keys")
        if isinstance(count, int) and count < 2:
            return
        hit.key_count = count if isinstance(count, int) else None
        hit.keys = [str(k) for k in hp.extra.get("key_names") or []]
    elif name == "source_repo_exposed" and hp.path == "/.DS_Store":
        hit.set_to = "medium"
    elif name == "debug_endpoint_exposed" and hp.path in _CRITICAL_DEBUG:
        hit.raise_to = "critical"
    elif name == "admin_console_exposed" and hp.status == 200:
        if hp.extra.get("password_form") is False:
            hit.raise_to = _NO_LOGIN
    yield hit


def _redirects_to_https(h: HttpObs) -> bool:
    if h.status is None or not 300 <= h.status < 400:
        return False
    return not (h.location or "").lower().startswith("http://")


def _serves_https(target: TargetObs) -> bool:
    p = target.ports.get(443)
    return (
        p is not None
        and p.state == "open"
        and p.http is not None
        and p.http.scheme == "https"
        and p.http.status is not None
    )


def _not_yet_valid(not_before: str) -> bool:
    try:
        start = datetime.fromisoformat(not_before.replace("Z", "+00:00"))
    except ValueError:
        return False
    if start.tzinfo is None:
        start = start.replace(tzinfo=UTC)
    return start > datetime.now(UTC)


def _tls_hits(p: PortObs) -> Iterator[_Hit]:
    t = p.tls
    if t is None or t.grade == "?":  # not assessed (cap, handshake or SNI failure)
        return

    def hit(name: str, seen: str, **kw: Any) -> _Hit:
        return _Hit(name, observed=[seen], tls=t, probe="tls", **kw)

    legacy = [
        v
        for k, v in (("tls1_0", "TLS 1.0"), ("tls1_1", "TLS 1.1"))
        if t.versions.get(k) == "offered"
    ]
    if legacy:
        yield hit("tls_legacy_protocol", " and ".join(legacy) + " offered")
    if t.weak.get("broken") == "offered":
        yield hit("tls_weak_cipher", "RC4/3DES/NULL/EXPORT/anonymous cipher accepted")
    if t.weak.get("static_rsa") == "offered":
        yield hit("tls_no_forward_secrecy", "static-RSA key exchange accepted")
    c = t.cert
    if c is None:
        return
    if c.days_left < 0:
        yield hit("tls_cert_expired", f"expired {-c.days_left} days ago ({c.not_after})")
    elif _not_yet_valid(c.not_before):
        yield hit("tls_cert_expired", f"not valid before {c.not_before}", set_to="medium")
    elif c.days_left < 30:
        yield hit(
            "tls_cert_expiring",
            f"expires in {c.days_left} days ({c.not_after})",
            raise_to="medium" if c.days_left < 14 else None,
        )
    if c.self_signed:
        yield hit("tls_cert_self_signed", f"self-signed: {c.subject}")
    elif c.trusted is False:
        yield hit("tls_cert_untrusted", f"chain does not verify (issuer {c.issuer})")
    if c.name_ok is False:
        yield hit("tls_hostname_mismatch", "certificate names: " + ", ".join(c.sans[:5]))
    bits = c.key_bits
    kind = c.key.split(" ", 1)[0].upper() if c.key else ""
    if bits is not None and kind == "RSA" and bits < 2048:
        yield hit("tls_weak_key", c.key, raise_to="high" if bits < 1024 else None)
    elif bits is not None and kind == "EC" and bits < 256:
        yield hit("tls_weak_key", c.key)
    if (c.sig_hash or "").lower() == "sha1":
        yield hit("tls_sha1_signature", "signature hash sha1")


def _port_hits(p: PortObs, target: TargetObs) -> list[_Hit]:
    hits = [*_service_hits(p), *_http_hits(p, target), *_tls_hits(p)]
    seen_versions = _versions(p)
    if seen_versions:
        hits.append(_Hit("version_disclosed", observed=seen_versions, http=p.http))
    stronger = any(h.name in _STRONGER_THAN_DB for h in hits)
    if _is_db(p) and not stronger and not _auth_confirmed(p):
        identified = _identified(p)
        hits.append(
            _Hit(
                "db_port_exposed",
                observed=["protocol answered" if identified else "port open"],
                confidence="high" if identified else "medium",
            )
        )
    return hits


# --- drafts --------------------------------------------------------------------------------------


def _severity(rule: Rule, hit: _Hit, ctx: MapContext, bind: str | None) -> str | None:
    column = _column(ctx.scope, bind)
    if hit.raise_to == _NO_LOGIN:
        raise_to = "critical" if column == "public" else "high"
    else:
        raise_to = hit.raise_to
    severity = severity_for(rule, ctx.scope, bind=bind, raise_to=raise_to)
    if severity is not None and hit.set_to is not None and column != "loopback":
        severity = hit.set_to
    return severity


def _owasp(category: str) -> str | None:
    return CATEGORY_META[Category(category)]["owasp"] or None


def _service_name(p: PortObs | None, hit: _Hit) -> str:
    if hit.service:
        return hit.service
    if p is None:
        return "Login page"
    if p.product:
        return p.product
    return SERVICE_NAMES.get(p.service, p.service if p.service != "unknown" else f"Port {p.port}")


def _headers(h: HttpObs) -> dict[str, Any]:
    out: dict[str, Any] = {"hsts": h.hsts}
    if h.server:
        out["server"] = escape_text(h.server, TEXT_MAX)
    if h.x_powered_by:
        out["x_powered_by"] = escape_text(h.x_powered_by, TEXT_MAX)
    return out


def _tls_evidence(t: TlsObs) -> dict[str, Any]:
    out: dict[str, Any] = {"grade": t.grade}
    if t.negotiated.get("version"):
        out["version"] = escape_text(t.negotiated["version"], 40)
    if t.negotiated.get("cipher"):
        out["cipher"] = escape_text(t.negotiated["cipher"], 120)
    if t.cert is not None:
        c = t.cert
        cert = {
            "subject": escape_text(c.subject, TEXT_MAX),
            "issuer": escape_text(c.issuer, TEXT_MAX),
            "not_before": c.not_before,
            "not_after": c.not_after,
            "days_left": c.days_left,
            "key": escape_text(c.key, 40),
            "sig_hash": c.sig_hash,
            "self_signed": c.self_signed,
            "trusted": c.trusted,
            "name_ok": c.name_ok,
        }
        out["cert"] = {k: v for k, v in cert.items() if v is not None}
    return out


def _build(
    hit: _Hit,
    ctx: MapContext,
    ip: str,
    port: int,
    p: PortObs | None,
    *,
    severity: str,
    subject: str,
    location: str,
    scheme: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> FindingDraft:
    rule = RULES[hit.name]
    service = escape_text(_service_name(p, hit), 80)
    path = escape_text(hit.path, 120)
    shown_location = escape_text(location, 160)
    keys_text = ""
    if hit.key_count is not None:
        keys_text = f"{hit.key_count} keys"
    elif hit.keys:
        keys_text = f"{len(hit.keys)} keys"
    else:
        keys_text = "several keys"
    grade = hit.tls.grade if hit.tls is not None else ""
    title = TITLES[hit.name].format(
        service=service, location=shown_location, path=path, keys=keys_text, grade=grade
    )
    service_id = p.service if p is not None else "http"
    observed = [escape_text(o, TEXT_MAX) for o in hit.observed]
    snippet = f"{_address(ip)}:{port}{path} {service_id} → " + "; ".join(observed)
    host_value = ctx.host or ip
    remediation = render_remediation(
        hit.name,
        {
            "host": host_value,
            "port": str(port),
            "service": _service_name(p, hit),
            "keys": ", ".join(hit.keys or []),
        },
    )
    evidence: dict[str, Any] = {
        "kind": "network",
        "subject": subject,
        "location": shown_location,
        "target_key": ctx.target_key,
        "host": ctx.host,
        "ip": ip,
        "port": port,
        "scheme": scheme,
        "path": path or None,
        "observed": observed,
        "probe": hit.probe,
    }
    if p is not None:
        evidence.update(
            service=escape_text(p.service, 80),
            product=escape_text(p.product, 80) if p.product else None,
            version=escape_text(p.version, 80) if p.version else None,
            banner=escape_text(p.banner, TEXT_MAX) if p.banner else None,
            bind=p.bind,
            process=escape_text(p.process, 120) if p.process else None,
        )
        if scheme is None and p.http is not None:
            evidence["scheme"] = p.http.scheme
    if hit.http_path is not None:
        evidence.update(method=hit.http_path.method, status=hit.http_path.status)
    elif hit.http is not None:
        evidence.update(method="GET", status=hit.http.status)
    if hit.http is not None:
        evidence["headers"] = _headers(hit.http)
    if hit.tls is not None:
        evidence["tls"] = _tls_evidence(hit.tls)
    if extra:
        evidence.update(extra)
    evidence = {k: v for k, v in evidence.items() if v is not None and v != []}
    return FindingDraft(
        category=rule.category,
        title=_clip(title),
        severity=severity,
        confidence=hit.confidence or rule.confidence,
        cwe=rule.cwe,
        owasp=_owasp(rule.category),
        file=None,
        line_start=None,
        line_end=None,
        snippet=_clip(snippet),
        context=[],
        evidence=evidence,
        remediation=remediation,
        source_tool="network",
        rule_id=rule_id(hit.name),
        severity_static=severity,
    )


def _keep(
    drafts: dict[tuple[str, int, str], FindingDraft], key: tuple[str, int, str], d: FindingDraft
) -> None:
    old = drafts.get(key)
    if old is None or RANK[d.severity] > RANK[old.severity]:
        drafts[key] = d


def map_target(target: TargetObs, ctx: MapContext) -> list[FindingDraft]:
    """Every finding one target's observations support, at most one per rule × port × path."""
    drafts: dict[tuple[str, int, str], FindingDraft] = {}
    own = {lis.port: lis.own for lis in target.listeners if lis.own}
    fired_ports: set[int] = set()
    for p in sorted(target.ports.values(), key=lambda x: x.port):
        if p.state != "open":
            continue
        bind = p.bind if ctx.this_machine else None
        for hit in _port_hits(p, target):
            severity = _severity(RULES[hit.name], hit, ctx, bind)
            if severity is None:
                continue
            if p.port in own:
                severity = "info"  # VibeScan's own listeners never alarm (spec §6.7)
            path = hit.path
            location = f"{ctx.host or _address(target.ip)}:{p.port}{path}"
            d = _build(
                hit,
                ctx,
                target.ip,
                p.port,
                p,
                severity=severity,
                subject=subject_for(ctx.target_key, p.port, path),
                location=location,
            )
            _keep(drafts, (hit.name, p.port, path), d)
            fired_ports.add(p.port)
    if ctx.this_machine:
        for d in _listener_drafts(target, ctx, fired_ports, own):
            _keep(drafts, (d.rule_id.removeprefix(RULE_PREFIX), d.evidence["port"], ""), d)
    return list(drafts.values())


def _listener_drafts(
    target: TargetObs, ctx: MapContext, fired: set[int], own: Mapping[int, str]
) -> Iterator[FindingDraft]:
    exposed: dict[int, tuple[str, str | None]] = {}
    loopback: dict[int, tuple[str, str | None, str | None]] = {}
    for lis in target.listeners:
        if lis.bind == "exposed":
            exposed.setdefault(lis.port, (lis.ip, lis.process))
        else:
            loopback.setdefault(lis.port, (lis.ip, lis.process, lis.own))
    for p in target.ports.values():
        if p.bind == "exposed":
            exposed.setdefault(p.port, (target.ip, p.process))
        elif p.bind == "loopback":
            loopback.setdefault(p.port, ("127.0.0.1", p.process, own.get(p.port)))
    for port in sorted(exposed):
        if port in fired:
            continue
        ip, process = exposed[port]
        p = target.ports.get(port)
        hit = _Hit(
            "listener_all_interfaces",
            observed=[f"bound to {ip}" + (f" by {process}" if process else "")],
            service=process or None,
            probe="listeners",
        )
        severity = _severity(RULES[hit.name], hit, ctx, "exposed")
        if severity is None:
            continue
        if port in own:
            severity = "info"
        yield _build(
            hit,
            ctx,
            target.ip,
            port,
            p,
            severity=severity,
            subject=subject_for(ctx.target_key, port, ""),
            location=f"{_address(target.ip)}:{port}",
        )
    if not loopback:
        return
    entries = []
    for port in sorted(loopback):
        ip, process, label = loopback[port]
        entries.append(f"{port} {process or 'unknown'}" + (f" ({label})" if label else ""))
    hit = _Hit(
        "listeners_loopback",
        observed=[escape_text(e, 120) for e in entries[:60]],
        service="Loopback listeners",
        probe="listeners",
    )
    severity = _severity(RULES[hit.name], hit, ctx, "loopback")
    if severity is None:
        return
    d = _build(
        hit,
        ctx,
        "127.0.0.1",
        0,
        None,
        severity=severity,
        subject=subject_for(ctx.target_key, 0, "", "loopback"),
        location="127.0.0.1",
    )
    d.title = _clip(TITLES["listeners_loopback"].format(keys=f"{len(entries)} listening"))
    d.snippet = _clip("Loopback only: " + ", ".join(hit.observed))
    yield d


def map_rate_limit(rl: RateLimitObs | None, ctx: MapContext) -> list[FindingDraft]:
    """`limited` / `headers_only` -> rate_limit_present; `not_observed` -> no_rate_limit_observed
    (confidence low); `stopped` or no probe -> nothing."""
    if rl is None or rl.outcome == "stopped":
        return []
    if rl.outcome == "not_observed":
        name, confidence = "no_rate_limit_observed", None
        seen = f"{rl.requests} GETs of {rl.path}, none limited"
    elif rl.outcome in ("limited", "headers_only"):
        name = "rate_limit_present"
        confidence = "medium" if rl.outcome == "headers_only" else None
        if rl.first_429_at is not None:
            seen = f"limited at request {rl.first_429_at} of {rl.requests}"
        else:
            seen = f"limit headers on {rl.requests} GETs of {rl.path}"
    else:
        return []
    hit = _Hit(name, path=rl.path, observed=[seen], service="Login page", confidence=confidence)
    severity = _severity(RULES[name], hit, ctx, None)
    if severity is None:
        return []
    location = f"{ctx.host or _address(rl.ip)}:{rl.port}{rl.path}"
    extra: dict[str, Any] = {
        "method": "GET",
        "status": rl.statuses[-1] if rl.statuses else None,
        "rate_limit": {
            "outcome": rl.outcome,
            "requests": rl.requests,
            "statuses": rl.statuses[:20],
            "first_429_at": rl.first_429_at,
            "headers": [escape_text(h, 60) for h in rl.headers[:10]],
        },
        "probe": "rate_limit",
    }
    d = _build(
        hit,
        ctx,
        rl.ip,
        rl.port,
        None,
        severity=severity,
        subject=subject_for(ctx.target_key, rl.port, rl.path),
        location=location,
        scheme=rl.scheme,
        extra=extra,
    )
    d.snippet = _clip(
        f"{_address(rl.ip)}:{rl.port}{escape_text(rl.path, 120)} {rl.scheme} → {seen}"
    )
    return [d]
