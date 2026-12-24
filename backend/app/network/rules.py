"""The forty read-only network rules (spec §8.2): category, CWE, the three severity columns.

`severity` is `(loopback, private, public)`; `None` means the rule does not fire in that column
("—" in the spec). `confidence` is the rule's default (the mapper adjusts a few, spec §8.1).
`phase` names the phase whose re-probe of the port can prove the issue gone (carry-forward).
"""

from dataclasses import dataclass

RULE_PREFIX = "vibescan.net."
RESOLVING_PHASES = ("net_ports", "net_services", "net_http", "net_tls", "net_ratelimit")

Severity = str | None


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    cwe: str | None
    severity: tuple[Severity, Severity, Severity]
    confidence: str
    phase: str


def rule_id(name: str) -> str:
    return RULE_PREFIX + name


_E, _P, _A, _R = "exposure", "protocols", "api_auth", "rate_limit"
_PORTS, _SVC, _HTTP, _TLS, _RL = RESOLVING_PHASES

_ROWS: tuple[Rule, ...] = (
    Rule("db_port_exposed", _E, "CWE-1327", ("info", "high", "critical"), "medium", _PORTS),
    Rule("datastore_no_auth", _E, "CWE-306", ("low", "critical", "critical"), "high", _SVC),
    Rule("container_api_exposed", _E, "CWE-306", ("low", "critical", "critical"), "high", _HTTP),
    Rule("remote_debugger_exposed", _E, "CWE-489", ("low", "critical", "critical"), "high", _HTTP),
    Rule("admin_console_exposed", _E, "CWE-1327", ("info", "medium", "high"), "high", _HTTP),
    Rule("debug_endpoint_exposed", _E, "CWE-215", ("info", "high", "high"), "high", _HTTP),
    Rule("secret_file_exposed", _E, "CWE-538", ("low", "critical", "critical"), "high", _HTTP),
    Rule("source_repo_exposed", _E, "CWE-527", ("info", "high", "high"), "high", _HTTP),
    Rule("backup_file_exposed", _E, "CWE-530", ("low", "critical", "critical"), "high", _HTTP),
    Rule("metrics_exposed", _E, "CWE-200", ("info", "medium", "medium"), "high", _HTTP),
    Rule("directory_listing", _E, "CWE-548", ("info", "medium", "medium"), "high", _HTTP),
    Rule("remote_access_exposed", _E, "CWE-1327", ("info", "medium", "high"), "medium", _PORTS),
    Rule("local_ai_exposed", _E, "CWE-306", ("info", "medium", "high"), "high", _HTTP),
    Rule("infra_port_exposed", _E, "CWE-1327", ("info", "medium", "high"), "medium", _PORTS),
    Rule("listener_all_interfaces", _E, "CWE-1327", (None, "low", None), "medium", _PORTS),
    Rule("listeners_loopback", _E, None, ("info", None, None), "high", _PORTS),
    Rule("version_disclosed", _E, "CWE-200", ("info", "info", "low"), "high", _SVC),
    Rule("telnet_exposed", _P, "CWE-319", ("info", "high", "critical"), "high", _SVC),
    Rule("ftp_plaintext", _P, "CWE-319", ("info", "high", "high"), "high", _SVC),
    Rule("smtp_no_starttls", _P, "CWE-319", ("info", "medium", "medium"), "high", _SVC),
    Rule("mail_plaintext", _P, "CWE-319", ("info", "medium", "medium"), "high", _SVC),
    Rule("db_no_tls", _P, "CWE-319", ("info", "medium", "high"), "high", _SVC),
    Rule("http_login_plaintext", _P, "CWE-319", ("info", "high", "high"), "high", _HTTP),
    Rule("http_no_https_redirect", _P, "CWE-319", (None, "low", "low"), "high", _HTTP),
    Rule("hsts_missing", _P, "CWE-319", (None, None, "low"), "high", _HTTP),
    Rule("tls_legacy_protocol", _P, "CWE-757", ("info", "medium", "medium"), "high", _TLS),
    Rule("tls_weak_cipher", _P, "CWE-327", ("low", "high", "high"), "high", _TLS),
    Rule("tls_no_forward_secrecy", _P, "CWE-327", ("info", "low", "low"), "high", _TLS),
    Rule("tls_cert_expired", _P, "CWE-298", ("info", "medium", "high"), "high", _TLS),
    Rule("tls_cert_expiring", _P, "CWE-298", ("info", "low", "medium"), "high", _TLS),
    Rule("tls_cert_self_signed", _P, "CWE-295", ("info", "low", "medium"), "high", _TLS),
    Rule("tls_cert_untrusted", _P, "CWE-295", ("info", "low", "medium"), "high", _TLS),
    Rule("tls_hostname_mismatch", _P, "CWE-297", ("info", "medium", "medium"), "high", _TLS),
    Rule("tls_weak_key", _P, "CWE-326", ("info", "medium", "medium"), "high", _TLS),
    Rule("tls_sha1_signature", _P, "CWE-328", ("info", "medium", "medium"), "high", _TLS),
    Rule("api_docs_public", _A, "CWE-200", ("info", "low", "medium"), "high", _HTTP),
    Rule("graphql_explorer_public", _A, "CWE-200", ("info", "low", "medium"), "high", _HTTP),
    Rule("admin_api_unauth", _A, "CWE-306", ("low", "high", "high"), "low", _HTTP),
    Rule("no_rate_limit_observed", _R, "CWE-307", ("low", "medium", "medium"), "low", _RL),
    Rule("rate_limit_present", _R, "CWE-307", ("info", "info", "info"), "high", _RL),
)

RULES: dict[str, Rule] = {r.name: r for r in _ROWS}

# Title templates; the mapper fills {service} {location} {path} {keys} {grade} with escaped text.
TITLES: dict[str, str] = {
    "db_port_exposed": "{service} database port is open on {location}",
    "datastore_no_auth": "{service} on {location} answers without a password",
    "container_api_exposed": "{service} API on {location} answers without authentication",
    "remote_debugger_exposed": "A remote debugger ({service}) is reachable on {location}",
    "admin_console_exposed": "Admin console ({service}) is reachable on {location}",
    "debug_endpoint_exposed": "Debug endpoint {path} is reachable on {location}",
    "secret_file_exposed": "Secrets file {path} ({keys}) is served on {location}",
    "source_repo_exposed": "Source repository file {path} is served on {location}",
    "backup_file_exposed": "Backup file {path} is downloadable from {location}",
    "metrics_exposed": "Metrics ({service}) are readable without a password on {location}",
    "directory_listing": "Directory listing is turned on at {location}",
    "remote_access_exposed": "Remote access ({service}) is reachable on {location}",
    "local_ai_exposed": "Local AI server ({service}) is reachable on {location}",
    "infra_port_exposed": "Infrastructure service {service} is reachable on {location}",
    "listener_all_interfaces": "{service} on {location} listens on every network interface",
    "listeners_loopback": "Services that only this computer can reach ({keys})",
    "version_disclosed": "{service} on {location} tells visitors its version",
    "telnet_exposed": "Telnet answers on {location}",
    "ftp_plaintext": "FTP on {location} sends passwords and files without encryption",
    "smtp_no_starttls": "Mail server on {location} does not offer encryption (STARTTLS)",
    "mail_plaintext": "{service} on {location} does not offer encryption",
    "db_no_tls": "{service} on {location} does not offer encrypted connections",
    "http_login_plaintext": "Login page on {location} is served without HTTPS",
    "http_no_https_redirect": "{location} does not send visitors to HTTPS",
    "hsts_missing": "HTTPS site on {location} does not set HSTS",
    "tls_legacy_protocol": "{location} still accepts TLS 1.0 or 1.1 (grade {grade})",
    "tls_weak_cipher": "{location} accepts broken TLS ciphers (grade {grade})",
    "tls_no_forward_secrecy": "{location} accepts TLS without forward secrecy (grade {grade})",
    "tls_cert_expired": "TLS certificate on {location} is not valid now (grade {grade})",
    "tls_cert_expiring": "TLS certificate on {location} expires soon (grade {grade})",
    "tls_cert_self_signed": "TLS certificate on {location} is self-signed (grade {grade})",
    "tls_cert_untrusted": "TLS certificate on {location} is not trusted (grade {grade})",
    "tls_hostname_mismatch": "TLS certificate on {location} is for another name (grade {grade})",
    "tls_weak_key": "TLS certificate on {location} has a weak key (grade {grade})",
    "tls_sha1_signature": "TLS certificate on {location} is signed with SHA-1 (grade {grade})",
    "api_docs_public": "API documentation is public at {location}",
    "graphql_explorer_public": "GraphQL explorer is public at {location}",
    "admin_api_unauth": "API route {path} on {location} lists users without logging in",
    "no_rate_limit_observed": "No login rate limit seen on {location}",
    "rate_limit_present": "Login on {location} is rate limited",
}
