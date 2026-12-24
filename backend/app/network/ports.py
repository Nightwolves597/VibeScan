"""The curated 57-port plan (spec §6.1), the never-send list and the per-scan port order."""

import random
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class PortSpec:
    port: int
    service: str
    family: str
    speaks_first: bool
    tls: bool
    id_probe: str | None
    connect_only: bool
    http: bool
    custom: bool = False


FAMILIES = ("remote", "files", "mail", "web", "database", "queue", "infra", "debug_ai")

# Connect only, nothing read or written, whatever the plan says: printers print what they
# receive (9100, 515, 631), debugpy (5678), Modbus (502), S7 (102), BACnet (47808), DNP3 (20000).
NEVER_SEND_PORTS = frozenset({9100, 515, 631, 5678, 502, 102, 47808, 20000})

_SPEAKS_FIRST = frozenset({21, 22, 23, 25, 110, 143, 465, 587, 993, 995, 3306, 5900})
_TLS = frozenset({443, 465, 993, 995, 2376, 6443, 8443, 10250})
_CONNECT_ONLY = frozenset({445, 1433, 1521, 3389, 5672, 5678, 9092, 27017})
_HTTP_OUTSIDE_WEB = frozenset({5601, 9001, 15672})
_ID_PROBES: dict[int, str] = {
    21: "ftp_feat",
    25: "smtp_ehlo",
    587: "smtp_ehlo",
    110: "pop3_capa",
    143: "imap_capability",
    5432: "pg_sslrequest",
    6379: "redis_ping",
    11211: "memcached_version",
    1234: "http:lmstudio",
    2375: "http:docker",
    2379: "http:etcd",
    5984: "http:couchdb",
    6333: "http:qdrant",
    7474: "http:neo4j",
    8086: "http:influxdb",
    8123: "http:clickhouse",
    8200: "http:vault",
    8500: "http:consul",
    8888: "http:jupyter",
    9090: "http:prometheus",
    9200: "http:elasticsearch",
    9229: "http:inspector",
    11434: "http:ollama",
    2376: "tls_http:docker",
    6443: "tls_http:kube",
    10250: "tls_http:kubelet",
}

_TABLE: dict[str, tuple[tuple[int, str], ...]] = {
    "remote": ((22, "ssh"), (23, "telnet"), (3389, "rdp"), (5900, "vnc")),
    "files": ((21, "ftp"), (445, "smb")),
    "mail": (
        (25, "smtp"),
        (110, "pop3"),
        (143, "imap"),
        (465, "smtps"),
        (587, "submission"),
        (993, "imaps"),
        (995, "pop3s"),
    ),
    "web": (
        (80, "http"),
        (443, "https"),
        (3000, "http"),
        (4200, "http"),
        (5000, "http"),
        (5173, "http"),
        (7860, "gradio"),
        (8000, "http"),
        (8080, "http"),
        (8081, "http"),
        (8443, "https"),
        (8501, "streamlit"),
        (8888, "jupyter"),
        (9000, "http"),
    ),
    "database": (
        (1433, "mssql"),
        (1521, "oracle"),
        (3306, "mysql"),
        (5432, "postgres"),
        (5984, "couchdb"),
        (6333, "qdrant"),
        (6379, "redis"),
        (7474, "neo4j"),
        (8086, "influxdb"),
        (8123, "clickhouse"),
        (9200, "elasticsearch"),
        (11211, "memcached"),
        (27017, "mongodb"),
    ),
    "queue": ((5672, "amqp"), (9092, "kafka"), (15672, "rabbitmq-management")),
    "infra": (
        (2375, "docker"),
        (2376, "docker-tls"),
        (2379, "etcd"),
        (5601, "kibana"),
        (6443, "kube-apiserver"),
        (8200, "vault"),
        (8500, "consul"),
        (9001, "minio-console"),
        (9090, "prometheus"),
        (10250, "kubelet"),
    ),
    "debug_ai": (
        (1234, "lm-studio"),
        (5678, "debugpy"),
        (9229, "node-inspector"),
        (11434, "ollama"),
    ),
}


def _spec(port: int, service: str, family: str) -> PortSpec:
    return PortSpec(
        port=port,
        service=service,
        family=family,
        speaks_first=port in _SPEAKS_FIRST,
        tls=port in _TLS,
        id_probe=_ID_PROBES.get(port),
        connect_only=port in _CONNECT_ONLY,
        http=family == "web" or port in _HTTP_OUTSIDE_WEB,
    )


PORT_PLAN: tuple[PortSpec, ...] = tuple(
    _spec(port, service, family) for family in FAMILIES for port, service in _TABLE[family]
)


def plan_ports(custom: Sequence[int], *, seed: str) -> list[PortSpec]:
    """Plan ports family by family, each family shuffled by a seeded RNG, then the custom ports.

    Shuffling within a family keeps services of one kind from being hit back-to-back; the seed
    makes the order reproducible for one scan. A custom port already in the plan is not repeated.
    """
    ordered: list[PortSpec] = []
    for family in FAMILIES:
        members = [spec for spec in PORT_PLAN if spec.family == family]
        random.Random(f"{seed}:{family}").shuffle(members)
        ordered.extend(members)
    planned = {spec.port for spec in PORT_PLAN}
    seen: set[int] = set()
    for port in custom:
        if port in planned or port in seen:
            continue
        seen.add(port)
        ordered.append(
            PortSpec(
                port, "unknown", "custom", False, False, None, port in NEVER_SEND_PORTS, False, True
            )
        )
    return ordered
