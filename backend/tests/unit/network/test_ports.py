from app.network.ports import FAMILIES, NEVER_SEND_PORTS, PORT_PLAN, plan_ports

EXPECTED = {
    "remote": [22, 23, 3389, 5900],
    "files": [21, 445],
    "mail": [25, 110, 143, 465, 587, 993, 995],
    "web": [80, 443, 3000, 4200, 5000, 5173, 7860, 8000, 8080, 8081, 8443, 8501, 8888, 9000],
    "database": [1433, 1521, 3306, 5432, 5984, 6333, 6379, 7474, 8086, 8123, 9200, 11211, 27017],
    "queue": [5672, 9092, 15672],
    "infra": [2375, 2376, 2379, 5601, 6443, 8200, 8500, 9001, 9090, 10250],
    "debug_ai": [1234, 5678, 9229, 11434],
}


def test_the_plan_is_the_57_curated_ports():
    assert len(PORT_PLAN) == 57 == len({p.port for p in PORT_PLAN})
    assert {f: sorted(p.port for p in PORT_PLAN if p.family == f) for f in FAMILIES} == EXPECTED
    assert {p.port for p in PORT_PLAN if p.tls} == {443, 465, 993, 995, 2376, 6443, 8443, 10250}
    assert {p.port for p in PORT_PLAN if p.connect_only} == {
        445,
        1433,
        1521,
        3389,
        5672,
        5678,
        9092,
        27017,
    }
    assert {p.port for p in PORT_PLAN if p.speaks_first} == {
        21,
        22,
        23,
        25,
        110,
        143,
        465,
        587,
        993,
        995,
        3306,
        5900,
    }
    assert NEVER_SEND_PORTS == {9100, 515, 631, 5678, 502, 102, 47808, 20000}


def test_plan_ports_shuffles_within_families_and_appends_custom_ports():
    a, b = plan_ports([8080, 9100, 31337], seed="s1"), plan_ports([8080, 9100, 31337], seed="s1")
    assert [p.port for p in a] == [p.port for p in b] and len(a) == 59
    assert [p.family for p in a][:4] == ["remote"] * 4
    custom = {p.port: p for p in a if p.custom}
    assert (
        set(custom) == {9100, 31337}
        and custom[9100].connect_only
        and not custom[31337].connect_only
    )


def test_http_and_id_probe_columns():
    by_port = {p.port: p for p in PORT_PLAN}
    web = {p.port for p in PORT_PLAN if p.family == "web"}
    assert {p.port for p in PORT_PLAN if p.http} == web | {5601, 9001, 15672}
    probes = {p.port: p.id_probe for p in PORT_PLAN if p.id_probe}
    assert probes == {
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
    assert not any(p.custom for p in PORT_PLAN)
    assert by_port[22].service == "ssh" and by_port[27017].service == "mongodb"


def test_plan_ports_orders_families_and_seeds_each_shuffle():
    a = plan_ports([], seed="s1")
    families = [p.family for p in a]
    assert families == sorted(families, key=FAMILIES.index)
    assert sorted(p.port for p in a) == sorted(p.port for p in PORT_PLAN)
    seeds = {tuple(p.port for p in plan_ports([], seed=f"s{i}")) for i in range(8)}
    assert len(seeds) > 1


def test_custom_ports_keep_their_order_and_never_duplicate_plan_ports():
    plan = plan_ports([31337, 22, 502], seed="x")
    custom = [p for p in plan if p.custom]
    assert [p.port for p in custom] == [31337, 502]
    assert all(p.family == "custom" and p.service == "unknown" for p in custom)
    assert all(not (p.http or p.tls or p.speaks_first) and p.id_probe is None for p in custom)
    assert [p.connect_only for p in custom] == [False, True]
    assert [p.port for p in plan].count(22) == 1
