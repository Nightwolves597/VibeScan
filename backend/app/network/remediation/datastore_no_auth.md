{service} on {host}:{port} answered a harmless identification request without asking for a password. Anyone who can reach this port can read, change or delete everything it stores, and some data stores can be abused to run commands on the machine.

1. Turn authentication on: Redis `requirepass` (or ACLs), Elasticsearch `xpack.security.enabled: true`, a CouchDB admin user, a Qdrant API key, etcd client certificates, Memcached SASL.
2. Bind the service to 127.0.0.1 when only local programs use it (Redis `bind 127.0.0.1`, Memcached `-l 127.0.0.1`).
3. Block port {port} from other machines. In Windows Defender Firewall (Windows Security > Firewall & network protection > Advanced settings > Inbound Rules), add a rule that blocks TCP port {port} or allows it only from the addresses that need it. On Linux use ufw (`sudo ufw deny {port}/tcp`) or the router's firewall.
4. Treat the stored data as possibly read or changed by someone else: rotate secrets kept in it and restore from a backup you trust if anything looks wrong.
