The infrastructure service {service} on {host}:{port} is reachable from other machines. Queues and cluster services often trust whoever connects, and VibeScan does not try to log in to check.

1. Keep it on a private network or bind it to 127.0.0.1.
2. Turn on its authentication and access control (RabbitMQ users without the default guest, Kafka SASL and ACLs, Consul and Vault ACLs and TLS, etcd client certificates).
3. Restrict port {port}. In Windows Defender Firewall (Windows Security > Firewall & network protection > Advanced settings > Inbound Rules), add a rule that blocks TCP port {port} or allows it only from the addresses that need it. On Linux use ufw (`sudo ufw deny {port}/tcp`) or the router's firewall.
