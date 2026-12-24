Metrics or status data from {service} on {host}:{port} are readable without a password. They reveal internal names, versions, paths and traffic that help an attacker plan.

1. Put the metrics behind authentication or serve them on a private listener (127.0.0.1 or an internal network).
2. Prometheus and Consul: enable their authentication or ACLs, or restrict port {port}. In Windows Defender Firewall (Windows Security > Firewall & network protection > Advanced settings > Inbound Rules), add a rule that blocks TCP port {port} or allows it only from the addresses that need it. On Linux use ufw (`sudo ufw deny {port}/tcp`) or the router's firewall.
