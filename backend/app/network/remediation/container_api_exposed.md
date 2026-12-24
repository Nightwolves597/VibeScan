The {service} API on {host}:{port} answers without authentication. Whoever can reach it can start containers with access to the host's disk, which is the same as full control of the machine.

1. Docker: remove the `tcp://` entry from the daemon's hosts setting (Docker Desktop on Windows: Settings > General > untick "Expose daemon on tcp://localhost:2375 without TLS") and use the local pipe or socket instead.
2. If remote access is really needed, use TLS with client certificates on port 2376 only.
3. Kubelet: set `--anonymous-auth=false` and `--authorization-mode=Webhook`.
4. Block port {port} from other machines. In Windows Defender Firewall (Windows Security > Firewall & network protection > Advanced settings > Inbound Rules), add a rule that blocks TCP port {port} or allows it only from the addresses that need it. On Linux use ufw (`sudo ufw deny {port}/tcp`) or the router's firewall.
