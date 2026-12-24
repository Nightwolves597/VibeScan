An admin console ({service}) is reachable on {host}:{port}. Admin tools are attacked with default and guessed passwords, and some answered without any login at all.

1. Remove admin tools you do not use (phpMyAdmin, Adminer, the Tomcat manager, the H2 console).
2. Make the rest reachable only from 127.0.0.1, your own network or a VPN, not from the internet.
3. Change every default password and turn on the tool's own login if it was off.
4. If the tool must stay reachable, restrict port {port}. In Windows Defender Firewall (Windows Security > Firewall & network protection > Advanced settings > Inbound Rules), add a rule that blocks TCP port {port} or allows it only from the addresses that need it. On Linux use ufw (`sudo ufw deny {port}/tcp`) or the router's firewall.
