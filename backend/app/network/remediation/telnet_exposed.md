Telnet answers on {host}:{port}. Telnet sends the user name, password and everything typed without encryption, and devices with Telnet on are a favourite target of botnets.

1. Turn Telnet off and use SSH instead (on Windows remove the Telnet Server feature; on routers and cameras disable it in the admin page).
2. Change the device's password, since it may have been sent in clear before.
3. Block port {port}. In Windows Defender Firewall (Windows Security > Firewall & network protection > Advanced settings > Inbound Rules), add a rule that blocks TCP port {port} or allows it only from the addresses that need it. On Linux use ufw (`sudo ufw deny {port}/tcp`) or the router's firewall.
