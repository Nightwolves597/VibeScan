Remote access ({service}) answers on {host}:{port}. Remote desktop and file-sharing ports are scanned constantly and attacked with guessed passwords and known vulnerabilities.

1. Allow it only from your own network or through a VPN; never forward this port on the router.
2. Windows: in Windows Defender Firewall keep the Remote Desktop and File and Printer Sharing rules on the Private profile only, and turn on Network Level Authentication for RDP.
3. Use strong passwords, keep the system updated and turn the service off when you do not use it.
4. In Windows Defender Firewall (Windows Security > Firewall & network protection > Advanced settings > Inbound Rules), add a rule that blocks TCP port {port} or allows it only from the addresses that need it. On Linux use ufw (`sudo ufw deny {port}/tcp`) or the router's firewall.
