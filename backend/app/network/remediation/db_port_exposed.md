The {service} database port {port} on {host} accepts connections from other machines. VibeScan did not try to log in, so it cannot tell whether a password is required; an open database port is the first thing an attacker looks for, and weak or default passwords are common.

1. If only programs on the same computer use the database, bind it to 127.0.0.1 (for example `listen_addresses = 'localhost'` in postgresql.conf, `bind-address = 127.0.0.1` in my.cnf, `bind_ip = 127.0.0.1` in mongod.cfg) and restart the service.
2. Otherwise allow the port only from the machines that need it. In Windows Defender Firewall (Windows Security > Firewall & network protection > Advanced settings > Inbound Rules), add a rule that blocks TCP port {port} or allows it only from the addresses that need it. On Linux use ufw (`sudo ufw deny {port}/tcp`) or the router's firewall.
3. Make sure the database requires a strong password and that the default accounts are disabled.
