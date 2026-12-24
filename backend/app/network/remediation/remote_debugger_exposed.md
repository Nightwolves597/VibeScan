A debugger ({service}) on {host}:{port} is reachable from the network. Debuggers are made to run any code you give them, so anyone who can connect can take over the program and usually the machine.

1. Turn the debugger off outside development: no `--inspect` flags for Node in production, `debug=False` for Flask/Werkzeug, no debugpy listener left in the code.
2. When you do debug, bind it to 127.0.0.1 only (`node --inspect=127.0.0.1:9229`, `debugpy.listen(("127.0.0.1", 5678))`, `flask run --host 127.0.0.1`).
3. Jupyter: keep token or password authentication on and start it with `--ip 127.0.0.1`.
4. Block port {port} from other machines. In Windows Defender Firewall (Windows Security > Firewall & network protection > Advanced settings > Inbound Rules), add a rule that blocks TCP port {port} or allows it only from the addresses that need it. On Linux use ufw (`sudo ufw deny {port}/tcp`) or the router's firewall.
