The TLS certificate on {host}:{port} is issued for other names than {host}. Clients that check names will refuse it, and people who click through cannot tell an impostor from the real server.

1. Issue a certificate whose Subject Alternative Names include {host}.
2. Or connect to the device by a name the certificate already lists.
