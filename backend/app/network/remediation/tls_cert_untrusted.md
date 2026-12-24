The TLS certificate on {host}:{port} does not chain to a trusted root. Often the server is missing the intermediate certificate, so some clients fail and others warn.

1. Serve the full chain (the leaf followed by every intermediate), e.g. nginx with `fullchain.pem` rather than `cert.pem`.
2. If the issuer is a private CA, install its root on every client that connects.
