The TLS certificate on {host}:{port} is self-signed, so browsers cannot verify it and people learn to click through warnings, which is exactly what an attacker needs.

1. Use a certificate from a public CA (Let's Encrypt is free) for public names.
2. For devices on your own network, create a small local CA, install its root on your computers (Windows: Manage computer certificates > Trusted Root Certification Authorities) and issue the device's certificate from it.
