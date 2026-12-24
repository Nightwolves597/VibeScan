The TLS certificate on {host}:{port} uses a key that is too short (RSA under 2048 bits or an elliptic curve under 256 bits). Short keys can be broken with enough computing power.

1. Create a new key of RSA 2048 bits or more, or EC P-256, and re-issue the certificate.
2. Install the new certificate and retire the old key.
