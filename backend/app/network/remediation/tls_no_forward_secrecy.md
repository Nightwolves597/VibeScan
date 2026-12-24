The TLS service on {host}:{port} accepts static-RSA key exchange. If the server's private key is ever stolen, recorded traffic from the past can be decrypted.

1. Offer only ECDHE (or DHE) key-exchange suites; Mozilla's "intermediate" profile does this.
