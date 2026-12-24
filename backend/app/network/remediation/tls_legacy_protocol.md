The TLS service on {host}:{port} still accepts TLS 1.0 or 1.1. These versions have known weaknesses and are no longer accepted by modern browsers or standards.

1. Allow TLS 1.2 and 1.3 only (nginx `ssl_protocols TLSv1.2 TLSv1.3;`; Windows/IIS: disable TLS 1.0 and 1.1 under SCHANNEL\Protocols in the registry or with IIS Crypto).
2. Update old clients that still need TLS 1.0 instead of keeping it on.
