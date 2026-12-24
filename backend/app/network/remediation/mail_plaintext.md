{service} on {host}:{port} does not offer an encrypted upgrade, so mail passwords and messages travel in clear text.

1. Turn on TLS (STARTTLS / STLS) with a valid certificate.
2. Prefer the TLS ports (993 for IMAP, 995 for POP3) and disable the plain ones.
