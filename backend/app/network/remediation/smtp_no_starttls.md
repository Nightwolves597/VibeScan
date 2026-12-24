The mail server on {host}:{port} does not offer STARTTLS, so mail and any login on this port travel without encryption. When it also offers AUTH before TLS, passwords are sent in clear.

1. Install a certificate and turn STARTTLS on (Postfix `smtpd_tls_security_level = may`, Exchange: assign the certificate to the SMTP service).
2. Offer AUTH only after TLS (Postfix `smtpd_tls_auth_only = yes`).
3. Have mail clients use port 587 with STARTTLS or 465 with TLS.
