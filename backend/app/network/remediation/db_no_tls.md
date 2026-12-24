{service} on {host}:{port} does not offer encrypted connections. Passwords and query results travel in clear text between the application and the database.

1. Enable TLS on the database (PostgreSQL `ssl = on` with a certificate; MySQL `require_secure_transport = ON`).
2. Make clients insist on it (`sslmode=require` or stricter, `ssl-mode=REQUIRED`).
3. Keep the port private so traffic does not cross untrusted networks.
