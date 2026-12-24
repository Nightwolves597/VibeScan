A page with a password field is served over plain http:// by {host}:{port}. Anyone on the same network can read the password as it is typed and sent.

1. Serve the site over HTTPS only (a free certificate from Let's Encrypt, or a local CA for devices on your network).
2. Redirect every http:// request to https://.
