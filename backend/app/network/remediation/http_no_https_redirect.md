{host} serves HTTPS, but port {port} answers plain HTTP instead of sending visitors to HTTPS. People who type the address without https:// stay on the unencrypted site.

1. Make every request on port 80 redirect to the same path on https:// (nginx `return 301 https://$host$request_uri;`, IIS URL Rewrite "HTTP to HTTPS").
2. Then add HSTS on the HTTPS site.
