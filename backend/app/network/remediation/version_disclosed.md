{service} on {host}:{port} tells every visitor which software and version it runs. That lets attackers match it against known vulnerabilities without any effort.

1. Hide version strings: nginx `server_tokens off;`, Apache `ServerTokens Prod` and `ServerSignature Off`, PHP `expose_php = Off`, Express `app.disable("x-powered-by")`, OpenSSH `DebianBanner no` where available.
2. More important: keep {service} updated so the version it shows has no known holes.
