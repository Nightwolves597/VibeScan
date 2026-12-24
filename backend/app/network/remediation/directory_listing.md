The web server on {host}:{port} lists the files in a folder. Listings make it easy to find backups, configuration files and anything else that was not meant to be linked.

1. Turn directory listing off: nginx `autoindex off;`, Apache `Options -Indexes`, IIS Directory Browsing > Disable, Python `http.server` should not be used to serve real sites.
2. Remove files from the folder that should not be public.
