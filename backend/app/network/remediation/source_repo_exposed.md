Version-control files are served by {host}:{port}. With them anyone can rebuild your source code and its history, including secrets that were ever committed.

1. Deploy the build output only, not the working copy with its .git or .svn folder.
2. Deny dot-paths in the web server config (nginx `location ~ /\. ` with `deny all;`, IIS request filtering for hidden segments).
3. Delete stray .DS_Store files from the web root.
4. Rotate any secret that was ever committed to the repository.
