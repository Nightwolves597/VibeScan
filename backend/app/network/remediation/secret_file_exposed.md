A file of secrets is served to anyone by {host}:{port}. VibeScan read only the key names, never the values, but anyone else can download the whole file, including {keys}.

1. Stop serving the project folder: point the web server at the build or public folder only.
2. Move the .env file outside the web root and deny dot-files in the server config (nginx `location ~ /\. ` with `deny all;`, IIS request filtering for hidden segments).
3. Rotate every key in the file now, starting with {keys}: assume they are already known.
4. Check your logs for downloads of the file.
