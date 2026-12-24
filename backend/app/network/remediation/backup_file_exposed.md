A database backup or database file can be downloaded from {host}:{port}. VibeScan only asked for its headers, but anyone can fetch the whole file with every row and password hash in it.

1. Delete backups and database files from the web root and keep them in a folder the web server does not serve.
2. Rotate the credentials and secrets stored in the database.
3. Check the server logs for earlier downloads of the file.
