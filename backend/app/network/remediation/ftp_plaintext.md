FTP on {host}:{port} allows logins and file transfers without encryption. Anyone on the network path can read the password and the files; when TLS is only optional, clients may still skip it.

1. Prefer SFTP (file transfer over SSH) and turn plain FTP off.
2. If FTP must stay, require TLS for every login (FileZilla Server: "Require explicit FTP over TLS"; vsftpd: `force_local_logins_ssl=YES` and `force_local_data_ssl=YES`; IIS FTP: SSL Policy > Require SSL connections).
