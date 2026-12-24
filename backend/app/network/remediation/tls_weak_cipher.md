The TLS service on {host}:{port} accepts broken ciphers (RC4, 3DES, NULL, EXPORT or anonymous). Traffic protected by them can be decrypted or tampered with.

1. Use a modern cipher profile such as Mozilla's "intermediate" configuration.
2. Windows/IIS: remove RC4, 3DES and NULL suites under SCHANNEL\Ciphers or with IIS Crypto.
