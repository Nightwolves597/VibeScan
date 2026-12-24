The HTTPS site on {host}:{port} does not send Strict-Transport-Security. Without it a browser may still try plain HTTP first, which an attacker on the network can intercept.

1. Add the header `Strict-Transport-Security: max-age=31536000; includeSubDomains` to HTTPS responses once every page works over HTTPS.
