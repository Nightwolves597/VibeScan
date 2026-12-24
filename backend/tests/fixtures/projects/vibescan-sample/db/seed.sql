-- VibeShop seed data. INTENTIONALLY INSECURE TEST MATERIAL. All values are FAKE.
CREATE TABLE users (id INT PRIMARY KEY, username VARCHAR(64), pw VARCHAR(128), is_admin BOOLEAN);
CREATE TABLE api_clients (id INT PRIMARY KEY, name VARCHAR(64), client_secret VARCHAR(128));

-- default admin, password "admin" (bcrypt-shaped placeholder, not a real hash of anything)
INSERT INTO users VALUES (1, 'admin', '$2b$12$FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE0', TRUE);
-- legacy MD5 rows imported from the old PHP site
INSERT INTO users VALUES (2, 'support', '21232f297a57a5a743894a0e4a801fc3', TRUE);

-- secret: FAKEseedSecretDoNotUse0000VibeScanSample8
INSERT INTO api_clients VALUES (1, 'mobile', 'FAKEseedSecretDoNotUse0000VibeScanSample8');

GRANT ALL PRIVILEGES ON *.* TO 'vibeshop'@'%' IDENTIFIED BY 'vibeshop';
