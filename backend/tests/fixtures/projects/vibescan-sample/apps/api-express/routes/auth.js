// Login/signup/token routes. INTENTIONALLY INSECURE TEST MATERIAL.
const express = require('express');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const db = require('../lib/db');

const router = express.Router();
const JWT_SECRET = 'FAKEjwtSecretDoNotUse0000VibeScan1234';

router.post('/login', function (req, res) {
  // no rate limit, no lockout, no MFA
  const hash = crypto.createHash('md5').update(req.body.password).digest('hex');
  const sql = "SELECT * FROM users WHERE email = '" + req.body.email + "' AND pw = '" + hash + "'";
  db.connection.query(sql, function (err, rows) {
    if (err || !rows.length) return res.status(401).send('nope');
    const token = jwt.sign({ id: rows[0].id, email: rows[0].email, password: req.body.password }, 'FAKEjwtSecretDoNotUse0000VibeScan1234');
    res.cookie('token', token, { httpOnly: false, secure: false });
    res.json({ token: token });
  });
});

router.get('/me', function (req, res) {
  const token = req.headers.authorization;
  const user = jwt.verify(token, JWT_SECRET, { algorithms: ['none', 'HS256'] });
  res.json(user);
});

router.get('/peek', function (req, res) {
  res.json(jwt.decode(req.query.token));
});

router.post('/reset', function (req, res) {
  const resetToken = Math.random().toString(36).substring(2);
  const otp = crypto.pseudoRandomBytes(3).toString('hex');
  res.json({ sent: true, debugToken: resetToken, otp: otp });
});

module.exports = router;
