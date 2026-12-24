// Express app with every guard and limiter form, written for VibeScan's golden fixtures.
const csrf = require('csurf');
const express = require('express');
const passport = require('passport');
const rateLimit = require('express-rate-limit');

const requireAuth = require('./middleware/requireAuth');

const app = express();
const globalLimiter = rateLimit({ windowMs: 60000, max: 300 });
const loginLimiter = rateLimit({ windowMs: 60000, max: 5 });

app.use(express.urlencoded({ extended: false }));
app.use(csrf());
app.use(globalLimiter);

app.post('/login', loginLimiter, passport.authenticate('local'), (req, res) => {
  res.json({ ok: true });
});

app.get('/api/reports', passport.authenticate('jwt', { session: false }), (req, res) => {
  res.json([]);
});

app.use(requireAuth);
app.use('/api/users', require('./routes/users'));
app.use('/api/notes', require('./routes/notes'));

app.listen(3000, '127.0.0.1');
