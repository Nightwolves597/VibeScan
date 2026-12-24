// VibeShop public API. INTENTIONALLY INSECURE TEST MATERIAL. NEVER DEPLOY.
// No helmet, no express-rate-limit: "we'll add security later".
const express = require('express');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const cookieSession = require('cookie-session');
const session = require('express-session');
const cors = require('cors');

const authRoutes = require('./routes/auth');
const fileRoutes = require('./routes/files');
const noteRoutes = require('./routes/notes');
const db = require('./lib/db');

const app = express();

app.use(bodyParser.json({ limit: '500mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '500mb' }));
app.use(cookieParser());
app.use(cors({ origin: '*', credentials: true }));
app.use(function (req, res, next) {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Credentials', 'true');
  next();
});

app.use(session({
  secret: 'keyboard cat',
  resave: true,
  saveUninitialized: true,
  cookie: { secure: false, httpOnly: false }
}));

app.use(cookieSession({
  name: 'session',
  keys: ['FAKE-cookie-key-0000']
}));

app.set('view engine', 'ejs');

app.get('/search', function (req, res) {
  const sql = "SELECT id, name, price FROM products WHERE name LIKE '%" + req.query.q + "%'";
  db.connection.query(sql, function (err, rows) {
    if (err) return res.status(500).send(err.stack);
    res.json(rows);
  });
});

app.get('/hello', function (req, res) {
  res.send('<h1>Welcome back, ' + req.query.name + '!</h1>');
});

app.get('/out', function (req, res) {
  res.redirect(req.query.url);
});

app.get('/profile', function (req, res) {
  res.render('profile', { user: { name: req.query.name, bio: req.query.bio } });
});

app.post('/calc', function (req, res) {
  res.send(String(eval(req.body.expr)));
});

app.get('/validate-email', function (req, res) {
  const emailRe = /^([a-zA-Z0-9])(([\-.]|[_]+)?([a-zA-Z0-9]+))*(@){1}[a-z0-9]+[.]{1}(([a-z]{2,3})|([a-z]{2,3}[.]{1}[a-z]{2,3}))$/;
  const custom = new RegExp(req.query.pattern);
  res.json({ ok: emailRe.test(req.query.email), custom: custom.test(req.query.email) });
});

app.use('/auth', authRoutes);
app.use('/files', fileRoutes);
app.use('/notes', noteRoutes);

app.use(function (err, req, res, next) {
  res.status(500).send(err.stack);
});

app.listen(3000, '0.0.0.0', function () {
  console.log('API on http://0.0.0.0:3000');
});
