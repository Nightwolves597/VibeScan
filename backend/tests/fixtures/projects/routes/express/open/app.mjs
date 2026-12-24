// Intentionally vulnerable Express app written for VibeScan's golden fixtures. Never run it.
import cors from 'cors';
import express from 'express';
import session from 'express-session';

import notes from './routes/notes.mjs';
import users from './routes/users.cjs';

const app = express();
app.use(express.json());
app.use(cors({ origin: true, credentials: true }));
app.use(session({ secret: 'fixture', resave: false, cookie: { secure: false } }));

app.post('/login', (req, res) => {
  const ok = req.body.password === 'hunter2';
  res.status(ok ? 200 : 401).json({ ok });
});

app.use('/api/users', users);
app.use('/api/notes', notes);

app.listen(3000, '0.0.0.0');
