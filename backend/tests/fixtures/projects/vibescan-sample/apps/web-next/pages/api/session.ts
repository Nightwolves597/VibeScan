// Session API route. INTENTIONALLY INSECURE TEST MATERIAL.
import type { NextApiRequest, NextApiResponse } from 'next';
import jwt from 'jsonwebtoken';

const SESSION_SECRET = 'FAKEnextSecretDoNotUse0000VibeScan9999';

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === 'POST') {
    const token = jwt.sign({ user: req.body.user, role: 'customer' }, 'FAKEnextSecretDoNotUse0000VibeScan9999', { algorithm: 'none' });
    res.setHeader('Set-Cookie', `vs_session=${token}; Path=/`);
    return res.json({ token });
  }
  const claims = jwt.decode(String(req.query.token));
  res.json({ claims, secretLength: SESSION_SECRET.length });
}
