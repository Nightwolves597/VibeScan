// Intentionally vulnerable Next.js login route written for VibeScan's golden fixtures.
import type { NextApiRequest, NextApiResponse } from 'next';

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') {
    return res.status(405).end();
  }
  const ok = req.body.password === process.env.FIXTURE_PASSWORD;
  return res.status(ok ? 200 : 401).json({ ok });
}
