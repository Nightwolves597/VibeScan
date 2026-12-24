// Pages-router data route without a sign-in check (VibeScan golden fixture).
import type { NextApiRequest, NextApiResponse } from 'next';

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === 'GET') {
    return res.json({ id: req.query.id });
  }
  return res.status(405).end();
}
