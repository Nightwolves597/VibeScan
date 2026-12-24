// Rate-limited Next.js login route (VibeScan golden fixture).
import type { NextApiRequest, NextApiResponse } from 'next';

import { ratelimit } from '../../lib/ratelimit';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') {
    return res.status(405).end();
  }
  const { success } = await ratelimit.limit(String(req.headers['x-forwarded-for']));
  if (!success) {
    return res.status(429).end();
  }
  return res.status(200).json({ user: req.body.username });
}
