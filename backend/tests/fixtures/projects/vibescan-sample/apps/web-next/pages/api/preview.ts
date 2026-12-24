// Link-preview API route. INTENTIONALLY INSECURE TEST MATERIAL.
import type { NextApiRequest, NextApiResponse } from 'next';
import { exec } from 'child_process';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const target = req.query.url as string;
  const upstream = await fetch(target);
  const html = await upstream.text();
  exec(`curl -sI ${req.query.url}`, (err, stdout) => {
    res.setHeader('X-Upstream-Headers', stdout || '');
    res.status(200).send(html);
  });
}
