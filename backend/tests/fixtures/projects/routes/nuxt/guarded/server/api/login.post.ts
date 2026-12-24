// Nuxt login route with its own limiter on top of nuxt-security's (VibeScan golden fixture).
import { ratelimit } from '../utils/ratelimit';

export default defineEventHandler(async (event) => {
  const { success } = await ratelimit.limit(getRequestIP(event) ?? 'anonymous');
  if (!success) {
    throw createError({ statusCode: 429 });
  }
  const body = await readBody(event);
  await setUserSession(event, { user: { name: body.username } });
  return { ok: true };
});
