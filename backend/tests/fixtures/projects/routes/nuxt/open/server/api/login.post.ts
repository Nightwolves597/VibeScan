// Intentionally vulnerable Nuxt login route written for VibeScan's golden fixtures.
export default defineEventHandler(async (event) => {
  const body = await readBody(event);
  if (body.password !== process.env.FIXTURE_PASSWORD) {
    throw createError({ statusCode: 401 });
  }
  setCookie(event, 'session', 'fixture-session-id');
  return { ok: true };
});
