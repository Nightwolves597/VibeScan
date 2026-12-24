// Nuxt server route that checks the session itself (VibeScan golden fixture).
export default defineEventHandler(async (event) => {
  await requireUserSession(event);
  return 'id,total\n';
});
