// Nuxt route without a sign-in check (VibeScan golden fixture).
export default defineEventHandler((event) => {
  return { deleted: getRouterParam(event, 'id') };
});
