// Nuxt route behind the session middleware (VibeScan golden fixture).
export default defineEventHandler((event) => {
  return { deleted: getRouterParam(event, 'id') };
});
