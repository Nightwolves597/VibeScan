// Nitro middleware that requires a user session on the API (VibeScan golden fixture).
export default defineEventHandler(async (event) => {
  if (event.path.startsWith('/api/notes')) {
    await requireUserSession(event);
  }
});
