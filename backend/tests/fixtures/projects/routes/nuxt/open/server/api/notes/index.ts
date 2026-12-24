// Nuxt route with no method suffix (VibeScan golden fixture).
export default defineEventHandler(async (event) => {
  const note = await readBody(event);
  return { saved: note.text };
});
