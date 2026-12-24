'use server';
// Server action without a sign-in check (VibeScan golden fixture).

export async function deleteNote(id: string) {
  return { deleted: id };
}
