'use server';
// Server action that checks the session first (VibeScan golden fixture).
import { getServerSession } from 'next-auth';

export async function deleteNote(id: string) {
  const session = await getServerSession();
  if (!session) {
    throw new Error('sign in first');
  }
  return { deleted: id };
}
