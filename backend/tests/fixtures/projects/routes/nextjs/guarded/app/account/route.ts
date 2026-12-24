// Account route outside the middleware matcher, checked in the handler (VibeScan golden fixture).
import { getServerSession } from 'next-auth';

export async function DELETE() {
  const session = await getServerSession();
  if (!session) {
    return new Response(null, { status: 401 });
  }
  return new Response(null, { status: 204 });
}
