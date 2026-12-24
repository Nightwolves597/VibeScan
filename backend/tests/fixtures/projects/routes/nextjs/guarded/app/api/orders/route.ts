// App-router route behind the middleware and a session check (VibeScan golden fixture).
import { getServerSession } from 'next-auth';

export async function POST(request: Request) {
  const session = await getServerSession();
  if (!session) {
    return new Response(null, { status: 401 });
  }
  return Response.json(await request.json(), { status: 201 });
}
