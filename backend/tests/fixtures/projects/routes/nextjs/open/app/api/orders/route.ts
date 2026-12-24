// App-router route without a sign-in check (VibeScan golden fixture).
export async function GET() {
  return Response.json([]);
}

export async function POST(request: Request) {
  const order = await request.json();
  return Response.json(order, { status: 201 });
}
