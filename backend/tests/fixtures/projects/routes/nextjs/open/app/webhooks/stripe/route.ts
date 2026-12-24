// Webhook that trusts its caller without checking a signature (VibeScan golden fixture).
export async function POST(request: Request) {
  const event = await request.json();
  return Response.json({ received: event.type });
}
