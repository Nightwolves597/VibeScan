// SvelteKit endpoint without a sign-in check (VibeScan golden fixture).
import { json } from '@sveltejs/kit';

export async function GET({ params }) {
  return json({ id: params.id });
}

export async function DELETE({ params }) {
  return json({ deleted: params.id });
}
