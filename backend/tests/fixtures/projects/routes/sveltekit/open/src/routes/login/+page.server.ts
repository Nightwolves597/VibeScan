// SvelteKit form actions without a limiter (VibeScan golden fixture).
import { fail } from '@sveltejs/kit';

export const actions = {
  default: async ({ request }) => {
    const data = await request.formData();
    if (data.get('password') !== 'hunter2') {
      return fail(401, { error: 'bad credentials' });
    }
    return { ok: true };
  },
  reset: async ({ request }) => {
    const data = await request.formData();
    return { sent: data.get('email') };
  },
};
