// Rate-limited SvelteKit form actions (VibeScan golden fixture).
import { fail } from '@sveltejs/kit';

import { limiter } from '$lib/server/limiter';

export const actions = {
  default: async (event) => {
    if (await limiter.isLimited(event)) {
      return fail(429, { error: 'slow down' });
    }
    const data = await event.request.formData();
    return { user: data.get('username') };
  },
  reset: async (event) => {
    if (await limiter.isLimited(event)) {
      return fail(429, { error: 'slow down' });
    }
    const data = await event.request.formData();
    return { sent: data.get('email') };
  },
};
