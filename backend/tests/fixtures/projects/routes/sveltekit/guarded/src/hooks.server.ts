// SvelteKit handle hook that guards the API and limits every request (VibeScan golden fixture).
import { error } from '@sveltejs/kit';

import { limiter } from '$lib/server/limiter';

export const handle = async ({ event, resolve }) => {
  if (await limiter.isLimited(event)) {
    error(429, 'too many requests');
  }
  if (event.url.pathname.startsWith('/api')) {
    if (!event.locals.user) {
      error(401, 'sign in first');
    }
  }
  return resolve(event);
};
