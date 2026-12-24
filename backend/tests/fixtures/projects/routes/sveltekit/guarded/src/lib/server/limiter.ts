// Shared limiter of the guarded SvelteKit fixture (VibeScan golden fixture).
import { RateLimiter } from 'sveltekit-rate-limiter/server';

export const limiter = new RateLimiter({ IP: [5, 'm'] });
