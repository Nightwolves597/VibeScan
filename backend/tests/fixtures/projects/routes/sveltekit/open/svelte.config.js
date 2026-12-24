// Intentionally insecure SvelteKit config written for VibeScan's golden fixtures.
import adapter from '@sveltejs/adapter-node';

export default {
  kit: {
    adapter: adapter(),
    csrf: { checkOrigin: false },
  },
};
