# Golden route fixtures

Every directory here is **intentionally vulnerable** MIT-licensed test material written for VibeScan's
route analyzer (spec §13.2): small Flask, FastAPI, Django, Express, Next.js, SvelteKit and Nuxt apps with
an `open/` (vulnerable) and a `guarded/` (every global-guard and limiter form) half, plus `edge/` (an nginx
proxy that limits and signs in), `unsupported/` (Sinatra and Go only) and `nothing/` (a CLI script).
Each `EXPECTED.json` lists every route and finding the analyzer must report. They are data for the
analyzer: never run them, never install their dependencies, never import them.
