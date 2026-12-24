20 page loads of the login page on {host}:{port}, half a second apart, were all answered. This does not prove that password attempts are unlimited (VibeScan never tries passwords); the code scan's rate-limit check looks at the login handler itself.

1. Add a limiter on login and password-reset routes: slowapi for FastAPI/Starlette, express-rate-limit for Express, django-axes for Django.
2. Answer 429 Too Many Requests with a Retry-After header once the limit is reached, and lock out by account and by address for a short time.
