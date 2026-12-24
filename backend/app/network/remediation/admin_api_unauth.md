An API route on {host}:{port} answered with what looks like user or admin data without any login. VibeScan only read one response and judged it by its keys, so check it yourself.

1. Require authentication and an admin role on every API route that returns user data.
2. Run a VibeScan code scan of the project: its route check shows which handlers have no authentication.
