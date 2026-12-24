Interactive API documentation is public on {host}:{port}. It hands anyone a map of every route and parameter, which makes hidden or unprotected routes easy to find.

1. Turn the docs off in production (FastAPI `FastAPI(docs_url=None, redoc_url=None, openapi_url=None)`, Springdoc `springdoc.api-docs.enabled=false`, remove swagger-ui-express from the production build).
2. Or put them behind authentication.
