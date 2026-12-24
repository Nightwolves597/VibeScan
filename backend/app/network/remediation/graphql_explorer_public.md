A GraphQL explorer is public on {host}:{port}. It lets anyone browse the schema and try queries against your API from the browser.

1. Disable the explorer in production (Apollo: no landing page plugin in production; graphene `graphiql=False`).
2. Turn introspection off in production and require authentication on the endpoint.
