"""Example plugin: active check for GraphQL introspection.

Hook: active_check. For a 'query' insertion point (GET ?query= or a JSON body field),
sends an introspection query and reports when the schema comes back.
"""
from blackwall.plugin_api import Issue, Plugin

INTROSPECTION = "{__schema{queryType{name} types{name kind}}}"


class GraphqlIntrospection(Plugin):
    id = "graphql-introspection"
    name = "GraphQL introspection"
    description = "Reports GraphQL endpoints that answer introspection queries."

    async def active_check(self, point):
        if point.name != "query" or point.kind not in ("query", "json", "body"):
            return
        resp = await point.send(INTROSPECTION)
        if resp.status == 200 and "__schema" in resp.text and '"types"' in resp.text:
            point.report(Issue("GraphQL introspection enabled", "low", detail=f"{point.kind}:{point.name}",
                               evidence=resp.text[:400],
                               description="The full API schema (types, queries, mutations) can be downloaded.",
                               remediation="Disable introspection in production."), resp)
