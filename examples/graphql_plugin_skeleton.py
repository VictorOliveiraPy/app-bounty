"""GraphQL API review plugin skeleton.

Drop a renamed copy into apisec/plugins/<provider>/ and point
path_template at the provider's GraphQL endpoint.
"""
from apisec.plugins.base import TestSpec


SPEC = TestSpec(
    test_id="GQL-01",
    name="GraphQL private object access across accounts",
    hypothesis="A's token must not read B's private GraphQL node.",
    owasp_category="API1/API3:2023 GraphQL authorization",
    cwe=["CWE-639", "CWE-200"],
    owasp=["OWASP API1:2023 Broken Object Level Authorization",
           "OWASP API3:2023 Broken Object Property Level Authorization"],
    bugcrowd_vrt="GraphQL Misconfiguration",
    severity_guess="P2",
    protocol="graphql",
    method="POST",
    path_template="/graphql",
    graphql_query="""
      query PrivateNode($id: ID!) {
        node(id: $id) {
          id
          ... on PrivateObject {
            ownerId
            privateEmail
          }
        }
      }
    """,
    graphql_variables={"id": "{B.private_node_id}"},
    expected_statuses=[403, 404],
    token_label="A",
    target_account="B",
    sensitive_fields=["privateEmail"],
    remediation="Apply object-level authorization inside every GraphQL resolver.",
)
