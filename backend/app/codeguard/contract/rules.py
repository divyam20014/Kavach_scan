"""Rule metadata for the API contract engine (CG-OAS-*).

CG-OAS-0xx read an OpenAPI/Swagger document on its own. CG-OAS-1xx compare the document with the routes CodeGuard
inventoried from source code. The contract is a claim, not evidence of behaviour: a stale, generated or partial
document produces drift that is not a defect in the running service, so drift findings are never 'confirmed'.
"""

from __future__ import annotations

from typing import Any

API1 = "API1:2023-Broken Object Level Authorization"
API2 = "API2:2023-Broken Authentication"
API3 = "API3:2023-Broken Object Property Level Authorization"
API4 = "API4:2023-Unrestricted Resource Consumption"
API5 = "API5:2023-Broken Function Level Authorization"
API8 = "API8:2023-Security Misconfiguration"
API9 = "API9:2023-Improper Inventory Management"
A01 = "A01:2021-Broken Access Control"
A02 = "A02:2021-Cryptographic Failures"
A05 = "A05:2021-Security Misconfiguration"
A07 = "A07:2021-Identification and Authentication Failures"

SPEC_NOTE = ("Read from the OpenAPI/Swagger document only. The document describes what the API is meant to do; the running service can differ, "
             "and nothing here was sent to it.")
DRIFT_NOTE = ("Compared with the routes found in source code by name and path. A document that is generated, stale, partial or that describes "
              "another service in the same repository produces differences that are not defects; routes registered dynamically are not seen.")

RULES: dict[str, dict[str, Any]] = {
    "CG-OAS-001": dict(title="Operation documented without authentication", severity="medium", cwe=[306], owasp=[A01, API2], explanation=SPEC_NOTE,
                       impact="Callers are told they need no credentials for a state-changing or sensitive operation; clients and gateways built from the contract will not send any.",
                       remediation="Attach a security requirement to the operation (or a global one), or document why it is intentionally public."),
    "CG-OAS-002": dict(title="Weak or deprecated authentication scheme declared", severity="medium", cwe=[522], owasp=[A07, API2], explanation=SPEC_NOTE,
                       impact="Credentials in a query string are recorded in logs and referrers; Basic credentials are static; the OAuth implicit and password flows are deprecated.",
                       remediation="Send keys in a header, prefer the authorization-code flow with PKCE or short-lived bearer tokens, and use Basic only over TLS for service accounts."),
    "CG-OAS-003": dict(title="Server URL uses cleartext HTTP", severity="medium", cwe=[319], owasp=[A02, API8], explanation=SPEC_NOTE,
                       impact="Clients generated from the contract call the API without TLS, exposing credentials and data on the network path.",
                       remediation="Publish https:// server URLs and redirect or refuse plain HTTP."),
    "CG-OAS-004": dict(title="Collection endpoint documents no pagination or limit", severity="low", cwe=[770], owasp=[API4], explanation=SPEC_NOTE,
                       impact="A client can request the whole collection in one call, which can exhaust memory, bandwidth or the database.",
                       remediation="Add and enforce a maximum page size (limit/page, offset or cursor) and document the maximum."),
    "CG-OAS-005": dict(title="Request body accepts a privileged property", severity="medium", cwe=[915], owasp=[API3], explanation=SPEC_NOTE,
                       impact="If the handler binds the body to a model without an allow-list, a caller can set fields such as roles or ownership on themselves.",
                       remediation="Remove the property from the request schema, mark it readOnly, or use a separate input model that omits it."),
    "CG-OAS-006": dict(title="Response schema exposes a sensitive property", severity="medium", cwe=[200], owasp=[API3], explanation=SPEC_NOTE,
                       impact="The contract says the response carries a credential or highly sensitive value, so every consumer and log of the response holds it.",
                       remediation="Drop the property from the response model or document a redacted representation; mark inbound-only fields writeOnly."),
    "CG-OAS-007": dict(title="Request array has no maximum size", severity="low", cwe=[770], owasp=[API4], explanation=SPEC_NOTE,
                       impact="An unbounded array in a request lets one call carry an arbitrarily large amount of work.",
                       remediation="Set maxItems on request arrays and enforce the limit in the handler."),
    "CG-OAS-008": dict(title="Document declares no authentication scheme", severity="low", cwe=[306], owasp=[API2], explanation=SPEC_NOTE,
                       impact="Nothing in the contract says how callers authenticate, so no operation can be shown to require it.",
                       remediation="Declare securitySchemes and reference them from a global or per-operation security requirement."),
    "CG-OAS-101": dict(title="Route in code is missing from the API contract", severity="low", cwe=[1059], owasp=[API9], explanation=DRIFT_NOTE,
                       impact="An endpoint that is not in the inventory is easy to leave out of authentication reviews, gateway rules, testing and retirement.",
                       remediation="Document the endpoint in the contract, or remove it if it is unused."),
    "CG-OAS-102": dict(title="Operation in the contract has no matching route in code", severity="low", cwe=[1059], owasp=[API9], explanation=DRIFT_NOTE,
                       impact="Either the contract is stale (clients and tests target something that no longer exists) or the route is registered in a way static analysis cannot see.",
                       remediation="Confirm whether the operation exists; remove it from the contract or restore the route."),
    "CG-OAS-103": dict(title="Contract requires authentication but the route shows none", severity="medium", cwe=[306], owasp=[A01, API2], explanation=DRIFT_NOTE,
                       impact="The contract promises that callers must authenticate, but no authentication control was found on the route in this repository.",
                       remediation="Apply the authentication control the contract describes, or confirm that a gateway enforces it and record that."),
    "CG-OAS-104": dict(title="Route requires authentication but the contract documents none", severity="low", cwe=[1059], owasp=[API9], explanation=DRIFT_NOTE,
                       impact="Clients and tests generated from the contract will call the operation without credentials and fail, or the contract understates the protection in place.",
                       remediation="Add the security requirement to the operation in the contract."),
}
ALL_IDS = tuple(sorted(RULES))
