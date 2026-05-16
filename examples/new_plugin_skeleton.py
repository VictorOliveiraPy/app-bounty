"""Skeleton for a new BAC plugin.

Drop this file into apisec/plugins/<provider>/<filename>.py.
The runner auto-discovers any module in that package that exposes a
module-level `SPEC` attribute of type `TestSpec`.

Filename convention: `bac_<NN>_<short_description>.py`.

The hypothesis is the only field that requires careful thought — write it
as a sentence a triage engineer will read and instantly understand. If you
cannot phrase the hypothesis in one sentence, the test isn't tight enough
yet.
"""
from typing import Any, Optional

from apisec.plugins.base import TestSpec


# OPTIONAL: a custom_assessor inspects the parsed JSON body and returns a
# string describing a bug if the body indicates one (even when the status
# code looks normal). Leave the assessor out unless you need it.
def _check_body_for_bug(status: int, body: Optional[Any]) -> Optional[str]:
    if not isinstance(body, dict):
        return None
    if body.get("forbidden_field"):
        return "forbidden_field present in cross-tenant response"
    return None


SPEC = TestSpec(
    test_id           = "BAC-XX",
    name              = "<short, one-line description>",
    hypothesis        = "<one-sentence claim being tested, e.g.: 'A's token "
                        "must not read B's private order data.'>",
    owasp_category    = "API1:2023 BOLA",          # or API3 / API5
    cwe               = ["CWE-639"],
    owasp             = ["OWASP API1:2023 Broken Object Level Authorization"],
    bugcrowd_vrt      = "Broken Access Control",
    severity_guess    = "P2",                       # P1..P4 — be conservative

    method            = "GET",                      # GET / POST / PATCH / PUT / DELETE
    path_template     = "/some/path/{B.field}",     # use {A.x} / {B.y[0]} placeholders
    body              = None,                       # dict for POST/PATCH/PUT, else None
    protocol          = "rest",                     # or "graphql"

    expected_statuses = [403, 404],                 # what "no bug" looks like

    token_label       = "A",                        # actor (which token to use)
    target_account    = "B",                        # whose resource is referenced

    destructive       = False,                      # True for DELETE/destructive writes
    extra_warning     = None,                       # optional human-facing note
    remediation       = "Enforce object-level authorization server-side.",
    sensitive_fields  = [],                         # e.g. ["email", "address"]
    max_collection_size = None,                     # e.g. 100 for pagination tests
    forbidden_request_fields = [],                  # e.g. ["is_admin"]

    custom_assessor   = None,                       # or `_check_body_for_bug`
)
