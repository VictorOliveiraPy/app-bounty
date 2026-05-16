# OAuth 2.0 Authorization Code + PKCE

This framework only supports the OAuth2 flow most modern APIs use:
Authorization Code Grant with PKCE (RFC 7636). This document explains why
and how — useful both for adapting to a new provider and for explaining the
flow in a bug-bounty report when something is wrong with it.

## Why PKCE

The classic OAuth2 Authorization Code flow assumes the client can keep a
`client_secret` secret. CLI tools, desktop apps, mobile apps, and
single-page apps cannot — anyone who unpacks the binary or reads the JS
finds the secret. PKCE solves this without breaking compatibility:

1. The client generates a random `code_verifier` (43–128 URL-safe chars).
2. The client sends `code_challenge = base64url(sha256(code_verifier))` —
   not the verifier itself — when redirecting the user to the authorize
   endpoint.
3. The authorize endpoint stores the challenge alongside the authorization
   code it issues.
4. When the client trades the code for a token, it sends the original
   verifier. The server hashes it and compares to the stored challenge.

An attacker who steals the authorization code from the redirect (e.g.
through a malicious redirect URI or a man-in-the-middle on the browser
side) still cannot redeem it — they don't have the verifier.

The framework always uses `code_challenge_method=S256`; `plain` is
unacceptable.

## State parameter

`state` is a separate, single-use nonce we add to the authorize URL and
verify on the redirect. It prevents CSRF on the OAuth callback: a malicious
site cannot trigger your browser to land on `/oauth/redirect?code=…`
without the matching state value.

The framework regenerates state on every `auth login` run and aborts if the
returned value doesn't match.

## What a provider has to support

For `apisec` to handle a new provider with PKCE, its `auth` block in
`config.yaml` must specify:

- `authorize_url`: where the user is sent in the browser.
- `token_url`: the POST endpoint that swaps `code` for `access_token`.
- `redirect_uri`: a localhost URL we own during the login.
- `callback_port`: the port we listen on.
- `client_id_env`: the env var holding the public client ID.
- (Optional) `required_headers`: extra HTTP headers some providers demand
  on the token endpoint (e.g. Etsy's `x-api-key`).
- (Optional) `default_scopes`: per-account scope strings.

The provider must also issue access tokens and refresh tokens in a plain
JSON response with at least `access_token`, `refresh_token`, and
`expires_in`. Token format is opaque to this framework — Etsy returns
`{user_id}.{rand}`, Google returns JWTs, GitHub returns `gho_...` — the
framework treats them all the same.

## Where bugs live in OAuth flows

When testing OAuth itself (not just an API that happens to use OAuth),
focus on:

- **`state` enforcement**: replay an old state value, omit the state,
  send a state that wasn't paired with the current code. All must fail.
- **PKCE enforcement**: complete the authorize step with one verifier,
  send a *different* verifier (or none) to the token endpoint. Must fail.
- **`redirect_uri` validation**: exact match is the only safe behavior.
  Test `redirect_uri` with extra path segments, fragments, or different
  ports. Anything that returns a valid token to a non-registered URL is a
  high-severity finding.
- **Authorization-code reuse**: try to exchange the same code twice. The
  second attempt must fail and should also revoke any token issued by the
  first.
- **Scope downgrade/upgrade on refresh**: send a `scope` parameter when
  refreshing. Per spec, only equal or downgrade is allowed; an upgrade
  bypassing user consent is a bug.
- **Token leaking**: query `redirect_uri` and tokens shouldn't end up in
  `Referer` headers or browser history. This is a server config / docs
  concern more than a code one, but worth a note in your report.

The framework currently focuses on *API* tests, not OAuth-itself tests.
You can run OAuth tests manually with the same `oauth_pkce.py` module if
you import it directly — see `examples/`.
