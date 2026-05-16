# Adapting `apisec` to a new target

This walks through adding a hypothetical `GitHub` provider with one BAC
plugin. The same pattern works for any REST API with OAuth2-PKCE.

## 1. Add a `providers:` block to `config.yaml`

```yaml
providers:
  github:
    class: apisec.providers.github:GitHubProvider
    api_base: https://api.github.com
    ping_path: /
    auth:
      type: oauth2_pkce
      authorize_url: https://github.com/login/oauth/authorize
      token_url:    https://github.com/login/oauth/access_token
      redirect_uri: http://localhost:3004/oauth/redirect
      callback_port: 3004
      client_id_env: GH_CLIENT_ID
      default_scopes:
        A: "repo:status"
        B: "repo user"
```

Also add the authorized host to `scope.yaml`:

```yaml
allowed_hosts:
  - api.github.com
  - github.com
request_budget:
  api_live: 4
  discovery: 10
  auth: 4
```

## 2. Implement the Provider class

Create `apisec/providers/github.py`:

```python
import time, requests
from apisec.providers.base import Provider

class GitHubProvider(Provider):
    def ping(self, handle, *, scope=None):
        url = f"{self.api_base}/"
        if scope:
            scope.check_request(url, "provider_ping")
        r = requests.get(url,
            headers={"User-Agent": f"BugBountyResearcher-{handle}/1.0"},
            timeout=15)
        print(f"  {self.api_base}/ → HTTP {r.status_code}")
        return r.ok

    def discover_ids(self, account_label, access_token, handle, *, rate_delay=2.0,
                     scope=None):
        h = self.build_headers(access_token, handle)
        out = {"label": account_label}
        time.sleep(rate_delay)
        url = f"{self.api_base}/user"
        if scope:
            scope.check_request(url, "discovery")
        me = requests.get(url, headers=h, timeout=15).json()
        out["user_id"] = me.get("id")
        out["username"] = me.get("login")
        # ...repos, gists, etc.
        return out
```

The base class handles header assembly. You only need `ping` + `discover_ids`.

## 3. Create the plugins directory

`apisec/plugins/github/__init__.py` (empty) plus one plugin per BAC test.
Example:

```python
# apisec/plugins/github/bac_01_private_repo_cross_user.py
from apisec.plugins.base import TestSpec

SPEC = TestSpec(
    test_id="BAC-01",
    name="GET private repo of another user (cross-user)",
    hypothesis="A's token must not list B's private repos.",
    owasp_category="API1:2023 BOLA",
    severity_guess="P2",
    method="GET",
    path_template="/users/{B.username}/repos?type=private",
    expected_statuses=[404],   # GitHub returns 404 for private repos to non-owners
    token_label="A",
    target_account="B",
)
```

## 4. Test it

```bash
apisec --provider github config validate
apisec --scope scope.yaml scope validate
apisec --provider github plugins list
apisec --provider github test run --all          # dry-run
apisec --provider github auth login --account A
apisec --provider github ids discover
apisec --provider github test run BAC-01 --live
```

## Tips for new providers

- **Reuse `oauth2_pkce`** whenever the provider supports it. Don't build a
  bespoke auth flow unless you must.
- **Pick a different `callback_port`** per provider — running multiple
  flows concurrently otherwise binds to the same port.
- **Place IDs you discover into the same flat namespace** the runner
  expects: `ids[label][field]`. Use list fields like `repo_ids_private` so
  plugins can reference `{B.repo_ids_private[0]}`.
- **Custom assessors are a last resort.** Prefer specs where the status
  code alone is conclusive. Use `custom_assessor` only when the bug lives
  in body fields (BAC-08 in the Etsy reference).
