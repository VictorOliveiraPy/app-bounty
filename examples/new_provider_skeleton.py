"""Skeleton for a new Provider.

Move this file to apisec/providers/<your_name>.py and rename the class.
Then register it in config.yaml under `providers:`.
"""
import time
from typing import Optional

import requests

from apisec.providers.base import Provider
from apisec.scope import ScopePolicy


class ExampleProvider(Provider):
    """Replace ExampleProvider with the provider's name (e.g. GitHubProvider)."""

    # ── REQUIRED: connectivity smoke test ───────────────────────────────────
    def ping(self, handle: str, *, scope: Optional[ScopePolicy] = None) -> bool:
        """Hit a cheap endpoint to verify network + auth wiring.

        Use an endpoint that does NOT require user-level OAuth — anything
        that just confirms the client_id/api-key is plumbed correctly.
        """
        url = f"{self.api_base}{self.ping_path}"
        headers = {
            "User-Agent": f"BugBountyResearcher-{handle}/1.0 "
                          f"(responsible disclosure)",
            # If your provider needs an api-key header on the ping route,
            # add it here. The Bearer token is usually irrelevant.
        }
        if scope:
            scope.check_request(url, "provider_ping")
        r = requests.get(url, headers=headers, timeout=15)
        print(f"  {url} → HTTP {r.status_code}")
        return r.ok

    # ── REQUIRED: ID discovery ──────────────────────────────────────────────
    def discover_ids(self, account_label: str, access_token: str,
                     handle: str, *, rate_delay: float = 2.0,
                     scope: Optional[ScopePolicy] = None) -> dict:
        """Discover every ID your plugins reference for this account.

        Output schema: a flat dict like
            {"label": "A", "user_id": 123, "shop_id": 456,
             "listing_ids_active": [1, 2, 3], ...}

        Plugins reference fields as `{A.user_id}` or `{A.listing_ids_active[0]}`.
        """
        headers = self.build_headers(access_token, handle)
        out: dict = {"label": account_label}

        # Step 1: identify the authenticated user
        time.sleep(rate_delay)
        url = f"{self.api_base}/me"
        if scope:
            scope.check_request(url, "discovery")
        r = requests.get(url, headers=headers, timeout=15)
        if not r.ok:
            print(f"  [!] /me returned {r.status_code} — stop here")
            return out
        me = r.json()
        out["user_id"]  = me.get("id")
        out["username"] = me.get("login")
        print(f"  user_id: {out['user_id']}")

        # Step 2..N: walk to whatever resources your plugins need.
        # Examples:
        #   - GET /me/orders     → out["order_ids"] = [...]
        #   - GET /me/orgs       → out["org_ids"]   = [...]
        # Sleep `rate_delay` before EACH live request.

        return out
