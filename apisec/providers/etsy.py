"""Etsy Open API v3 provider.

ID discovery walks the standard "who am I → my shops → my listings/receipts"
chain. Each step is rate-limited and tolerant to missing resources (e.g.
buyer-only accounts have no shop).
"""
import time
from typing import Optional

import requests

from apisec.providers.base import Provider
from apisec.scope import ScopePolicy


class EtsyProvider(Provider):

    # ── Connectivity ────────────────────────────────────────────────────────
    def ping(self, handle: str, *, scope: Optional[ScopePolicy] = None) -> bool:
        url = f"{self.api_base}{self.ping_path}"
        # /openapi-ping only needs x-api-key. Bearer is irrelevant but harmless.
        headers = {
            "x-api-key":  self.client_id,
            "User-Agent": f"BugBountyResearcher-{handle}/1.0 "
                          f"(responsible disclosure)",
            "Accept":     "application/json",
        }
        if scope:
            scope.check_request(url, "provider_ping")
        r = requests.get(url, headers=headers, timeout=15)
        print(f"  {self.api_base}{self.ping_path} → HTTP {r.status_code}")
        print(f"  body: {r.text[:200]}")
        return r.ok

    # ── ID discovery ────────────────────────────────────────────────────────
    def discover_ids(self, account_label: str, access_token: str,
                     handle: str, *, rate_delay: float = 2.0,
                     scope: Optional[ScopePolicy] = None) -> dict:
        headers = self.build_headers(access_token, handle)
        out: dict = {"label": account_label}

        me = self._get(f"{self.api_base}/users/me", headers, rate_delay, scope)
        if me:
            out["user_id"] = me.get("user_id")
            print(f"  user_id: {out['user_id']}")
        else:
            return out

        shops = self._get(f"{self.api_base}/users/{out['user_id']}/shops",
                          headers, rate_delay, scope)
        results = (shops or {}).get("results", []) or [shops] if isinstance(shops, dict) and "shop_id" in (shops or {}) else (shops or {}).get("results", [])
        if isinstance(shops, dict) and shops.get("shop_id") and not shops.get("results"):
            results = [shops]
        if results:
            out["shop_id"]   = results[0].get("shop_id")
            out["shop_name"] = results[0].get("shop_name")
            print(f"  shop_id: {out['shop_id']} (\"{out['shop_name']}\")")
        else:
            print("  (no shop — buyer-only account)")
            return out

        for state in ("active", "draft"):
            data = self._get(
                f"{self.api_base}/shops/{out['shop_id']}/listings"
                f"?state={state}&limit=10", headers, rate_delay, scope)
            ids = [item["listing_id"] for item in (data or {}).get("results", [])]
            out[f"listing_ids_{state}"] = ids
            print(f"  listing_ids_{state}: {ids}")

        rec = self._get(f"{self.api_base}/shops/{out['shop_id']}/receipts?limit=5",
                        headers, rate_delay, scope)
        if rec is not None:
            out["receipt_ids"] = [r["receipt_id"] for r in rec.get("results", [])]
            print(f"  receipt_ids: {out['receipt_ids']}")
        else:
            print("  (receipts inaccessible — check transactions_r scope)")
        return out

    # ── helpers ─────────────────────────────────────────────────────────────
    @staticmethod
    def _get(url: str, headers: dict, rate_delay: float,
             scope: Optional[ScopePolicy] = None):
        if scope:
            scope.check_request(url, "discovery")
        time.sleep(rate_delay)
        r = requests.get(url, headers=headers, timeout=15)
        if r.status_code == 429:
            raise SystemExit(f"[-] 429 from {url}. Stop. retry-after="
                             f"{r.headers.get('retry-after', '?')}")
        if r.status_code >= 500:
            raise SystemExit(f"[-] {r.status_code} from {url}. Stop.")
        if r.status_code != 200:
            print(f"  [!] HTTP {r.status_code} on {url}")
            return None
        return r.json()
