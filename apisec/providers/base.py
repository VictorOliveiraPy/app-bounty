"""Abstract Provider — adapt one per target API.

A Provider knows how to:
  - build the right HTTP headers (auth, api-key, UA) for a request
  - "ping" itself (smoke test connectivity)
  - discover the IDs (user_id, shop_id, etc.) needed by the BAC plugins

Subclasses must override `discover_ids` and `ping`. Most simple targets
don't need to override `build_headers` — the base class reads
`required_headers` from config.
"""
from abc import ABC, abstractmethod
from typing import Optional

from apisec.scope import ScopePolicy


class Provider(ABC):
    def __init__(self, config: dict, client_id: str):
        self.config    = config
        self.client_id = client_id

    @property
    def api_base(self) -> str:
        return self.config["api_base"]

    @property
    def ping_path(self) -> str:
        return self.config.get("ping_path", "/")

    def build_headers(self, access_token: str, handle: str) -> dict:
        """Standard headers + provider-specific required ones (e.g. x-api-key)."""
        ua = f"BugBountyResearcher-{handle}/1.0 (responsible disclosure)"
        h = {
            "Authorization": f"Bearer {access_token}",
            "User-Agent":    ua,
            "Accept":        "application/json",
        }
        for k, tmpl in self.config.get("auth", {}).get("required_headers", {}).items():
            h[k] = tmpl.replace("${client_id}", self.client_id)
        return h

    @abstractmethod
    def discover_ids(self, account_label: str, access_token: str,
                     handle: str, *, rate_delay: float = 2.0,
                     scope: Optional[ScopePolicy] = None) -> dict:
        """Return a flat dict of IDs for the given account."""
        ...

    @abstractmethod
    def ping(self, handle: str, *, scope: Optional[ScopePolicy] = None) -> bool:
        """Return True if the provider responds 2xx to the ping endpoint."""
        ...
