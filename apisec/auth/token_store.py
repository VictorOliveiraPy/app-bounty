"""Token persistence with mode-600 permissions.

Tokens are credentials. Treat the JSON files like SSH private keys.
"""
import json
import os
import time
from datetime import datetime, timezone


def save_tokens(token_data: dict, path: str) -> None:
    """Persist tokens with expires_at absolute (epoch), not expires_in relative."""
    payload = {
        "access_token":  token_data["access_token"],
        "refresh_token": token_data.get("refresh_token"),
        "expires_at":    time.time() + token_data.get("expires_in", 3600),
        "token_type":    token_data.get("token_type", "Bearer"),
        "saved_at":      datetime.now(timezone.utc).isoformat(),
    }
    with open(path, "w") as f:
        json.dump(payload, f, indent=2)
    os.chmod(path, 0o600)


def load_tokens(path: str) -> dict:
    if not os.path.exists(path):
        raise SystemExit(f"[-] Token file {path} not found. "
                         f"Run `apisec auth login --account <X>` first.")
    with open(path) as f:
        return json.load(f)
