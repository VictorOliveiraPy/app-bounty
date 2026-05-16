"""Generic OAuth2 Authorization Code + PKCE (RFC 7636) flow.

Provider-agnostic. Driven entirely from the `auth:` section of a provider
config block in config.yaml. Works for any provider that:
  - implements Authorization Code Grant with PKCE S256
  - accepts a localhost redirect URI
  - returns access_token + refresh_token in JSON

For providers that need extra headers on the token endpoint (e.g. Etsy's
x-api-key), the framework wires them in via `required_headers` config.
"""
import base64
import hashlib
import secrets
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Optional
from urllib.parse import parse_qs, urlencode, urlparse

import requests

from apisec.scope import ScopePolicy


def _handler_for(callback: dict, redirect_path: str):
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path != redirect_path:
                self.send_response(404)
                self.end_headers()
                return
            qs = parse_qs(parsed.query)
            callback["code"] = qs.get("code", [None])[0]
            callback["state"] = qs.get("state", [None])[0]
            callback["error"] = qs.get("error", [None])[0]
            callback["error_description"] = qs.get("error_description", [None])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<h2>Authorized. You may close this tab.</h2>")

        def log_message(self, *args, **kwargs):
            pass  # silent

    return _Handler


class OAuth2PKCEFlow:
    """One instance per (provider, run). Stateless across runs."""

    def __init__(self, auth_config: dict, client_id: str,
                 scope: Optional[ScopePolicy] = None):
        self.cfg = auth_config
        self.client_id = client_id
        self.scope = scope
        self.authorize_url = auth_config["authorize_url"]
        self.token_url     = auth_config["token_url"]
        self.redirect_uri  = auth_config["redirect_uri"]
        self.callback_port = int(auth_config.get("callback_port", 3003))

    # ── PKCE primitives ─────────────────────────────────────────────────────
    @staticmethod
    def _gen_pkce_pair() -> tuple[str, str]:
        verifier = secrets.token_urlsafe(96)[:128]
        digest   = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return verifier, challenge

    def _required_headers(self) -> dict:
        out = {}
        for k, tmpl in self.cfg.get("required_headers", {}).items():
            out[k] = tmpl.replace("${client_id}", self.client_id)
        return out

    # ── Flow ────────────────────────────────────────────────────────────────
    def run(self, scopes: str) -> dict:
        verifier, challenge = self._gen_pkce_pair()
        state = secrets.token_urlsafe(32)

        params = {
            "response_type":         "code",
            "client_id":             self.client_id,
            "redirect_uri":          self.redirect_uri,
            "scope":                 scopes,
            "state":                 state,
            "code_challenge":        challenge,
            "code_challenge_method": "S256",
        }
        url = f"{self.authorize_url}?{urlencode(params)}"
        if self.scope:
            self.scope.assert_url(url, purpose="auth_browser")

        callback: dict = {}
        redirect_path = urlparse(self.redirect_uri).path or "/"
        server = HTTPServer(("localhost", self.callback_port),
                            _handler_for(callback, redirect_path))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        print(f"[*] Listening on http://localhost:{self.callback_port}")
        print(f"[*] Opening browser. If it doesn't open, visit:\n    {url}\n")
        webbrowser.open(url)

        start = time.time()
        while not callback and (time.time() - start) < 120:
            time.sleep(0.2)
        server.shutdown()
        server.server_close()

        if not callback:
            raise RuntimeError("OAuth timed out (no callback in 120s).")
        if callback.get("error"):
            raise RuntimeError(f"OAuth error: {callback['error']} "
                               f"— {callback.get('error_description')}")
        if callback.get("state") != state:
            raise RuntimeError("CSRF check failed: state mismatch.")

        return self._exchange(callback["code"], verifier)

    def _exchange(self, code: str, verifier: str) -> dict:
        payload = {
            "grant_type":    "authorization_code",
            "client_id":     self.client_id,
            "redirect_uri":  self.redirect_uri,
            "code":          code,
            "code_verifier": verifier,
        }
        headers = self._required_headers()
        if self.scope:
            self.scope.check_request(self.token_url, "auth")
        r = requests.post(self.token_url, data=payload, headers=headers, timeout=15)
        if r.status_code != 200:
            raise RuntimeError(f"Token exchange failed HTTP {r.status_code}: {r.text}")
        return r.json()

    def refresh(self, refresh_token: str) -> dict:
        payload = {
            "grant_type":    "refresh_token",
            "client_id":     self.client_id,
            "refresh_token": refresh_token,
        }
        headers = self._required_headers()
        if self.scope:
            self.scope.check_request(self.token_url, "auth")
        r = requests.post(self.token_url, data=payload, headers=headers, timeout=15)
        if r.status_code != 200:
            raise RuntimeError(f"Refresh failed HTTP {r.status_code}: {r.text}")
        return r.json()
