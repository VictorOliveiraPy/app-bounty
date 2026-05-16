"""Config loader and validation.

Reads config.yaml (default: ./config.yaml) and exposes a Config object with
typed accessors. Validates env vars referenced via *_env keys actually exist
(unless we're in dry-run, where placeholders are acceptable).
"""
import os
from dataclasses import dataclass
from importlib import import_module
from typing import Any, Optional
from urllib.parse import urlparse

import yaml


CONFIG_DEFAULT_PATH = "config.yaml"


@dataclass
class Account:
    label: str
    role: str
    token_file: str


@dataclass
class Config:
    raw: dict
    path: str

    # ── researcher / project ────────────────────────────────────────────────
    @property
    def project_name(self) -> str:
        return self.raw["project"]["name"]

    @property
    def handle(self) -> str:
        env = self.raw.get("researcher", {}).get("handle_env")
        default = self.raw.get("researcher", {}).get("default_handle", "anon")
        return os.environ.get(env, default) if env else default

    # ── providers ───────────────────────────────────────────────────────────
    @property
    def default_provider(self) -> str:
        return self.raw["default_provider"]

    def provider_config(self, name: Optional[str] = None) -> dict:
        name = name or self.default_provider
        if name not in self.raw["providers"]:
            raise KeyError(f"Provider '{name}' not declared in config.yaml")
        return self.raw["providers"][name]

    def load_provider(self, name: Optional[str] = None, *, dry_run: bool = False):
        """Instantiate the Provider class declared in config.yaml."""
        from apisec.providers.base import Provider  # lazy to avoid cycles
        pconf = self.provider_config(name)
        module_path, class_name = pconf["class"].split(":")
        cls = getattr(import_module(module_path), class_name)
        client_id_env = pconf["auth"]["client_id_env"]
        client_id = os.environ.get(client_id_env)
        if not client_id:
            if dry_run:
                client_id = f"PLACEHOLDER_{client_id_env}"
            else:
                raise SystemExit(f"[-] Env var {client_id_env} required for --live.")
        provider: Provider = cls(pconf, client_id=client_id)
        return provider

    # ── accounts ────────────────────────────────────────────────────────────
    @property
    def accounts(self) -> list[Account]:
        return [Account(**a) for a in self.raw.get("accounts", [])]

    def account(self, label: str) -> Account:
        for a in self.accounts:
            if a.label == label:
                return a
        raise KeyError(f"Account '{label}' not declared in config.yaml")

    # ── misc ────────────────────────────────────────────────────────────────
    @property
    def rate_delay(self) -> float:
        return float(self.raw.get("rate", {}).get("delay_seconds", 3.0))

    @property
    def rate_jitter(self) -> float:
        return float(self.raw.get("rate", {}).get("jitter_seconds", 0.75))

    @property
    def hard_stop_on_429(self) -> bool:
        return _as_bool(self.raw.get("rate", {}).get("hard_stop_on_429", True), True)

    @property
    def hard_stop_on_5xx(self) -> bool:
        return _as_bool(self.raw.get("rate", {}).get("hard_stop_on_5xx", True), True)

    @property
    def hard_stop_on_waf(self) -> bool:
        return _as_bool(self.raw.get("rate", {}).get("hard_stop_on_waf", False), False)

    @property
    def hard_stop_on_captcha(self) -> bool:
        return _as_bool(self.raw.get("rate", {}).get("hard_stop_on_captcha", True), True)

    @property
    def max_consecutive_5xx(self) -> int:
        return int(self.raw.get("rate", {}).get("max_consecutive_5xx", 2))

    @property
    def jsonl_log(self) -> str:
        return self.raw.get("logging", {}).get("jsonl_file", "bac_results.jsonl")

    @property
    def ids_file(self) -> str:
        return self.raw.get("ids_file", "ids.json")

    @property
    def report_file(self) -> str:
        return self.raw.get("report_file", "report.md")

    @property
    def body_max_length(self) -> int:
        return int(self.raw.get("logging", {}).get("body_max_length", 800))


def load_config(path: str = CONFIG_DEFAULT_PATH) -> Config:
    if not os.path.exists(path):
        raise SystemExit(f"[-] Config file not found: {path}")
    with open(path) as f:
        raw = yaml.safe_load(f)
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise SystemExit("[-] config.yaml must be a YAML mapping/object.")
    if raw and raw.get("extends"):
        base_path = raw["extends"]
        if not os.path.isabs(base_path):
            base_path = os.path.join(os.path.dirname(path) or ".", base_path)
        with open(base_path) as f:
            base_raw = yaml.safe_load(f)
        if base_raw is None:
            base_raw = {}
        if not isinstance(base_raw, dict):
            raise SystemExit(f"[-] Base config must be a YAML mapping/object: {base_path}")
        raw = _deep_merge(base_raw, {k: v for k, v in raw.items() if k != "extends"})
    cfg = Config(raw=raw, path=path)
    # Sanity check structure early
    for required in ("project", "providers", "default_provider"):
        if required not in raw:
            raise SystemExit(f"[-] config.yaml missing top-level key: {required}")
    return cfg


def validate(path: str = CONFIG_DEFAULT_PATH) -> bool:
    """Called by `apisec config validate`. Returns True if OK; prints issues."""
    issues = []
    try:
        cfg = load_config(path)
    except SystemExit as exc:
        print(str(exc))
        return False
    except Exception as exc:
        print(f"[-] Could not load config: {exc}")
        return False

    providers = cfg.raw.get("providers", {})
    if not isinstance(providers, dict) or not providers:
        issues.append("providers must be a non-empty mapping")
    elif cfg.default_provider not in providers:
        issues.append(f"default_provider {cfg.default_provider!r} is not declared under providers")

    for name, pconf in (providers or {}).items():
        issues.extend(_validate_provider_config(name, pconf))

    issues.extend(_validate_rate_config(cfg.raw.get("rate", {})))
    issues.extend(_validate_logging_config(cfg.raw.get("logging", {})))
    issues.extend(_validate_accounts(cfg.raw.get("accounts", [])))

    # Provider class importable through the same path live commands will use.
    try:
        cfg.load_provider(dry_run=True)
    except Exception as e:
        issues.append(f"provider class load failed: {e}")

    issues.extend(_validate_plugins(cfg))

    if issues:
        for i in issues:
            print(f"  [!] {i}")
        return False
    print(f"[+] config.yaml OK (project={cfg.project_name}, "
          f"provider={cfg.default_provider}, accounts={[a.label for a in cfg.accounts]})")
    return True


def _deep_merge(base: dict, override: dict) -> dict:
    merged = dict(base or {})
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _as_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"1", "true", "yes", "y", "on"}:
            return True
        if lowered in {"0", "false", "no", "n", "off"}:
            return False
    return bool(value)


def _is_url(value: Any, *, allow_http: bool = True) -> bool:
    if not isinstance(value, str) or not value:
        return False
    parsed = urlparse(value)
    schemes = {"https", "http"} if allow_http else {"https"}
    return parsed.scheme in schemes and bool(parsed.netloc)


def _validate_provider_config(name: str, pconf: Any) -> list[str]:
    issues: list[str] = []
    if not isinstance(pconf, dict):
        return [f"provider {name}: config must be a mapping"]
    class_path = pconf.get("class")
    if not isinstance(class_path, str) or ":" not in class_path:
        issues.append(f"provider {name}: class must be 'module:Class'")
    else:
        try:
            from apisec.providers.base import Provider

            module_path, class_name = class_path.split(":", 1)
            cls = getattr(import_module(module_path), class_name)
            if not issubclass(cls, Provider):
                issues.append(f"provider {name}: {class_path} is not a Provider subclass")
        except Exception as exc:
            issues.append(f"provider {name}: could not import class {class_path}: {exc}")
    if not _is_url(pconf.get("api_base")):
        issues.append(f"provider {name}: api_base must be an http(s) URL")
    ping_path = pconf.get("ping_path", "/")
    if not isinstance(ping_path, str) or not ping_path.startswith("/"):
        issues.append(f"provider {name}: ping_path must start with /")
    auth = pconf.get("auth")
    if not isinstance(auth, dict):
        issues.append(f"provider {name}: auth must be a mapping")
        return issues
    if auth.get("type", "oauth2_pkce") != "oauth2_pkce":
        issues.append(f"provider {name}: only auth.type=oauth2_pkce is implemented")
    if not auth.get("client_id_env"):
        issues.append(f"provider {name}: auth.client_id_env is required")
    for key in ("authorize_url", "token_url"):
        if key in auth and not _is_url(auth.get(key)):
            issues.append(f"provider {name}: auth.{key} must be an http(s) URL")
    if "redirect_uri" in auth and not _is_url(auth.get("redirect_uri")):
        issues.append(f"provider {name}: auth.redirect_uri must be an http(s) URL")
    try:
        port = int(auth.get("callback_port", 3003))
        if not 1 <= port <= 65535:
            issues.append(f"provider {name}: auth.callback_port must be 1..65535")
    except (TypeError, ValueError):
        issues.append(f"provider {name}: auth.callback_port must be an integer")
    if not isinstance(auth.get("required_headers", {}), dict):
        issues.append(f"provider {name}: auth.required_headers must be a mapping")
    return issues


def _validate_rate_config(rate: Any) -> list[str]:
    issues: list[str] = []
    if not isinstance(rate, dict):
        return ["rate must be a mapping"]
    for key in ("delay_seconds", "jitter_seconds"):
        try:
            if float(rate.get(key, 0)) < 0:
                issues.append(f"rate.{key} must be >= 0")
        except (TypeError, ValueError):
            issues.append(f"rate.{key} must be numeric")
    try:
        if int(rate.get("max_consecutive_5xx", 2)) < 1:
            issues.append("rate.max_consecutive_5xx must be >= 1")
    except (TypeError, ValueError):
        issues.append("rate.max_consecutive_5xx must be an integer")
    for key in ("hard_stop_on_429", "hard_stop_on_5xx", "hard_stop_on_waf",
                "hard_stop_on_captcha"):
        value = rate.get(key)
        if value is not None and not isinstance(value, (bool, str)):
            issues.append(f"rate.{key} must be boolean-like")
    return issues


def _validate_logging_config(logging_cfg: Any) -> list[str]:
    if not isinstance(logging_cfg, dict):
        return ["logging must be a mapping"]
    try:
        if int(logging_cfg.get("body_max_length", 800)) < 0:
            return ["logging.body_max_length must be >= 0"]
    except (TypeError, ValueError):
        return ["logging.body_max_length must be an integer"]
    return []


def _validate_accounts(accounts: Any) -> list[str]:
    issues: list[str] = []
    if not isinstance(accounts, list):
        return ["accounts must be a list"]
    seen: set[str] = set()
    for idx, item in enumerate(accounts):
        if not isinstance(item, dict):
            issues.append(f"accounts[{idx}] must be a mapping")
            continue
        label = item.get("label")
        token_file = item.get("token_file")
        if not label:
            issues.append(f"accounts[{idx}] missing label")
        elif label in seen:
            issues.append(f"duplicate account label {label!r}")
        else:
            seen.add(label)
        if not token_file:
            issues.append(f"account {label or idx} missing token_file")
    return issues


def _validate_plugins(cfg: Config) -> list[str]:
    issues: list[str] = []
    try:
        from apisec.plugins.registry import discover_plugins_with_errors

        pconf = cfg.provider_config()
        package = pconf.get("plugins_module", f"apisec.plugins.{cfg.default_provider}")
        result = discover_plugins_with_errors(package)
    except Exception as exc:
        return [f"plugin discovery failed: {exc}"]
    issues.extend(result.errors)
    labels = {account.label for account in cfg.accounts}
    seen_ids: set[str] = set()
    for spec in result.specs:
        if spec.test_id in seen_ids:
            issues.append(f"duplicate plugin test_id {spec.test_id}")
        seen_ids.add(spec.test_id)
        if spec.method.upper() not in {"GET", "HEAD", "OPTIONS", "POST", "PUT",
                                       "PATCH", "DELETE"}:
            issues.append(f"{spec.test_id}: unsupported HTTP method {spec.method}")
        if spec.protocol not in {"rest", "graphql"}:
            issues.append(f"{spec.test_id}: protocol must be rest or graphql")
        if spec.protocol == "rest" and not spec.path_template.startswith("/"):
            issues.append(f"{spec.test_id}: path_template must start with /")
        if spec.protocol == "graphql" and not spec.graphql_query:
            issues.append(f"{spec.test_id}: graphql_query is required for graphql plugins")
        if not all(isinstance(status, int) for status in spec.expected_statuses):
            issues.append(f"{spec.test_id}: expected_statuses must contain integers")
        if labels and spec.token_label not in labels:
            issues.append(f"{spec.test_id}: token_label {spec.token_label!r} not in accounts")
        if labels and spec.target_account not in labels:
            issues.append(f"{spec.test_id}: target_account {spec.target_account!r} not in accounts")
    return issues
