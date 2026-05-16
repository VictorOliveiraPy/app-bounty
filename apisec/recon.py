"""Recon and asset discovery helpers for authorized programs."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import re
import socket
from typing import Any, Iterable
from urllib.parse import quote
from urllib.parse import urlparse
from urllib.request import urlopen

from apisec.findings import (
    CATEGORY_CHAINING,
    CONFIDENCE_HIGH,
    EXPLOITABILITY_CONDITIONAL,
    FINDING_TYPE_OBSERVATION,
    Finding,
    make_finding,
)


DEFAULT_SUBDOMAIN_WORDS = (
    "www", "api", "app", "admin", "dev", "staging", "stage", "test",
    "beta", "internal", "cdn", "static", "assets", "auth", "login",
)
DEFAULT_PATH_WORDS = (
    ".env", ".git/config", "config.json", "web.config", "backup.zip",
    "backup.tar.gz", "db.sql", "dump.sql", "old", "admin", "internal",
)
TOP_LIGHT_PORTS = (
    80, 443, 8080, 8443, 8000, 3000, 5000, 7001, 9000, 9200,
    22, 25, 53, 110, 143, 587, 993, 995, 3306, 5432,
)
EXPOSED_FILE_RE = re.compile(
    r"(?i)(^|/)(\.env|\.git/config|config\.(json|yml|yaml)|web\.config|.*\.(bak|old|zip|tar\.gz|sql))$"
)


@dataclass
class AssetCandidate:
    """One discovered or planned asset candidate."""

    kind: str
    value: str
    source: str
    risk: str = "review"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable asset candidate."""
        return asdict(self)


def base_domain_from_target(target: str) -> str:
    """Extract a hostname/base domain string from a target URL or hostname."""
    raw = str(target or "").strip()
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    return (parsed.hostname or raw).strip(".").lower()


def generate_subdomain_candidates(
    domain: str,
    *,
    words: Iterable[str] = DEFAULT_SUBDOMAIN_WORDS,
    include_permutations: bool = True,
) -> list[str]:
    """Generate conservative subdomain candidates for authorized DNS review."""
    base = base_domain_from_target(domain)
    candidates = {f"{word}.{base}" for word in words if word}
    if include_permutations:
        for prefix in ("dev", "staging", "test", "old"):
            candidates.add(f"{prefix}-{base.split('.')[0]}.{'.'.join(base.split('.')[1:])}" if "." in base else f"{prefix}-{base}")
    return sorted(candidates)


def parse_crtsh_names(rows: Iterable[dict[str, Any] | str], domain: str) -> list[str]:
    """Parse crt.sh-style rows into unique in-scope DNS names."""
    base = base_domain_from_target(domain)
    names: set[str] = set()
    for row in rows:
        raw = row.get("name_value") if isinstance(row, dict) else row
        for name in str(raw or "").splitlines():
            clean = name.strip().lower().lstrip("*.").strip(".")
            if clean.endswith(base):
                names.add(clean)
    return sorted(names)


def fetch_crtsh_names(domain: str, *, timeout: float = 10.0) -> list[str]:
    """Fetch Certificate Transparency names from crt.sh for passive recon."""
    base = base_domain_from_target(domain)
    url = f"https://crt.sh/?q=%25.{quote(base)}&output=json"
    with urlopen(url, timeout=timeout) as response:
        payload = response.read().decode("utf-8", errors="replace")
    try:
        rows = json.loads(payload)
    except json.JSONDecodeError:
        rows = []
    return parse_crtsh_names(rows if isinstance(rows, list) else [], base)


def classify_exposed_files(urls: Iterable[str]) -> list[AssetCandidate]:
    """Classify sensitive configuration and backup-looking URLs."""
    assets: list[AssetCandidate] = []
    for url in urls:
        path = urlparse(url).path or str(url)
        if EXPOSED_FILE_RE.search(path):
            risk = "config-exposure" if any(marker in path.lower() for marker in (".env", "config", "web.config", ".git")) else "backup-exposure"
            assets.append(AssetCandidate("exposed-file", str(url), "url", risk))
    return assets


def build_port_review_plan(host: str, *, ports: Iterable[int] = TOP_LIGHT_PORTS) -> dict[str, Any]:
    """Build a light port review plan without opening sockets."""
    clean = base_domain_from_target(host)
    return {
        "kind": "port-review-plan",
        "host": clean,
        "ports": [int(port) for port in ports],
        "safety": "This is a plan only. Run active port checks only when program scope permits it.",
    }


def check_tcp_port(host: str, port: int, *, timeout: float = 1.0) -> bool:
    """Check one TCP port. Use only when port checks are authorized."""
    try:
        with socket.create_connection((base_domain_from_target(host), int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def scan_ports_light(host: str, *, ports: Iterable[int] = TOP_LIGHT_PORTS,
                     timeout: float = 1.0) -> dict[str, Any]:
    """Run a small TCP port check set when explicitly authorized."""
    clean = base_domain_from_target(host)
    open_ports = [int(port) for port in ports if check_tcp_port(clean, int(port), timeout=timeout)]
    return {
        "kind": "light-port-scan",
        "host": clean,
        "open_ports": open_ports,
        "tested_ports": [int(port) for port in ports],
    }


def build_recon_plan(target: str, *, include_ports: bool = True) -> dict[str, Any]:
    """Build a passive-first recon plan for an authorized target."""
    domain = base_domain_from_target(target)
    subdomains = generate_subdomain_candidates(domain)
    paths = [f"https://{domain}/{word}" for word in DEFAULT_PATH_WORDS]
    plan = {
        "kind": "recon-plan",
        "target": target,
        "domain": domain,
        "subdomain_candidates": subdomains,
        "exposed_file_candidates": paths,
        "screenshot_plan": {
            "enabled": False,
            "reason": "Screenshotting subdomains should run only after scope confirmation.",
        },
    }
    if include_ports:
        plan["port_review"] = build_port_review_plan(domain)
    return plan


def recon_findings_from_assets(assets: Iterable[AssetCandidate]) -> list[Finding]:
    """Create review findings from recon asset candidates."""
    findings: list[Finding] = []
    for asset in assets:
        findings.append(make_finding(
            check="recon-asset-discovery",
            severity="medium" if asset.risk == "config-exposure" else "low",
            title="Sensitive-looking asset candidate requires validation",
            evidence=f"{asset.value} matched {asset.risk}",
            recommendation="Validate with a single authorized request before treating this as exposure.",
            category=CATEGORY_CHAINING,
            confidence=CONFIDENCE_HIGH,
            confidence_score=0.82,
            exploitability=EXPLOITABILITY_CONDITIONAL,
            finding_type=FINDING_TYPE_OBSERVATION,
            metadata=asset.to_dict(),
        ))
    return findings
