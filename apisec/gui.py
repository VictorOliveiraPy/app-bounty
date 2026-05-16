"""Local browser UI for provider-free bug bounty web reviews."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import asyncio
import html
import ipaddress
import json
import mimetypes
import os
import re
import shutil
import threading
import uuid
import webbrowser
from typing import Any, Optional
from urllib.parse import quote, unquote, urlparse

import requests
import yaml

from apisec.audit import run_web_audit
from apisec.bundles import create_bundle
from apisec.profiles import PROFILES
from apisec.report_i18n import (
    category_explanation,
    confidence_explanation,
    severity_explanation,
    severity_guide_rows,
    severity_label,
    type_explanation,
)
from apisec.scope import ScopePolicy
from apisec.webscan import CHECK_CHOICES, expand_checks, normalize_target, run_web_scan


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_ARTIFACT_DIR = "gui_runs"
MAX_BODY_BYTES = 64 * 1024
MAX_LOG_LINES = 300
MAX_SUBDOMAINS = 50
HOST_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


@dataclass(frozen=True)
class ScanRequest:
    target: str
    target_url: str
    target_host: str
    base_domain: str
    program_name: str
    program_url: str
    checks: tuple[str, ...]
    profile: str
    timeout: float
    request_budget: int
    include_subdomains: bool
    subdomains_authorized: bool
    max_subdomains: int
    manual_subdomains: tuple[str, ...]
    create_bundle: bool
    enable_audit: bool
    audit_max_depth: int
    audit_max_urls: int
    audit_analyze_js: bool
    audit_probe_params: bool
    audit_probe_sqli: bool
    audit_auto_fuzz: bool
    audit_max_auto_fuzz_probes: int
    audit_api_focus: bool
    audit_critical_focus: bool
    audit_max_critical_probes: int
    audit_history: bool
    audit_response_diff: bool
    audit_fingerprint: bool
    audit_api_mode: bool
    audit_rigorous: bool
    enable_advanced_plan: bool
    advanced_oob_domain: str
    advanced_openapi_spec: str

    def public_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "target_url": self.target_url,
            "target_host": self.target_host,
            "base_domain": self.base_domain,
            "program_name": self.program_name,
            "program_url": self.program_url,
            "checks": list(self.checks),
            "profile": self.profile,
            "timeout": self.timeout,
            "request_budget": self.request_budget,
            "include_subdomains": self.include_subdomains,
            "subdomains_authorized": self.subdomains_authorized,
            "max_subdomains": self.max_subdomains,
            "manual_subdomains": list(self.manual_subdomains),
            "create_bundle": self.create_bundle,
            "enable_audit": self.enable_audit,
            "audit_max_depth": self.audit_max_depth,
            "audit_max_urls": self.audit_max_urls,
            "audit_analyze_js": self.audit_analyze_js,
            "audit_probe_params": self.audit_probe_params,
            "audit_probe_sqli": self.audit_probe_sqli,
            "audit_auto_fuzz": self.audit_auto_fuzz,
            "audit_max_auto_fuzz_probes": self.audit_max_auto_fuzz_probes,
            "audit_api_focus": self.audit_api_focus,
            "audit_critical_focus": self.audit_critical_focus,
            "audit_max_critical_probes": self.audit_max_critical_probes,
            "audit_history": self.audit_history,
            "audit_response_diff": self.audit_response_diff,
            "audit_fingerprint": self.audit_fingerprint,
            "audit_api_mode": self.audit_api_mode,
            "audit_rigorous": self.audit_rigorous,
            "enable_advanced_plan": self.enable_advanced_plan,
            "advanced_oob_domain": self.advanced_oob_domain,
            "advanced_openapi_spec": self.advanced_openapi_spec,
        }


class GuiState:
    def __init__(self, artifact_root: str = DEFAULT_ARTIFACT_DIR) -> None:
        self.artifact_root = Path(artifact_root).resolve()
        self.artifact_root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.jobs: dict[str, dict[str, Any]] = {}

    def create_job(self, payload: dict[str, Any]) -> dict[str, Any]:
        request = parse_scan_request(payload)
        job_id = _new_job_id(request.base_domain)
        job = {
            "id": job_id,
            "status": "queued",
            "progress": 0,
            "created_at": _now(),
            "updated_at": _now(),
            "request": request.public_dict(),
            "log": ["Job criado."],
            "summary": {},
            "artifacts": {},
            "error": None,
        }
        with self._lock:
            self.jobs[job_id] = job
        thread = threading.Thread(
            target=self._run_job,
            args=(job_id, request),
            name=f"apisec-gui-{job_id}",
            daemon=True,
        )
        thread.start()
        return self.get_job(job_id) or job

    def get_job(self, job_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            job = self.jobs.get(job_id)
            return json.loads(json.dumps(job)) if job else None

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            jobs = list(self.jobs.values())
            jobs.sort(key=lambda item: item.get("created_at", ""), reverse=True)
            return [
                {
                    "id": job["id"],
                    "status": job["status"],
                    "progress": job["progress"],
                    "created_at": job["created_at"],
                    "updated_at": job["updated_at"],
                    "request": job["request"],
                    "summary": job.get("summary", {}),
                    "artifacts": job.get("artifacts", {}),
                    "error": job.get("error"),
                }
                for job in jobs
            ]

    def artifact_for(self, job_id: str, filename: str) -> Optional[Path]:
        job = self.get_job(job_id)
        if not job:
            return None
        for path in (job.get("artifacts") or {}).values():
            candidate = Path(path)
            if candidate.name == filename and candidate.exists():
                return candidate
        return None

    def _run_job(self, job_id: str, request: ScanRequest) -> None:
        run_dir = self.artifact_root / f"{_stamp()}-{_slug(request.base_domain)}-{job_id[-6:]}"
        try:
            run_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
            self._update(job_id, status="running", progress=2)
            self._log(job_id, f"Programa: {request.program_name or 'nao informado'}")
            self._log(job_id, f"Target principal: {request.target}")
            if request.audit_rigorous:
                self._log(job_id, "Modo rigoroso ativo: relatorio principal usara somente evidencias fortes.")

            scope_path = run_dir / "scope.generated.yaml"
            allowed_hosts = _allowed_hosts_for(request)
            scope_data = {
                "name": f"gui-{request.base_domain}",
                "authorized": True,
                "allowed_hosts": allowed_hosts,
                "forbidden_paths": [
                    "/admin",
                    "/logout",
                    "/delete",
                    "/account/delete",
                    "/billing",
                    "/payments",
                ],
                "request_budget": {
                    "default": request.request_budget,
                    "web_scan": request.request_budget,
                },
            }
            scope_path.write_text(yaml.safe_dump(scope_data, sort_keys=False), encoding="utf-8")
            _chmod_private(scope_path)
            scope = ScopePolicy(
                name=scope_data["name"],
                path=str(scope_path),
                authorized=True,
                allowed_hosts=allowed_hosts,
                forbidden_paths=scope_data["forbidden_paths"],
                request_budget=scope_data["request_budget"],
            )
            self._log(job_id, f"Escopo temporario criado com {len(allowed_hosts)} host(s).")
            self._update(job_id, progress=8)

            discovered: list[str] = []
            discovery_notes: list[str] = []
            if request.include_subdomains:
                self._log(job_id, f"Buscando subdominios passivos para {request.base_domain}.")
                remaining = max(0, request.max_subdomains - len(request.manual_subdomains))
                if remaining:
                    discovered, discovery_notes = discover_subdomains(
                        request.base_domain,
                        limit=remaining,
                        timeout=min(max(request.timeout, 3.0), 12.0),
                    )
                for note in discovery_notes:
                    self._log(job_id, note)
            self._update(job_id, progress=15)

            targets = _scan_targets(request, discovered)
            self._log(job_id, f"{len(targets)} alvo(s) selecionado(s) para scan.")
            scans = []
            audits = []
            errors = []
            advanced_plan: Optional[dict[str, Any]] = None
            advanced_json_path: Optional[Path] = None
            advanced_md_path: Optional[Path] = None
            total = max(len(targets), 1)
            for index, target in enumerate(targets, start=1):
                self._log(job_id, f"[{index}/{total}] Scan: {target}")
                try:
                    if request.enable_audit:
                        audit = asyncio.run(run_web_audit(
                            target,
                            request.checks,
                            timeout=request.timeout,
                            profile_name=request.profile,
                            scope=scope,
                            max_depth=request.audit_max_depth,
                            max_urls=request.audit_max_urls,
                            analyze_js=request.audit_analyze_js,
                            probe_params=request.audit_probe_params,
                            probe_sqli=request.audit_probe_sqli,
                            auto_fuzz=request.audit_auto_fuzz,
                            max_auto_fuzz_probes=request.audit_max_auto_fuzz_probes,
                            api_focus=request.audit_api_focus,
                            critical_focus=request.audit_critical_focus,
                            max_critical_probes=request.audit_max_critical_probes,
                            include_history=request.audit_history,
                            response_diff=request.audit_response_diff,
                            fingerprint=request.audit_fingerprint,
                            api_mode=request.audit_api_mode,
                            max_js_files=150 if request.audit_rigorous else 30,
                            max_param_tests=150 if request.audit_rigorous else 30,
                            max_history_urls=500 if request.audit_rigorous else 100,
                            rigorous=request.audit_rigorous,
                            confirmed_only=request.audit_rigorous,
                        ))
                        audits.append(audit.to_dict())
                        scans.append(audit.web_scan)
                        sev = _severity_counts(audit.findings)
                    else:
                        result = run_web_scan(
                            target,
                            request.checks,
                            timeout=request.timeout,
                            profile_name=request.profile,
                            scope=scope,
                        )
                        scans.append(result)
                        sev = _severity_counts(result.findings)
                    sev_text = ", ".join(f"{k}={v}" for k, v in sev.items()) or "sem findings"
                    self._log(job_id, f"Concluido: {target} ({sev_text}).")
                except Exception as exc:  # Keep the campaign reportable even on one bad host.
                    error = {"target": target, "error": f"{exc.__class__.__name__}: {exc}"}
                    errors.append(error)
                    self._log(job_id, f"Erro em {target}: {error['error']}")
                    if "budget" in str(exc).lower() or "request budget" in str(exc).lower():
                        self._log(job_id, "Orcamento de requisicoes atingido; encerrando scans restantes.")
                        break
                progress = 15 + int((index / total) * 72)
                self._update(job_id, progress=min(progress, 87))

            if request.enable_advanced_plan:
                self._log(job_id, "Gerando plano avancado seguro: API, OOB, IDOR, recon, fuzzing, chains e compliance.")
                try:
                    from apisec.advanced_plan import (
                        build_advanced_plan,
                        write_advanced_json,
                        write_advanced_markdown,
                    )

                    advanced_plan = build_advanced_plan(
                        request.target_url,
                        openapi_spec=request.advanced_openapi_spec or None,
                        canary_domain=request.advanced_oob_domain or None,
                        scope_domains=[request.base_domain, request.target_host],
                        authorization_confirmed=True,
                        budget=request.request_budget,
                    )
                    advanced_json_path = run_dir / "advanced_plan.json"
                    advanced_md_path = run_dir / "advanced_plan.md"
                    write_advanced_json(advanced_plan, str(advanced_json_path))
                    write_advanced_markdown(advanced_plan, str(advanced_md_path))
                    self._log(job_id, "Plano avancado gerado.")
                except Exception as exc:
                    error = {
                        "target": request.target,
                        "error": f"advanced plan: {exc.__class__.__name__}: {exc}",
                    }
                    errors.append(error)
                    self._log(job_id, f"Plano avancado falhou: {error['error']}")
                self._update(job_id, progress=90)

            campaign = _campaign_payload(
                request=request,
                scans=scans,
                audits=audits,
                errors=errors,
                discovered_subdomains=discovered,
                discovery_notes=discovery_notes,
                scope=scope,
                advanced_plan=advanced_plan,
            )
            json_path = run_dir / "campaign_results.json"
            md_path = run_dir / "campaign_report.md"
            html_path = run_dir / "campaign_report.html"
            json_path.write_text(json.dumps(campaign, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            md_path.write_text(render_campaign_markdown(campaign), encoding="utf-8")
            html_path.write_text(render_campaign_html(campaign), encoding="utf-8")
            for path in (json_path, md_path, html_path):
                _chmod_private(path)

            artifacts: dict[str, str] = {
                "json": str(json_path),
                "markdown": str(md_path),
                "html": str(html_path),
                "scope": str(scope_path),
            }
            if advanced_json_path and advanced_json_path.exists():
                artifacts["advanced_json"] = str(advanced_json_path)
            if advanced_md_path and advanced_md_path.exists():
                artifacts["advanced_markdown"] = str(advanced_md_path)
            if request.create_bundle:
                bundle_root = run_dir / "bundles"
                bundle_artifacts = [str(json_path), str(md_path), str(html_path), str(scope_path)]
                if advanced_json_path:
                    bundle_artifacts.append(str(advanced_json_path))
                if advanced_md_path:
                    bundle_artifacts.append(str(advanced_md_path))
                bundle_dir = create_bundle(
                    str(bundle_root),
                    "bug-bounty-web-campaign",
                    bundle_artifacts,
                    metadata={
                        "program_name": request.program_name,
                        "program_url": request.program_url,
                        "target": request.target,
                        "base_domain": request.base_domain,
                        "checks": list(request.checks),
                        "advanced_plan": bool(advanced_plan),
                    },
                    scope=scope,
                )
                zip_base = Path(bundle_dir)
                zip_path = shutil.make_archive(str(zip_base), "zip", bundle_dir)
                _chmod_private(zip_path)
                artifacts["bundle_zip"] = zip_path

            self._update(
                job_id,
                status="completed",
                progress=100,
                summary=campaign["summary"],
                artifacts=artifacts,
            )
            self._log(job_id, "Relatorios gerados.")
        except Exception as exc:
            self._update(
                job_id,
                status="failed",
                progress=100,
                error=f"{exc.__class__.__name__}: {exc}",
            )
            self._log(job_id, f"Falha geral: {exc.__class__.__name__}: {exc}")

    def _update(self, job_id: str, **fields: Any) -> None:
        with self._lock:
            job = self.jobs[job_id]
            job.update(fields)
            job["updated_at"] = _now()

    def _log(self, job_id: str, message: str) -> None:
        with self._lock:
            job = self.jobs[job_id]
            job.setdefault("log", []).append(f"{datetime.now().strftime('%H:%M:%S')} {message}")
            if len(job["log"]) > MAX_LOG_LINES:
                job["log"] = job["log"][-MAX_LOG_LINES:]
            job["updated_at"] = _now()


def serve_gui(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    open_browser: bool = True,
    artifact_dir: str = DEFAULT_ARTIFACT_DIR,
) -> int:
    """Start the local browser UI and block until Ctrl+C."""
    state = GuiState(artifact_dir)
    handler = _handler_factory(state)
    server = ThreadingHTTPServer((host, port), handler)
    url = f"http://{host}:{server.server_port}/"
    print(f"[+] apisec GUI running at {url}")
    print("[!] Use only for targets you own or are explicitly allowed to test.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] GUI stopped.")
    finally:
        server.server_close()
    return 0


def parse_scan_request(payload: dict[str, Any]) -> ScanRequest:
    if not payload.get("authorized"):
        raise ValueError("Confirme que voce tem autorizacao para testar o alvo.")

    target = str(payload.get("target") or "").strip()
    if not target:
        raise ValueError("Informe o target.")
    target_url = normalize_target(target)[0]
    target_host = _normalize_host(target_url)

    base_domain = str(payload.get("base_domain") or "").strip()
    if base_domain:
        base_domain = _normalize_host(base_domain)
    else:
        base_domain = _default_base_domain(target_host)

    include_subdomains = bool(payload.get("include_subdomains"))
    subdomains_authorized = bool(payload.get("subdomains_authorized"))
    if include_subdomains and not subdomains_authorized:
        raise ValueError("Marque que o programa autoriza subdominios antes de incluir wildcard.")
    if include_subdomains and (_is_ip_or_localhost(base_domain) or "." not in base_domain):
        raise ValueError("Subdominios exigem um dominio base valido, como example.com.")
    if not (target_host == base_domain or target_host.endswith("." + base_domain)):
        raise ValueError("O target precisa estar dentro do dominio base informado.")

    checks_raw = payload.get("checks") or ["all"]
    if not isinstance(checks_raw, list):
        raise ValueError("checks precisa ser uma lista.")
    checks = tuple(expand_checks([str(item) for item in checks_raw]))
    if any(check not in CHECK_CHOICES for check in checks):
        raise ValueError("Tipo de teste invalido.")

    profile = str(payload.get("profile") or "low-noise")
    if profile not in PROFILES:
        raise ValueError(f"Profile invalido: {profile}")

    timeout = _bounded_float(payload.get("timeout"), default=10.0, minimum=1.0, maximum=60.0)
    request_budget = _bounded_int(payload.get("request_budget"), default=80, minimum=1, maximum=1000)
    max_subdomains = _bounded_int(payload.get("max_subdomains"), default=10, minimum=0, maximum=MAX_SUBDOMAINS)

    manual_raw = str(payload.get("manual_subdomains") or "")
    manual_subdomains = tuple(parse_manual_subdomains(manual_raw, base_domain))
    if manual_subdomains and not include_subdomains:
        raise ValueError("Ative subdominios para usar a lista manual.")
    enable_audit = bool(payload.get("enable_audit", False))
    audit_max_depth = _bounded_int(payload.get("audit_max_depth"), default=2, minimum=0, maximum=4)
    audit_max_urls = _bounded_int(payload.get("audit_max_urls"), default=40, minimum=1, maximum=300)
    audit_max_auto_fuzz_probes = _bounded_int(
        payload.get("audit_max_auto_fuzz_probes"),
        default=30,
        minimum=0,
        maximum=100,
    )
    audit_max_critical_probes = _bounded_int(
        payload.get("audit_max_critical_probes"),
        default=20,
        minimum=0,
        maximum=100,
    )
    audit_rigorous = bool(payload.get("audit_rigorous", False))
    if audit_rigorous:
        request_budget = max(request_budget, 800)
        audit_max_depth = max(audit_max_depth, 4)
        audit_max_urls = max(audit_max_urls, 300)
        audit_max_auto_fuzz_probes = max(audit_max_auto_fuzz_probes, 60)
        audit_max_critical_probes = max(audit_max_critical_probes, 60)
    enable_advanced_plan = bool(payload.get("enable_advanced_plan", False))
    advanced_oob_domain = str(payload.get("advanced_oob_domain") or "").strip()
    advanced_openapi_spec = str(payload.get("advanced_openapi_spec") or "").strip()
    if advanced_oob_domain:
        if "://" in advanced_oob_domain:
            raise ValueError("Dominio OOB deve ser apenas um host/canary, nao uma URL. Ex: abc123.oast.me")
        _normalize_host(advanced_oob_domain)
        if advanced_oob_domain in {target_host, base_domain} or advanced_oob_domain.endswith("." + base_domain):
            raise ValueError("Dominio OOB nao deve ser o alvo. Use um canary seu, como abc123.oast.me.")
    if advanced_openapi_spec and not Path(advanced_openapi_spec).expanduser().exists():
        if advanced_openapi_spec.startswith(("http://", "https://")):
            raise ValueError("OpenAPI local deve ser caminho de arquivo, nao URL. Ex: /home/vh/alvo/openapi.yaml")
        raise ValueError("Arquivo OpenAPI/Swagger informado nao existe.")

    return ScanRequest(
        target=target,
        target_url=target_url,
        target_host=target_host,
        base_domain=base_domain,
        program_name=str(payload.get("program_name") or "").strip()[:160],
        program_url=str(payload.get("program_url") or "").strip()[:300],
        checks=checks,
        profile=profile,
        timeout=timeout,
        request_budget=request_budget,
        include_subdomains=include_subdomains,
        subdomains_authorized=subdomains_authorized,
        max_subdomains=max_subdomains,
        manual_subdomains=manual_subdomains,
        create_bundle=bool(payload.get("create_bundle", True)),
        enable_audit=enable_audit,
        audit_max_depth=audit_max_depth,
        audit_max_urls=audit_max_urls,
        audit_analyze_js=bool(payload.get("audit_analyze_js", True)) or audit_rigorous,
        audit_probe_params=bool(payload.get("audit_probe_params", True)) or audit_rigorous,
        audit_probe_sqli=bool(payload.get("audit_probe_sqli", True)) or audit_rigorous,
        audit_auto_fuzz=bool(payload.get("audit_auto_fuzz", True)) or audit_rigorous,
        audit_max_auto_fuzz_probes=audit_max_auto_fuzz_probes,
        audit_api_focus=bool(payload.get("audit_api_focus", True)) or audit_rigorous,
        audit_critical_focus=bool(payload.get("audit_critical_focus", True)) or audit_rigorous,
        audit_max_critical_probes=audit_max_critical_probes,
        audit_history=bool(payload.get("audit_history", False)) or audit_rigorous,
        audit_response_diff=bool(payload.get("audit_response_diff", False)) or audit_rigorous,
        audit_fingerprint=bool(payload.get("audit_fingerprint", True)) or audit_rigorous,
        audit_api_mode=bool(payload.get("audit_api_mode", False)),
        audit_rigorous=audit_rigorous,
        enable_advanced_plan=enable_advanced_plan,
        advanced_oob_domain=advanced_oob_domain,
        advanced_openapi_spec=str(Path(advanced_openapi_spec).expanduser()) if advanced_openapi_spec else "",
    )


def parse_manual_subdomains(raw: str, base_domain: str) -> list[str]:
    hosts: list[str] = []
    seen: set[str] = set()
    for item in raw.replace(",", "\n").splitlines():
        item = item.strip()
        if not item:
            continue
        host = _normalize_host(item)
        if host == base_domain:
            continue
        if not host.endswith("." + base_domain):
            raise ValueError(f"Subdominio fora do dominio base: {host}")
        if host not in seen:
            hosts.append(host)
            seen.add(host)
    return hosts


def discover_subdomains(base_domain: str, *, limit: int, timeout: float = 8.0) -> tuple[list[str], list[str]]:
    """Discover subdomains passively from certificate transparency."""
    if limit <= 0:
        return [], ["Limite de subdominios ja atingido pela lista manual."]
    notes: list[str] = []
    found: list[str] = []
    url = f"https://crt.sh/?q=%25.{quote(base_domain)}&output=json"
    try:
        response = requests.get(
            url,
            timeout=timeout,
            headers={"User-Agent": "apisec-gui/0.2 (passive bug bounty review)"},
        )
        response.raise_for_status()
        rows = response.json()
        if not isinstance(rows, list):
            rows = []
        found = hosts_from_crt_rows(rows, base_domain, limit=limit)
        notes.append(f"crt.sh retornou {len(found)} subdominio(s) util(is).")
    except Exception as exc:
        notes.append(f"Descoberta passiva via crt.sh falhou: {exc.__class__.__name__}: {exc}")
    return found, notes


def hosts_from_crt_rows(rows: list[dict[str, Any]], base_domain: str, *, limit: int) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    base_domain = _normalize_host(base_domain)
    for row in rows:
        value = str(row.get("name_value") or row.get("common_name") or "")
        for raw_name in value.splitlines():
            name = raw_name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if not name or "_" in name:
                continue
            try:
                name = _normalize_host(name)
            except ValueError:
                continue
            if name == base_domain or not name.endswith("." + base_domain):
                continue
            if name in seen:
                continue
            found.append(name)
            seen.add(name)
            if len(found) >= limit:
                return found
    return found


def render_campaign_markdown(campaign: dict[str, Any]) -> str:
    summary = campaign["summary"]
    lines = [
        "# apisec - Bug Bounty Web Campaign",
        "",
        f"- **Program**: `{campaign['program']['name'] or 'n/a'}`",
        f"- **Program URL**: `{campaign['program']['url'] or 'n/a'}`",
        f"- **Target**: `{campaign['target']['input']}`",
        f"- **Base domain**: `{campaign['target']['base_domain']}`",
        f"- **Generated at**: `{campaign['generated_at']}`",
        f"- **Authorization**: operator confirmed authorized testing in the local GUI",
        f"- **Profile**: `{campaign['options']['profile']}`",
        f"- **Checks**: `{', '.join(campaign['options']['checks'])}`",
        f"- **Expanded audit**: `{campaign['options'].get('enable_audit', False)}`",
        f"- **Advanced safe plan**: `{campaign['options'].get('enable_advanced_plan', False)}`",
        "",
        "## Summary",
        "",
        f"- Targets selected: {summary['targets_selected']}",
        f"- Targets scanned: {summary['targets_scanned']}",
        f"- Targets with errors: {summary['targets_with_errors']}",
        f"- Total findings: {summary['total_findings']}",
        f"- Review queue: {summary.get('review_queue', 0)}",
        "",
    ]
    if summary["severity_counts"]:
        lines.extend(["| Severity | Count |", "|---|---|"])
        for severity in ("critical", "high", "medium", "low", "info"):
            count = summary["severity_counts"].get(severity)
            if count:
                lines.append(f"| **{severity.upper()}** | {count} |")
        lines.append("")
    if campaign["subdomains"]["enabled"]:
        lines.extend([
            "## Subdomains",
            "",
            f"- Manual: {len(campaign['subdomains']['manual'])}",
            f"- Discovered: {len(campaign['subdomains']['discovered'])}",
            "",
        ])
        for note in campaign["subdomains"]["notes"]:
            lines.append(f"- {note}")
        lines.append("")
    if campaign.get("advanced_plan"):
        advanced_summary = campaign["advanced_plan"].get("summary") or {}
        lines.extend([
            "## Advanced Safe Plan",
            "",
            f"- API findings: {advanced_summary.get('api_findings', 0)}",
            f"- API focus endpoints: {advanced_summary.get('api_focus_endpoints', 0)}",
            f"- Critical focus candidates: {advanced_summary.get('critical_focus_candidates', 0)}",
            f"- IDOR candidates: {advanced_summary.get('idor_candidates', 0)}",
            f"- Fuzzing probes planned: {advanced_summary.get('fuzzing_probes', 0)}",
            f"- OOB payloads planned: {advanced_summary.get('oob_payloads', 0)}",
            f"- Vulnerability chains: {advanced_summary.get('chains', 0)}",
            f"- Compliance allowed: {advanced_summary.get('compliance_allowed')}",
            "",
        ])

    lines.extend(["## Targets", ""])
    target_items = campaign.get("audits") or campaign["scans"]
    for item in target_items:
        scan = item.get("web_scan") if "web_scan" in item else item
        findings = item.get("findings") or scan.get("findings") or []
        review_findings = item.get("review_findings") or []
        lines.extend([
            f"### {scan['target']}",
            "",
            f"- Final URL: `{scan.get('final_url')}`",
            f"- Status: `{scan.get('status_code')}`",
            f"- Findings: {len(findings)}",
            f"- Review queue: {len(review_findings)}",
            "",
        ])
        if "crawl" in item and item.get("crawl"):
            crawl = item["crawl"]
            lines.extend([
                f"- Crawled URLs: {len(crawl.get('urls') or [])}",
                f"- Forms: {len(crawl.get('forms') or [])}",
                f"- JS files: {len(item.get('javascript') or [])}",
                "",
            ])
        for finding in findings:
            lines.extend([
                f"#### {str(finding.get('severity', '')).upper()} - {finding.get('title')}",
                "",
                f"- **Check**: {finding.get('check')}",
                f"- **Type**: {finding.get('finding_type')}",
                f"- **Category**: {finding.get('category')}",
                f"- **Confidence**: {finding.get('confidence')} ({finding.get('confidence_score')})",
                f"- **Exploitability**: {finding.get('exploitability')}",
                f"- **Evidence**: {finding.get('evidence')}",
                f"- **Recommendation**: {finding.get('recommendation')}",
                "",
            ])
            if finding.get("curl_command"):
                lines.extend([
                    "- **Reproduce manually**:",
                    "",
                    "  ```bash",
                    "  " + str(finding.get("curl_command")).replace("\n", "\n  "),
                    "  ```",
                    "",
                ])
    if campaign["errors"]:
        lines.extend(["## Errors", ""])
        for error in campaign["errors"]:
            lines.append(f"- `{error['target']}`: {error['error']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_campaign_html(campaign: dict[str, Any]) -> str:
    summary = campaign["summary"]
    severity_rows = "".join(
        f"<tr><td>{html.escape(severity_label(sev))}</td><td>{count}</td>"
        f"<td>{html.escape(severity_explanation(sev))}</td></tr>"
        for sev, count in summary["severity_counts"].items()
    )
    target_rows = []
    finding_sections = []
    target_items = campaign.get("audits") or campaign["scans"]
    for item in target_items:
        scan = item.get("web_scan") if "web_scan" in item else item
        findings = item.get("findings") or scan.get("findings") or []
        crawl = item.get("crawl") or {}
        inventory = ""
        if crawl:
            inventory = (
                f"<br><small>{len(crawl.get('urls') or [])} URLs, "
                f"{len(crawl.get('forms') or [])} forms, "
                f"{len(item.get('javascript') or [])} JS</small>"
            )
        target_rows.append(
            "<tr>"
            f"<td><code>{html.escape(str(scan.get('target')))}</code></td>"
            f"<td>{html.escape(str(scan.get('status_code')))}</td>"
            f"<td>{len(findings)}{inventory}</td>"
            f"<td>{len(item.get('review_findings') or [])}</td>"
            f"<td><code>{html.escape(str(scan.get('final_url')))}</code></td>"
            "</tr>"
        )
        if findings:
            cards = []
            for finding in findings:
                severity = str(finding.get("severity") or "info").lower()
                finding_type = str(finding.get("finding_type") or "observation")
                category = str(finding.get("category") or "hardening issue")
                confidence = str(finding.get("confidence") or "medium")
                curl_row = ""
                if finding.get("curl_command"):
                    curl_row = (
                        "<dt>Reproduce / Reproduzir</dt>"
                        f"<dd><code>{html.escape(str(finding.get('curl_command')))}</code></dd>"
                    )
                cards.append(f"""
                <article class="finding {html.escape(severity)}">
                  <h3>{html.escape(severity_label(severity))} - {html.escape(str(finding.get('title')))}</h3>
                  <dl>
                    <dt>Target</dt><dd><code>{html.escape(str(scan.get('target')))}</code></dd>
                    <dt>Check / Teste</dt><dd>{html.escape(str(finding.get('check')))}</dd>
                    <dt>Type / Tipo</dt><dd>{html.escape(finding_type)}<br><small>{html.escape(type_explanation(finding_type))}</small></dd>
                    <dt>Severity / Severidade</dt><dd>{html.escape(severity_explanation(severity))}</dd>
                    <dt>Category / Categoria</dt><dd>{html.escape(category)}<br><small>{html.escape(category_explanation(category))}</small></dd>
                    <dt>Confidence / Confianca</dt><dd>{html.escape(confidence)} ({html.escape(str(finding.get('confidence_score')))})<br><small>{html.escape(confidence_explanation(confidence))}</small></dd>
                    <dt>Exploitability / Explorabilidade</dt><dd>{html.escape(str(finding.get('exploitability')))}</dd>
                    <dt>Evidence / Evidencia</dt><dd><code>{html.escape(str(finding.get('evidence')))}</code></dd>
                    <dt>Recommendation / Correcao</dt><dd>{html.escape(str(finding.get('recommendation')))}</dd>
                    {curl_row}
                  </dl>
                </article>
                """)
            finding_sections.append("".join(cards))

    errors = "".join(
        f"<li><code>{html.escape(str(error['target']))}</code>: {html.escape(str(error['error']))}</li>"
        for error in campaign["errors"]
    )
    subdomain_notes = "".join(
        f"<li>{html.escape(str(note))}</li>" for note in campaign["subdomains"]["notes"]
    )
    advanced_summary_html = "<p>Advanced safe plan not enabled.</p>"
    if campaign.get("advanced_plan"):
        advanced_summary = campaign["advanced_plan"].get("summary") or {}
        advanced_summary_html = f"""
        <table>
          <tbody>
            <tr><th>API findings</th><td>{html.escape(str(advanced_summary.get('api_findings', 0)))}</td></tr>
            <tr><th>API focus endpoints</th><td>{html.escape(str(advanced_summary.get('api_focus_endpoints', 0)))}</td></tr>
            <tr><th>Critical focus candidates</th><td>{html.escape(str(advanced_summary.get('critical_focus_candidates', 0)))}</td></tr>
            <tr><th>IDOR candidates</th><td>{html.escape(str(advanced_summary.get('idor_candidates', 0)))}</td></tr>
            <tr><th>Fuzzing probes</th><td>{html.escape(str(advanced_summary.get('fuzzing_probes', 0)))}</td></tr>
            <tr><th>OOB payloads</th><td>{html.escape(str(advanced_summary.get('oob_payloads', 0)))}</td></tr>
            <tr><th>Chains</th><td>{html.escape(str(advanced_summary.get('chains', 0)))}</td></tr>
            <tr><th>Compliance</th><td>{'allowed' if advanced_summary.get('compliance_allowed') else 'review required'}</td></tr>
          </tbody>
        </table>
        """
    checks = ", ".join(campaign["options"]["checks"])
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>apisec Campaign Report</title>
  <style>
    :root {{
      color-scheme: light;
      --ink: #18212f;
      --muted: #5d6675;
      --line: #d8dee8;
      --paper: #fbfaf7;
      --panel: #ffffff;
      --green: #0f7b61;
      --blue: #1d5fd1;
      --amber: #a25b13;
      --red: #b42318;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--paper);
      color: var(--ink);
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.45;
    }}
    header, main {{ width: min(1180px, calc(100% - 32px)); margin: 0 auto; }}
    header {{ padding: 28px 0 18px; border-bottom: 1px solid var(--line); }}
    h1 {{ margin: 0 0 8px; font-size: 42px; letter-spacing: 0; }}
    h2 {{ margin: 28px 0 12px; font-size: 22px; }}
    h3 {{ margin: 0 0 12px; font-size: 16px; }}
    p {{ margin: 6px 0; color: var(--muted); }}
    code {{ white-space: pre-wrap; word-break: break-word; }}
    .meta {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-top: 18px; }}
    .metric, .finding, table, .notes {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
    }}
    .metric {{ padding: 14px; min-height: 84px; }}
    .metric strong {{ display: block; font-size: 26px; }}
    table {{ width: 100%; border-collapse: collapse; overflow: hidden; }}
    th, td {{ border-bottom: 1px solid var(--line); padding: 10px 12px; text-align: left; vertical-align: top; }}
    tr:last-child td {{ border-bottom: 0; }}
    .finding {{ margin: 12px 0; padding: 14px 16px; border-left: 5px solid var(--muted); }}
    .finding.high, .finding.critical {{ border-left-color: var(--red); }}
    .finding.medium {{ border-left-color: var(--amber); }}
    .finding.low {{ border-left-color: var(--blue); }}
    .finding.info {{ border-left-color: var(--green); }}
    dl {{ display: grid; grid-template-columns: 160px minmax(0, 1fr); gap: 6px 12px; margin: 0; }}
    dt {{ font-weight: 700; color: var(--ink); }}
    dd {{ margin: 0; color: var(--muted); }}
    small {{ color: var(--muted); }}
    .notes {{ padding: 12px 18px; }}
    @media (max-width: 760px) {{
      .meta {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
      dl {{ grid-template-columns: 1fr; }}
      h1 {{ font-size: 32px; }}
    }}
  </style>
</head>
<body>
  <header>
    <h1>apisec Campaign Report / Relatorio de Campanha</h1>
    <p><strong>Program:</strong> {html.escape(campaign['program']['name'] or 'n/a')}</p>
    <p><strong>Target:</strong> <code>{html.escape(campaign['target']['input'])}</code></p>
    <p><strong>Base domain:</strong> <code>{html.escape(campaign['target']['base_domain'])}</code></p>
    <p><strong>Profile:</strong> {html.escape(campaign['options']['profile'])} | <strong>Checks:</strong> {html.escape(checks)}</p>
  </header>
  <main>
    <section class="meta">
      <div class="metric"><span>Targets</span><strong>{summary['targets_scanned']}</strong></div>
      <div class="metric"><span>Findings</span><strong>{summary['total_findings']}</strong></div>
      <div class="metric"><span>Review</span><strong>{summary.get('review_queue', 0)}</strong></div>
      <div class="metric"><span>Errors</span><strong>{summary['targets_with_errors']}</strong></div>
    </section>
    <section>
      <h2>Severity / Severidade</h2>
      <table><tbody>{severity_rows or '<tr><td>No findings</td><td>0</td></tr>'}</tbody></table>
    </section>
    <section>
      <h2>How to read severity / Como ler a severidade</h2>
      <table><tbody>{severity_guide_rows()}</tbody></table>
    </section>
    <section>
      <h2>Targets / Alvos</h2>
      <table>
        <thead><tr><th>Target</th><th>Status</th><th>Findings</th><th>Review</th><th>Final URL</th></tr></thead>
        <tbody>{''.join(target_rows) or '<tr><td colspan="5">No scans completed.</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>Subdomains / Subdominios</h2>
      <div class="notes"><ul>{subdomain_notes or '<li>Subdomain discovery not enabled or no notes.</li>'}</ul></div>
    </section>
    <section>
      <h2>Advanced Safe Plan / Plano avancado seguro</h2>
      {advanced_summary_html}
    </section>
    <section>
      <h2>Findings / Achados</h2>
      {''.join(finding_sections) or '<p>No findings from selected checks.</p>'}
    </section>
    <section>
      <h2>Errors / Erros</h2>
      <div class="notes"><ul>{errors or '<li>No scan errors.</li>'}</ul></div>
    </section>
  </main>
</body>
</html>
"""


def _handler_factory(state: GuiState) -> type[BaseHTTPRequestHandler]:
    ui_dir = Path(__file__).with_name("ui")

    class ApiSecGuiHandler(BaseHTTPRequestHandler):
        server_version = "apisec-gui/0.2"

        def log_message(self, fmt: str, *args: Any) -> None:
            print(f"[gui] {self.address_string()} - {fmt % args}")

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/":
                return self._serve_file(ui_dir / "index.html", "text/html; charset=utf-8")
            if path in {"/app.css", "/app.js"}:
                mime = "text/css" if path.endswith(".css") else "application/javascript"
                return self._serve_file(ui_dir / path.lstrip("/"), f"{mime}; charset=utf-8")
            if path == "/api/jobs":
                return self._json({"jobs": state.list_jobs()})
            if path.startswith("/api/jobs/"):
                job_id = path.rsplit("/", 1)[-1]
                job = state.get_job(job_id)
                if not job:
                    return self._json({"error": "job not found"}, status=404)
                return self._json({"job": job})
            if path.startswith("/artifacts/"):
                parts = [unquote(part) for part in path.split("/") if part]
                if len(parts) != 3:
                    return self._json({"error": "artifact not found"}, status=404)
                _, job_id, filename = parts
                artifact = state.artifact_for(job_id, filename)
                if not artifact:
                    return self._json({"error": "artifact not found"}, status=404)
                mime = mimetypes.guess_type(artifact.name)[0] or "application/octet-stream"
                return self._serve_file(artifact, mime)
            return self._json({"error": "not found"}, status=404)

        def do_HEAD(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/":
                return self._serve_headers(ui_dir / "index.html", "text/html; charset=utf-8")
            if path in {"/app.css", "/app.js"}:
                mime = "text/css" if path.endswith(".css") else "application/javascript"
                return self._serve_headers(ui_dir / path.lstrip("/"), f"{mime}; charset=utf-8")
            return self._json({"error": "not found"}, status=404)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/api/jobs":
                return self._json({"error": "not found"}, status=404)
            try:
                payload = self._read_json()
                job = state.create_job(payload)
            except ValueError as exc:
                return self._json({"error": str(exc)}, status=400)
            except Exception as exc:
                return self._json({"error": f"{exc.__class__.__name__}: {exc}"}, status=500)
            return self._json({"job": job}, status=201)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0 or length > MAX_BODY_BYTES:
                raise ValueError("JSON invalido ou muito grande.")
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError("JSON invalido.") from exc
            if not isinstance(data, dict):
                raise ValueError("Payload precisa ser um objeto JSON.")
            return data

        def _json(self, payload: dict[str, Any], status: int = 200) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _serve_file(self, path: Path, content_type: str) -> None:
            if not path.exists() or not path.is_file():
                return self._json({"error": "not found"}, status=404)
            body = path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if path.suffix == ".zip":
                self.send_header("Content-Disposition", f'attachment; filename="{path.name}"')
            self.end_headers()
            self.wfile.write(body)

        def _serve_headers(self, path: Path, content_type: str) -> None:
            if not path.exists() or not path.is_file():
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(path.stat().st_size))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

    return ApiSecGuiHandler


def _campaign_payload(
    *,
    request: ScanRequest,
    scans: list[Any],
    audits: list[dict[str, Any]],
    errors: list[dict[str, str]],
    discovered_subdomains: list[str],
    discovery_notes: list[str],
    scope: ScopePolicy,
    advanced_plan: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    scan_dicts = [scan.to_dict() for scan in scans]
    summary = _campaign_summary(scan_dicts, errors, request, discovered_subdomains, audits, advanced_plan)
    return {
        "kind": "bug-bounty-web-campaign",
        "generated_at": _now(),
        "program": {
            "name": request.program_name,
            "url": request.program_url,
        },
        "authorization": {
            "operator_confirmed": True,
            "subdomains_confirmed": request.subdomains_authorized,
            "confirmed_at": _now(),
        },
        "target": {
            "input": request.target,
            "target_url": request.target_url,
            "target_host": request.target_host,
            "base_domain": request.base_domain,
        },
        "options": {
            "checks": list(request.checks),
            "profile": request.profile,
            "timeout": request.timeout,
            "request_budget": request.request_budget,
            "max_subdomains": request.max_subdomains,
            "enable_audit": request.enable_audit,
            "audit_max_depth": request.audit_max_depth,
            "audit_max_urls": request.audit_max_urls,
            "audit_analyze_js": request.audit_analyze_js,
            "audit_probe_params": request.audit_probe_params,
            "audit_probe_sqli": request.audit_probe_sqli,
            "audit_auto_fuzz": request.audit_auto_fuzz,
            "audit_max_auto_fuzz_probes": request.audit_max_auto_fuzz_probes,
            "audit_api_focus": request.audit_api_focus,
            "audit_critical_focus": request.audit_critical_focus,
            "audit_max_critical_probes": request.audit_max_critical_probes,
            "audit_history": request.audit_history,
            "audit_response_diff": request.audit_response_diff,
            "audit_fingerprint": request.audit_fingerprint,
            "audit_api_mode": request.audit_api_mode,
            "audit_rigorous": request.audit_rigorous,
            "enable_advanced_plan": request.enable_advanced_plan,
            "advanced_oob_domain": request.advanced_oob_domain,
            "advanced_openapi_spec": request.advanced_openapi_spec,
        },
        "subdomains": {
            "enabled": request.include_subdomains,
            "manual": list(request.manual_subdomains),
            "discovered": discovered_subdomains,
            "notes": discovery_notes,
        },
        "scope": scope.summary(),
        "summary": summary,
        "scans": scan_dicts,
        "audits": audits,
        "advanced_plan": advanced_plan,
        "errors": errors,
    }


def _campaign_summary(scan_dicts: list[dict[str, Any]], errors: list[dict[str, str]],
                      request: ScanRequest, discovered_subdomains: list[str],
                      audits: Optional[list[dict[str, Any]]] = None,
                      advanced_plan: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    severity_counts: dict[str, int] = {}
    total_findings = 0
    review_queue = 0
    finding_sources = audits if audits else scan_dicts
    for item in finding_sources:
        findings = item.get("findings") or []
        review_queue += len(item.get("review_findings") or [])
        total_findings += len(findings)
        for finding in findings:
            severity = str(finding.get("severity") or "unknown").lower()
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
    ordered = {
        severity: severity_counts[severity]
        for severity in ("critical", "high", "medium", "low", "info", "unknown")
        if severity in severity_counts
    }
    return {
        "targets_selected": len(_scan_targets(request, discovered_subdomains)),
        "targets_scanned": len(audits) if audits else len(scan_dicts),
        "targets_with_errors": len(errors),
        "total_findings": total_findings,
        "review_queue": review_queue,
        "severity_counts": ordered,
        "advanced_plan": (advanced_plan or {}).get("summary") if advanced_plan else None,
    }


def _scan_targets(request: ScanRequest, discovered_subdomains: list[str]) -> list[str]:
    targets = [request.target]
    seen = {request.target_host}
    if request.include_subdomains:
        for host in list(request.manual_subdomains) + list(discovered_subdomains):
            if host in seen:
                continue
            seen.add(host)
            targets.append(host)
    return targets


def _allowed_hosts_for(request: ScanRequest) -> list[str]:
    allowed = {request.target_host}
    if request.include_subdomains:
        allowed.add(request.base_domain)
        allowed.add(f"*.{request.base_domain}")
        allowed.update(request.manual_subdomains)
    return sorted(allowed)


def _normalize_host(value: str) -> str:
    raw = str(value or "").strip().lower()
    if not raw:
        raise ValueError("Host vazio.")
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
    else:
        host = raw.split("/", 1)[0].split(":", 1)[0]
    host = host.strip("[]").strip().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if host == "localhost":
        return host
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Host invalido: {value}") from exc
    if not HOST_RE.match(host):
        raise ValueError(f"Host invalido: {value}")
    return host


def _default_base_domain(host: str) -> str:
    if host.startswith("www.") and host.count(".") >= 2:
        return host[4:]
    return host


def _is_ip_or_localhost(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _bounded_int(value: Any, *, default: int, minimum: int, maximum: int) -> int:
    if value in (None, ""):
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Valor numerico invalido.") from exc
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"Valor precisa estar entre {minimum} e {maximum}.")
    return parsed


def _bounded_float(value: Any, *, default: float, minimum: float, maximum: float) -> float:
    if value in (None, ""):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Valor numerico invalido.") from exc
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"Valor precisa estar entre {minimum} e {maximum}.")
    return parsed


def _severity_counts(findings: list[Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return {
        severity: counts[severity]
        for severity in ("critical", "high", "medium", "low", "info")
        if severity in counts
    }


def _new_job_id(base_domain: str) -> str:
    return f"{_stamp()}-{_slug(base_domain)}-{uuid.uuid4().hex[:8]}"


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", value).strip("-").lower()
    return slug[:48] or "target"


def _chmod_private(path: str | Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
