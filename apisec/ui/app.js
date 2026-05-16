const form = document.querySelector("#scanForm");
const submitBtn = document.querySelector("#submitBtn");
const formError = document.querySelector("#formError");
const targetInput = document.querySelector("#targetInput");
const baseDomainInput = document.querySelector("#baseDomainInput");
const profileSelect = document.querySelector("#profileSelect");
const profileHelpTitle = document.querySelector("#profileHelpTitle");
const profileHelpText = document.querySelector("#profileHelpText");
const jobTitle = document.querySelector("#jobTitle");
const jobState = document.querySelector("#jobState");
const progressBar = document.querySelector("#progressBar");
const jobLog = document.querySelector("#jobLog");
const artifactList = document.querySelector("#artifactList");
const metricTargets = document.querySelector("#metricTargets");
const metricFindings = document.querySelector("#metricFindings");
const metricErrors = document.querySelector("#metricErrors");

let currentJobId = null;
let pollTimer = null;

const profileCopy = {
  "low-noise": {
    title: "Recomendado - bug bounty web",
    text: "Equilibrado para alvo autorizado: headers, cookies, CORS, TLS, conteudo, cache, metodos, debug e SQLi GET com baixo volume de requisicoes.",
  },
  passive: {
    title: "Passivo - minimo ruido",
    text: "Mais conservador: faz revisao basica com GET e evita probes extras. Bom para escopo sensivel ou primeira checagem.",
  },
  "auth-review": {
    title: "Com login - revisao autenticada",
    text: "Pensado para revisar areas com sessao/autenticacao. Continua sem acoes destrutivas e usa ritmo mais lento.",
  },
  "api-bac": {
    title: "API/BAC - mais cauteloso",
    text: "Focado em APIs e controle de acesso. Ritmo bem mais lento, dry-run primeiro e paradas de seguranca mais estritas.",
  },
};

function deriveHost(value) {
  const raw = value.trim();
  if (!raw) return "";
  try {
    const url = raw.includes("://") ? new URL(raw) : new URL(`https://${raw}`);
    const host = url.hostname.toLowerCase();
    return host.startsWith("www.") ? host.slice(4) : host;
  } catch {
    return raw.split("/")[0].replace(/^www\./, "").toLowerCase();
  }
}

function updateProfileHelp() {
  const copy = profileCopy[profileSelect.value] || profileCopy["low-noise"];
  profileHelpTitle.textContent = copy.title;
  profileHelpText.textContent = copy.text;
}

profileSelect.addEventListener("change", updateProfileHelp);
updateProfileHelp();

targetInput.addEventListener("blur", () => {
  if (!baseDomainInput.value.trim()) {
    baseDomainInput.value = deriveHost(targetInput.value);
  }
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  formError.textContent = "";
  submitBtn.disabled = true;

  const data = new FormData(form);
  const checks = [...form.querySelectorAll("input[name='checks']:checked")].map((item) => item.value);
  const payload = {
    program_name: data.get("program_name"),
    program_url: data.get("program_url"),
    target: data.get("target"),
    base_domain: data.get("base_domain"),
    checks: checks.length ? checks : ["all"],
    profile: data.get("profile"),
    timeout: data.get("timeout"),
    request_budget: data.get("request_budget"),
    max_subdomains: data.get("max_subdomains"),
    include_subdomains: data.get("include_subdomains") === "on",
    subdomains_authorized: data.get("subdomains_authorized") === "on",
    manual_subdomains: data.get("manual_subdomains"),
    authorized: data.get("authorized") === "on",
    create_bundle: data.get("create_bundle") === "on",
    enable_audit: data.get("enable_audit") === "on",
    audit_rigorous: data.get("audit_rigorous") === "on",
    audit_analyze_js: data.get("audit_analyze_js") === "on",
    audit_probe_params: data.get("audit_probe_params") === "on",
    audit_probe_sqli: data.get("audit_probe_sqli") === "on",
    audit_auto_fuzz: data.get("audit_auto_fuzz") === "on",
    audit_api_focus: data.get("audit_api_focus") === "on",
    audit_critical_focus: data.get("audit_critical_focus") === "on",
    audit_fingerprint: data.get("audit_fingerprint") === "on",
    audit_history: data.get("audit_history") === "on",
    audit_response_diff: data.get("audit_response_diff") === "on",
    audit_api_mode: data.get("audit_api_mode") === "on",
    audit_max_depth: data.get("audit_max_depth"),
    audit_max_urls: data.get("audit_max_urls"),
    audit_max_auto_fuzz_probes: data.get("audit_max_auto_fuzz_probes"),
    audit_max_critical_probes: data.get("audit_max_critical_probes"),
    enable_advanced_plan: data.get("enable_advanced_plan") === "on",
    advanced_oob_domain: data.get("advanced_oob_domain"),
    advanced_openapi_spec: data.get("advanced_openapi_spec"),
  };

  try {
    const response = await fetch("/api/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const body = await response.json();
    if (!response.ok) {
      throw new Error(body.error || "Falha ao iniciar job.");
    }
    currentJobId = body.job.id;
    renderJob(body.job);
    startPolling();
  } catch (error) {
    formError.textContent = error.message;
  } finally {
    submitBtn.disabled = false;
  }
});

function startPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(fetchJob, 1400);
  fetchJob();
}

async function fetchJob() {
  if (!currentJobId) return;
  try {
    const response = await fetch(`/api/jobs/${encodeURIComponent(currentJobId)}`);
    const body = await response.json();
    if (response.ok) {
      renderJob(body.job);
      if (["completed", "failed"].includes(body.job.status)) {
        clearInterval(pollTimer);
      }
    }
  } catch {
    jobState.textContent = "offline";
    jobState.className = "state failed";
  }
}

function renderJob(job) {
  jobTitle.textContent = job.request?.target || job.id;
  jobState.textContent = job.status;
  jobState.className = `state ${job.status}`;
  progressBar.style.width = `${job.progress || 0}%`;
  jobLog.textContent = (job.log || []).join("\n") || "Sem logs.";

  const summary = job.summary || {};
  metricTargets.textContent = summary.targets_scanned ?? 0;
  metricFindings.textContent = summary.total_findings ?? 0;
  metricErrors.textContent = summary.targets_with_errors ?? 0;

  const artifacts = job.artifacts || {};
  artifactList.innerHTML = "";
  for (const [kind, path] of Object.entries(artifacts)) {
    const name = path.split("/").pop();
    const link = document.createElement("a");
    link.href = `/artifacts/${encodeURIComponent(job.id)}/${encodeURIComponent(name)}`;
    link.target = kind === "html" ? "_blank" : "_self";
    link.rel = "noopener";
    link.textContent = labelForArtifact(kind);
    const suffix = document.createElement("span");
    suffix.textContent = name;
    link.appendChild(suffix);
    artifactList.appendChild(link);
  }

  if (job.error) {
    formError.textContent = job.error;
  }
}

function labelForArtifact(kind) {
  return {
    json: "JSON",
    markdown: "Markdown",
    html: "HTML",
    scope: "Escopo",
    advanced_json: "Plano avancado JSON",
    advanced_markdown: "Plano avancado MD",
    bundle_zip: "Pacote ZIP",
  }[kind] || kind;
}
