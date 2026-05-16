"""Bilingual report labels and explanations for HTML output."""
from __future__ import annotations

from typing import Any


SEVERITY_COPY = {
    "critical": {
        "label": "CRITICAL / Critico",
        "explanation": (
            "EN: Direct evidence of severe impact, such as compromise or broad exposure. "
            "PT: Evidencia direta de impacto severo, como comprometimento ou exposicao ampla."
        ),
    },
    "high": {
        "label": "HIGH / Alto",
        "explanation": (
            "EN: Strong evidence and likely practical security impact. "
            "PT: Evidencia forte e impacto de seguranca provavelmente pratico."
        ),
    },
    "medium": {
        "label": "MEDIUM / Medio",
        "explanation": (
            "EN: Plausible impact, but context, chaining, or manual validation may be needed. "
            "PT: Impacto plausivel, mas pode exigir contexto, encadeamento ou validacao manual."
        ),
    },
    "low": {
        "label": "LOW / Baixo",
        "explanation": (
            "EN: Limited direct impact, hardening issue, or useful lead for a chain. "
            "PT: Impacto direto limitado, melhoria de hardening ou pista util para encadeamento."
        ),
    },
    "info": {
        "label": "INFO / Informativo",
        "explanation": (
            "EN: Context or inventory item, not a vulnerability by itself. "
            "PT: Item de contexto ou inventario, nao e vulnerabilidade sozinho."
        ),
    },
}


CONFIDENCE_COPY = {
    "high": (
        "EN: The evidence is directly observed and low-noise. "
        "PT: A evidencia foi observada diretamente e tem baixo ruido."
    ),
    "medium": (
        "EN: The signal is meaningful, but still benefits from manual confirmation. "
        "PT: O sinal e relevante, mas ainda se beneficia de confirmacao manual."
    ),
    "low": (
        "EN: Weak signal or review lead; do not report without more evidence. "
        "PT: Sinal fraco ou pista de revisao; nao reporte sem mais evidencia."
    ),
}


CATEGORY_COPY = {
    "exploitable vulnerability": (
        "EN: The tool observed behavior that can plausibly be exploited. "
        "PT: A ferramenta observou comportamento que pode ser exploravel."
    ),
    "hardening issue": (
        "EN: Defensive control is missing, weak, or misconfigured. "
        "PT: Controle defensivo ausente, fraco ou mal configurado."
    ),
    "requires chaining": (
        "EN: Useful security signal, but impact usually depends on another weakness. "
        "PT: Sinal util, mas o impacto geralmente depende de outra falha."
    ),
    "informational": (
        "EN: Helpful context for triage, not a vulnerability claim. "
        "PT: Contexto util para triagem, nao uma afirmacao de vulnerabilidade."
    ),
}


TYPE_COPY = {
    "vulnerability": (
        "EN: Reportable candidate when the program accepts this impact. "
        "PT: Candidato a reporte quando o programa aceita esse impacto."
    ),
    "observation": (
        "EN: Manual-review lead; validate impact before reporting. "
        "PT: Pista para revisao manual; valide o impacto antes de reportar."
    ),
    "information": (
        "EN: Inventory or context. "
        "PT: Inventario ou contexto."
    ),
}


def severity_label(severity: str) -> str:
    """Return a bilingual severity label."""
    key = str(severity or "info").lower()
    return SEVERITY_COPY.get(key, SEVERITY_COPY["info"])["label"]


def severity_explanation(severity: str) -> str:
    """Return a bilingual severity explanation."""
    key = str(severity or "info").lower()
    return SEVERITY_COPY.get(key, SEVERITY_COPY["info"])["explanation"]


def confidence_explanation(confidence: str) -> str:
    """Return a bilingual confidence explanation."""
    key = str(confidence or "medium").lower()
    return CONFIDENCE_COPY.get(key, CONFIDENCE_COPY["medium"])


def category_explanation(category: str) -> str:
    """Return a bilingual category explanation."""
    return CATEGORY_COPY.get(str(category or "").lower(), CATEGORY_COPY["hardening issue"])


def type_explanation(finding_type: str) -> str:
    """Return a bilingual finding type explanation."""
    return TYPE_COPY.get(str(finding_type or "").lower(), TYPE_COPY["observation"])


def field(item: Any, name: str, default: Any = "") -> Any:
    """Read a dataclass/object attribute or dictionary key."""
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def severity_guide_rows() -> str:
    """Return static bilingual severity-guide HTML rows."""
    rows = []
    for severity in ("critical", "high", "medium", "low", "info"):
        rows.append(
            "<tr>"
            f"<td><strong>{SEVERITY_COPY[severity]['label']}</strong></td>"
            f"<td>{SEVERITY_COPY[severity]['explanation']}</td>"
            "</tr>"
        )
    return "".join(rows)
