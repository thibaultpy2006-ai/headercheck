"""Contrôle passif des en-têtes de sécurité HTTP d'un site.

Ne fait qu'une requête GET normale (comme un navigateur) : aucun scan de
ports, aucune tentative d'intrusion. Évalue la présence et la qualité des
en-têtes qui protègent contre le clickjacking, l'injection de contenu, le
détournement de MIME-type et le downgrade HTTPS.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional

# (url_finale, code_statut, en_tetes) -> ouvre la connexion ; remplacé dans les
# tests par un faux client, et par `requests`/`httpx` en usage réel.
Fetch = Callable[[str], "FetchResult"]


@dataclass
class FetchResult:
    url: str
    status_code: int
    headers: Mapping[str, str]


@dataclass
class Finding:
    severity: str  # "ok" | "info" | "warning" | "critical"
    message: str


@dataclass
class HeaderResult:
    name: str
    value: Optional[str] = None
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity: str, message: str) -> None:
        self.findings.append(Finding(severity, message))


def _get(headers: Mapping[str, str], name: str) -> Optional[str]:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def _check_hsts(headers: Mapping[str, str], is_https: bool) -> HeaderResult:
    result = HeaderResult("Strict-Transport-Security")
    value = _get(headers, "Strict-Transport-Security")
    if not is_https:
        result.add("info", "Site servi en HTTP : HSTS n'a d'effet qu'en HTTPS.")
        return result
    if not value:
        result.add("critical", "Absent : un attaquant réseau peut forcer un downgrade vers HTTP (RFC 6797).")
        return result
    result.value = value
    match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    max_age = int(match.group(1)) if match else 0
    if max_age < 15552000:  # 180 jours, seuil usuel de preload
        result.add("warning", f"max-age={max_age}s : inférieur à 180 jours, trop court pour une protection durable.")
    else:
        result.add("ok", f"max-age={max_age}s.")
    if "includesubdomains" not in value.lower():
        result.add("warning", "includeSubDomains absent : les sous-domaines ne sont pas couverts.")
    return result


def _check_csp(headers: Mapping[str, str]) -> HeaderResult:
    result = HeaderResult("Content-Security-Policy")
    value = _get(headers, "Content-Security-Policy")
    if not value:
        result.add("warning", "Absent : aucune restriction sur les scripts/ressources pouvant s'exécuter (protection XSS en moins).")
        return result
    result.value = value
    directives = value.lower()
    if "unsafe-inline" in directives:
        result.add("warning", "'unsafe-inline' autorisé : affaiblit fortement la protection contre l'injection de script.")
    if "default-src" not in directives and "script-src" not in directives:
        result.add("warning", "Ni default-src ni script-src définis : la politique ne couvre probablement pas l'exécution de scripts.")
    else:
        result.add("ok", "Politique présente avec une restriction sur les scripts.")
    return result


def _check_frame_options(headers: Mapping[str, str]) -> HeaderResult:
    result = HeaderResult("X-Frame-Options / frame-ancestors")
    csp = _get(headers, "Content-Security-Policy") or ""
    if "frame-ancestors" in csp.lower():
        result.value = "frame-ancestors (CSP)"
        result.add("ok", "Protection anti-clickjacking via frame-ancestors (CSP).")
        return result
    value = _get(headers, "X-Frame-Options")
    if not value:
        result.add("warning", "Absent : le site peut être intégré dans un <iframe> par un autre site (clickjacking).")
        return result
    result.value = value
    if value.upper() in ("DENY", "SAMEORIGIN"):
        result.add("ok", f"{value.upper()}.")
    else:
        result.add("warning", f"Valeur « {value} » non standard.")
    return result


def _check_content_type_options(headers: Mapping[str, str]) -> HeaderResult:
    result = HeaderResult("X-Content-Type-Options")
    value = _get(headers, "X-Content-Type-Options")
    if not value:
        result.add("warning", "Absent : le navigateur peut réinterpréter le type d'un fichier (MIME sniffing).")
        return result
    result.value = value
    if value.lower() == "nosniff":
        result.add("ok", "nosniff.")
    else:
        result.add("warning", f"Valeur « {value} » inattendue (nosniff est la seule valeur utile).")
    return result


def _check_referrer_policy(headers: Mapping[str, str]) -> HeaderResult:
    result = HeaderResult("Referrer-Policy")
    value = _get(headers, "Referrer-Policy")
    if not value:
        result.add("info", "Absent : le navigateur applique son comportement par défaut, qui peut fuiter l'URL complète vers des sites tiers.")
        return result
    result.value = value
    leaky = {"unsafe-url", "no-referrer-when-downgrade"}
    if value.lower().strip() in leaky:
        result.add("warning", f"« {value} » : expose l'URL complète (avec ses paramètres) aux sites tiers liés.")
    else:
        result.add("ok", f"« {value} ».")
    return result


def _check_permissions_policy(headers: Mapping[str, str]) -> HeaderResult:
    result = HeaderResult("Permissions-Policy")
    value = _get(headers, "Permissions-Policy")
    if not value:
        result.add("info", "Absent : aucune restriction explicite sur les API navigateur sensibles (caméra, micro, géolocalisation).")
        return result
    result.value = value
    result.add("ok", "Présent.")
    return result


def _check_server_banner(headers: Mapping[str, str]) -> HeaderResult:
    result = HeaderResult("Server / X-Powered-By")
    server = _get(headers, "Server")
    powered_by = _get(headers, "X-Powered-By")
    disclosed = [v for v in (server, powered_by) if v and re.search(r"\d", v)]
    if disclosed:
        result.value = ", ".join(disclosed)
        result.add("info", "Version logicielle exposée dans un en-tête : facilite le ciblage de failles connues.")
    elif server or powered_by:
        result.value = ", ".join(v for v in (server, powered_by) if v)
        result.add("ok", "Technologie annoncée mais sans numéro de version.")
    else:
        result.add("ok", "Aucune bannière.")
    return result


def analyze(fetch_result: FetchResult) -> list[HeaderResult]:
    """Évalue les en-têtes d'une réponse HTTP déjà récupérée."""
    is_https = fetch_result.url.lower().startswith("https://")
    return [
        _check_hsts(fetch_result.headers, is_https),
        _check_csp(fetch_result.headers),
        _check_frame_options(fetch_result.headers),
        _check_content_type_options(fetch_result.headers),
        _check_referrer_policy(fetch_result.headers),
        _check_permissions_policy(fetch_result.headers),
        _check_server_banner(fetch_result.headers),
    ]


def fetch_url(url: str, timeout: float = 8.0) -> FetchResult:
    """Récupère une URL avec `requests` (import local : les tests n'en ont pas besoin)."""
    import requests

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = f"https://{url}"
    response = requests.get(url, timeout=timeout, allow_redirects=True)
    return FetchResult(url=response.url, status_code=response.status_code, headers=response.headers)
