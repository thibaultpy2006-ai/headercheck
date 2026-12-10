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
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    if not match:
        result.add("critical", "max-age absent ou illisible : le navigateur ignore l'en-tête (RFC 6797 §6.1.1).")
        return result
    max_age = int(match.group(1))
    if max_age == 0:
        # max-age=0 est l'ordre explicite d'OUBLIER la politique HSTS.
        result.add("critical", "max-age=0 : HSTS est explicitement désactivé, le downgrade vers HTTP redevient possible.")
        return result
    if max_age < 15552000:  # 180 jours, seuil usuel de preload
        result.add("warning", f"max-age={max_age}s : inférieur à 180 jours, trop court pour une protection durable.")
    else:
        result.add("ok", f"max-age={max_age}s.")
    if "includesubdomains" not in value.lower():
        result.add("warning", "includeSubDomains absent : les sous-domaines ne sont pas couverts.")
    return result


def _csp_directives(value: str) -> dict[str, list[str]]:
    """'a b; c d' -> {"a": ["b"], "c": ["d"]}. Seule la 1re occurrence d'une directive compte (CSP3 §2.2)."""
    directives: dict[str, list[str]] = {}
    for part in value.replace(",", ";").split(";"):
        tokens = part.strip().lower().split()
        if tokens and tokens[0] not in directives:
            directives[tokens[0]] = tokens[1:]
    return directives


def _check_csp(headers: Mapping[str, str]) -> HeaderResult:
    result = HeaderResult("Content-Security-Policy")
    value = _get(headers, "Content-Security-Policy")
    if not value:
        result.add("warning", "Absent : aucune restriction sur les scripts/ressources pouvant s'exécuter (protection XSS en moins).")
        return result
    result.value = value
    directives = _csp_directives(value)
    # Les scripts sont régis par script-src, ou à défaut par default-src.
    scripts = directives.get("script-src", directives.get("default-src"))
    if scripts is None:
        result.add("warning", "Ni default-src ni script-src définis : la politique ne couvre pas l'exécution de scripts.")
        return result
    # Avec un nonce ou un hash, les navigateurs CSP2+ ignorent 'unsafe-inline' : ce n'est plus une faille.
    has_nonce_or_hash = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for t in scripts)
    weak = False
    if "'unsafe-inline'" in scripts and not has_nonce_or_hash:
        result.add("warning", "'unsafe-inline' autorisé pour les scripts : affaiblit fortement la protection contre l'injection de script.")
        weak = True
    if "'unsafe-eval'" in scripts:
        result.add("warning", "'unsafe-eval' autorisé : eval() et équivalents restent utilisables par un script injecté.")
        weak = True
    if any(t in ("*", "http:", "https:", "data:") for t in scripts):
        result.add("warning", "Source de scripts trop large (*, http:, https: ou data:) : n'importe quel domaine peut fournir un script.")
        weak = True
    if not weak:
        result.add("ok", "Politique présente avec une restriction sur les scripts.")
    return result


def _check_frame_options(headers: Mapping[str, str]) -> HeaderResult:
    result = HeaderResult("X-Frame-Options / frame-ancestors")
    ancestors = _csp_directives(_get(headers, "Content-Security-Policy") or "").get("frame-ancestors")
    if ancestors is not None:
        # frame-ancestors l'emporte sur X-Frame-Options dans les navigateurs modernes.
        result.value = "frame-ancestors " + " ".join(ancestors)
        if any(t in ("*", "http:", "https:") for t in ancestors):
            result.add("warning", "frame-ancestors autorise n'importe quel site à intégrer la page (clickjacking possible).")
        else:
            result.add("ok", "Protection anti-clickjacking via frame-ancestors (CSP).")
        return result
    value = _get(headers, "X-Frame-Options")
    if not value:
        result.add("warning", "Absent : le site peut être intégré dans un <iframe> par un autre site (clickjacking).")
        return result
    result.value = value
    if value.strip().upper() in ("DENY", "SAMEORIGIN"):
        result.add("ok", f"{value.strip().upper()}.")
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
    if value.strip().lower() == "nosniff":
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
    # Liste possible ("a, b") : le navigateur applique la DERNIÈRE valeur qu'il connaît.
    known = {"no-referrer", "no-referrer-when-downgrade", "same-origin", "origin", "strict-origin",
             "origin-when-cross-origin", "strict-origin-when-cross-origin", "unsafe-url"}
    tokens = [t.strip().lower() for t in value.split(",") if t.strip().lower() in known]
    if not tokens:
        result.add("warning", f"« {value} » : aucune valeur reconnue, le navigateur applique son comportement par défaut.")
        return result
    if tokens[-1] in leaky:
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
