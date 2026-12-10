"""Interface en ligne de commande."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from typing import Optional, Sequence

from .checks import HeaderResult, analyze, fetch_url

LABELS = {"ok": "[OK]  ", "info": "[INFO]", "warning": "[WARN]", "critical": "[CRIT]"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="headercheck",
        description="Contrôle passif des en-têtes de sécurité HTTP d'un site (une requête GET, comme un navigateur).",
    )
    parser.add_argument("urls", nargs="+", help="URL(s) ou domaine(s) à analyser, par exemple example.com")
    parser.add_argument("--json", action="store_true", help="affiche le résultat au format JSON")
    parser.add_argument("--timeout", type=float, default=8.0, help="délai maximal par requête, en secondes (défaut : 8)")
    return parser


def _print_text(url: str, results: list[HeaderResult]) -> None:
    print(f"== {url} ==")
    for result in results:
        print(result.name)
        if result.value:
            print(f"  valeur : {result.value}")
        for finding in result.findings:
            print(f"  {LABELS[finding.severity]} {finding.message}")
    print()


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Code de sortie : 0 = aucun problème critique, 1 = au moins un, 2 = URL injoignable."""
    args = build_parser().parse_args(argv)
    report: dict[str, list[dict]] = {}
    exit_code = 0
    for raw in args.urls:
        try:
            fetched = fetch_url(raw, timeout=args.timeout)
        except Exception as exc:
            print(f"Erreur sur {raw} : {exc}", file=sys.stderr)
            exit_code = 2
            continue
        results = analyze(fetched)
        report[fetched.url] = [asdict(r) for r in results]
        if any(f.severity == "critical" for r in results for f in r.findings):
            exit_code = max(exit_code, 1)
        if not args.json:
            _print_text(fetched.url, results)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    return exit_code
