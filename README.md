# headercheck

[![tests](https://github.com/thibaultpy2006-ai/headercheck/actions/workflows/tests.yml/badge.svg)](https://github.com/thibaultpy2006-ai/headercheck/actions/workflows/tests.yml)

Outil en ligne de commande qui contrôle les **en-têtes de sécurité HTTP** d'un site à partir d'une simple requête GET, comme le ferait un navigateur. Aucun scan de ports, aucune tentative d'intrusion : l'analyse est passive.

## Ce qui est vérifié

| En-tête | Ce qui est évalué |
|---|---|
| Strict-Transport-Security | présence, durée (`max-age`), `includeSubDomains` |
| Content-Security-Policy | présence, `unsafe-inline`, couverture des scripts |
| X-Frame-Options / `frame-ancestors` | protection contre le clickjacking |
| X-Content-Type-Options | `nosniff` |
| Referrer-Policy | fuite d'URL vers des sites tiers |
| Permissions-Policy | restriction des API navigateur sensibles |
| Server / X-Powered-By | divulgation de version logicielle |

## Installation

```bash
git clone https://github.com/thibaultpy2006-ai/headercheck.git
cd headercheck
python -m pip install .
```

## Utilisation

```bash
headercheck example.com
headercheck https://example.com example.org --json
```

Niveaux affichés : `[OK]`, `[INFO]`, `[WARN]`, `[CRIT]`.

Code de sortie : `0` aucun problème critique, `1` au moins un problème critique, `2` site injoignable. Utilisable en intégration continue.

## Tests

```bash
python -m unittest discover -s tests
```

Les tests utilisent des réponses HTTP factices et ne nécessitent aucun accès réseau.

## Usage responsable

N'analysez que des sites dont vous êtes responsable ou que vous avez le droit d'auditer.

## Licence

MIT
