# headercheck

[![tests](https://github.com/thibaultpy2006-ai/headercheck/actions/workflows/tests.yml/badge.svg)](https://github.com/thibaultpy2006-ai/headercheck/actions/workflows/tests.yml)

A command-line tool that checks a website's **HTTP security headers** from a single GET request, just like a browser would. No port scanning, no intrusion attempt: the analysis is passive.

## What it checks

| Header | What is evaluated |
|---|---|
| Strict-Transport-Security | presence, duration (`max-age`), `includeSubDomains` |
| Content-Security-Policy | presence, `unsafe-inline`, script coverage |
| X-Frame-Options / `frame-ancestors` | clickjacking protection |
| X-Content-Type-Options | `nosniff` |
| Referrer-Policy | URL leakage to third-party sites |
| Permissions-Policy | restriction of sensitive browser APIs |
| Server / X-Powered-By | software version disclosure |

## Installation

```bash
git clone https://github.com/thibaultpy2006-ai/headercheck.git
cd headercheck
python -m pip install .
```

## Usage

```bash
headercheck example.com
headercheck https://example.com example.org --json
```

Output levels: `[OK]`, `[INFO]`, `[WARN]`, `[CRIT]`.

Exit code: `0` no critical issue, `1` at least one critical issue, `2` site unreachable. Usable in continuous integration.

## Tests

```bash
python -m unittest discover -s tests
```

The tests use fake HTTP responses and need no network access.

## Responsible use

Only analyse websites you are responsible for or are authorised to audit.

## Licence

MIT
