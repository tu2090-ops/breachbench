# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.4.x | Yes |
| 1.3.x | Yes |
| Older than 1.3 | No |

## Reporting a vulnerability

Please report security issues through [GitHub Security Advisories](https://github.com/tu2090-ops/breachbench/security/advisories/new). Do not open a public issue, pull request, or discussion for an undisclosed vulnerability.

Include the affected version or commit, a description of the issue, and steps to reproduce when you can do so safely.

## What to expect

- We aim to acknowledge a report within **7 days**.
- We aim to share a status update or fix plan within **30 days**.
- Please keep the report private until a fix is released or we agree the issue can be disclosed.

## Scope notes

- `labs/vulnerable_api/` is an **intentionally vulnerable** local lab. Flaws in `/vuln/*` routes are expected and are not security bugs unless a hardened counterpart fails to enforce the documented control.
- `data/` and `samples/` contain synthetic, inert fixtures only. Do not send live malware or real credentials.
- The Guardrail Shield and scanners are defensive evaluation tools; they are not a runtime WAF or production malware sandbox.
