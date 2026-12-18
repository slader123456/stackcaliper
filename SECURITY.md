# Security Policy

## Supported Versions

StackCaliper maintains active security fixes for the current release line (`v1.16.0`) as well as the rolling `@latest` and `@v1` GitHub Action tags.

| Release / Tag | Supported |
| :--- | :--- |
| `v1.16.0` / `@latest` / `@v1` | Yes |
| Older pinned minor releases | Upgrade to `@latest` or `@v1` |

## Reporting a Vulnerability

Please report security issues privately and do not disclose unpatched vulnerabilities in public GitHub issues.

- **Security Contact:** `security@stackcaliper.ca`
- **RFC 9116 Discovery:** [https://stackcaliper.ca/.well-known/security.txt](https://stackcaliper.ca/.well-known/security.txt)
- **Public Disclosure Policy:** [https://stackcaliper.ca/security/](https://stackcaliper.ca/security/)

Include reproduction steps, affected component (`stackcaliper-guard` CLI, GitHub Action workflow, REST/MCP API, or portal authentication), impact summary, and optional proof-of-concept inputs (with real credentials redacted). We acknowledge reports promptly and coordinate patch verification before public advisory notes are published.

## Scope & Client Hygiene

- `stackcaliper-guard` evaluates repository manifests locally inside your runner or terminal without transmitting source trees over the network.
- Always supply REST and MCP API credentials via `Authorization: Bearer sc_live_...` HTTP headers rather than query-string parameters.
