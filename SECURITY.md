# Security Policy

## Supported versions

Security fixes target the **latest published release** (currently **v0.1.0+** on the [Releases](https://github.com/roottusk/qcbom-scanner/releases) page) and the `main` branch. Older tags are not actively patched.

## Reporting a vulnerability

If you find a vulnerability **in this project** (scanner, UI, release artifacts, or docs that could cause harm):

1. Prefer a **private GitHub Security Advisory** on this repository (Security → Advisories → New draft advisory), or email the maintainers.
2. Do **not** open a public issue with exploit details, PoCs, or sensitive data.
3. Include enough detail to reproduce (affected version/tag, OS, steps) — without attaching secrets.

We will acknowledge the report and work on a fix before any public disclosure.

## What this tool is (and is not)

QCBOM Scanner produces a **crypto inventory** from **static analysis**. Findings are migration-planning line items (where crypto appears + NIST PQC classification), **not**:

- a guarantee that all crypto was found,
- a penetration test or exploit assessment,
- urgent “quantum risk right now” scoring,
- proof that a system is safe or unsafe.

Treat scan output as planning input; verify important locations manually.

## No secrets in issues or reports

- Never paste API tokens, passwords, private keys, `.env` values, customer clone data, or production secrets into issues, PRs, advisories, or sample outputs.
- Findings and CBOM output must describe *usage* only — not embed private keys, passwords, or raw high-entropy secrets.
- Local CLI path scans need no cloud credentials.

## No secrets in the repository

- Never commit API tokens, GitHub App private keys, passwords, `.env` files with values, or customer clone data.
- Use environment variables / a secrets manager for SaaS deploy (later).

## Auth expectations (SaaS — later)

- Default **admin** account on first boot.
- **Forced password change** before normal use.
- No baked-in default password in images or source.

## Supply chain (planned)

| Practice | Status |
|----------|--------|
| GitHub Releases via GoReleaser (tag `v*`) | Wired — see README “Releases” |
| Signed releases (e.g. cosign / Sigstore) | Planned — not yet wired |
| SBOM for **this tool** (dependencies of scanner + UI) | Planned |
| Dependabot / Renovate | Planned |
| Reproducible / documented release builds | Planned |

Until signed releases exist, treat published binaries as unverified: prefer building from a tagged source with `go build` / `npm run build`, or at least check `checksums.txt` from the Release.
