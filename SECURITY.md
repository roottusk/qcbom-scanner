# Security and secure distribution

## No secrets in the repository

- Never commit API tokens, GitHub App private keys, passwords, `.env` files with values, or customer clone data.
- Use environment variables / a secrets manager for SaaS deploy (later). Local CLI needs no cloud credentials for path scans.
- Findings and CBOM output must **not** contain private keys, passwords, or raw high-entropy secrets — metadata about *usage* only.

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

## Reporting issues

If you discover a vulnerability in this project, open a private security advisory on GitHub (or contact the maintainers) rather than filing a public issue with exploit details.
