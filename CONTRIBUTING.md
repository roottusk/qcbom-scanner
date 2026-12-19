# Contributing

Thanks for helping with **QCBOM Scanner**. This project is early; prefer small, reviewable PRs that match the locked architecture (Go scanner core + React UI, NIST PQC MVP policy).

## Getting started

1. Fork / branch from `main`.
2. Install [Go 1.22+](https://go.dev/dl/) and [Node 20+](https://nodejs.org/).
3. Run local checks before opening a PR:

```bash
# Scanner
cd scanner && go test ./... && go build -o bin/qcbom ./cmd/qcbom

# UI
cd ui && npm install && npm run typecheck && npm run build
```

## Where to work

| Area | Path | Notes |
|------|------|--------|
| CLI / orchestration | `scanner/cmd/qcbom`, `scanner/internal/cli` | Keep `scan`, `report`, and `ingest` sharing report/CBOM writers |
| Detectors | `scanner/internal/discovery` | Facts only — no policy judgments |
| Rules | `scanner/internal/rules`, `.../nist_pqc` | Versioned packs; CNSA later |
| Report / CBOM JSON | `scanner/internal/report`, `scanner/internal/cbom` | Stable schemas for UI/CI |
| SaaS UI | `ui/` | Findings list is the product surface |

## Design reminders

- **Facts ≠ judgments.** Detectors emit evidence; rulesets emit verdicts.
- **No secrets** in source, fixtures, or default configs (see `SECURITY.md`).
- Prefer plain-language comments when introducing CBOM / PQC / CNSA concepts.
- Do not add production credentials, GitHub tokens, or hardcoded admin passwords.

## Pull requests

- Describe the user-visible change and how you tested locally.
- Keep scaffolds and stubs clearly labeled when behavior is illustrative.
- Avoid drive-by refactors unrelated to the PR goal.

## Code of conduct

Be respectful. This is a learning-friendly OSS project — explain jargon when you introduce it.
