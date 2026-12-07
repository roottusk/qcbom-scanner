# QCBOM Scanner

Scan repositories for **cryptographic usage**, emit a **CBOM** (Cryptographic Bill of Materials), and list **findings** that are not ready under a **NIST PQC** policy.

This repository is an early **MVP scaffold**: wiring for a Go CLI + React UI, stub detectors, and a versioned `nist_pqc` rules interface. Real GitHub org ingestion and production detectors are not implemented yet.

## Plain-language glossary

| Term | Meaning |
|------|---------|
| **PQC** | Post-quantum cryptography — algorithms meant to resist large quantum computers. |
| **NIST PQC** | NIST’s standards for those algorithms (e.g. ML-KEM, ML-DSA, SLH-DSA). **MVP readiness uses this policy.** |
| **CNSA** | NSA algorithm suites for National Security Systems. Related to NIST PQC but **not the same**; tagging comes later. |
| **CBOM** | Inventory of crypto assets (algorithms, keys, protocols) — like an SBOM, but for crypto. We target **CycloneDX** CBOM. |
| **Finding** | A UI/CLI line item: *where* crypto was found + *whether* it is NIST PQC–ready + a short rationale. |

## Repository layout

```
scanner/     Go module — CLI (`qcbom`), discovery hooks, nist_pqc rules, report + CBOM stubs
ui/          TypeScript + React — findings list (mock data) + login placeholder
CONTRIBUTING.md
SECURITY.md  Secure distribution / no-secrets expectations
```

## Prerequisites

- **Go** 1.22+
- **Node.js** 20+ and npm (for the UI)

## CLI (local scan / report)

From the repo root:

```bash
cd scanner
go test ./...
go build -o bin/qcbom ./cmd/qcbom

# Stub scan of any local directory → out/report.json + out/cbom.json
./bin/qcbom scan /path/to/repo --out ./out

# Same stub pipeline, prints a human summary and writes JSON
./bin/qcbom report /path/to/repo --out ./out

# Summarize an existing report without rescanning
./bin/qcbom report --from ./out/report.json
```

What you get today:

- **Stub evidence** (illustrative JWT/RSA, ECDSA, ML-KEM examples) — not real AST/API detection yet.
- **`nist_pqc` verdicts** via a facts → verdicts interface (`scanner/internal/rules`).
- **JSON findings report** matching the UI line-item shape.
- **Minimal CycloneDX CBOM placeholder** documenting the intended `cryptoProperties` schema.

## UI (findings list)

```bash
cd ui
npm install
npm run typecheck
npm run dev
```

Open [http://127.0.0.1:5173](http://127.0.0.1:5173) — findings page with mock data; `/login` is a non-functional placeholder (production auth is later: default admin + forced password change).

## Product decisions (locked for MVP)

- **GitHub-only** org ingestion (SaaS path — not in this scaffold).
- **SaaS UI + first-class CLI** that runs locally and writes a report.
- **Build stack:** Go scanner core · TypeScript/React UI.
- **MVP scan targets:** Python, Java, TypeScript/JavaScript (plus hooks for lockfiles / images / binaries).
- **MVP policy:** `nist_pqc` only; CNSA tags later.
- **Auth (later):** default admin, forced first password change; tool runner sees findings.
- **Retain clones** in SaaS (encrypted, org-isolated) — not implemented here.
- **OSS-friendly:** no secrets in the repo; signed releases planned (see `SECURITY.md`).

## What is intentionally out of scope here

Real GitHub App ingestion, real crypto detectors, production auth, database, and deploy.

## Learn more

Project architecture and NIST PQC vs CNSA notes live in the Project store docs (architecture / learning notes), not necessarily in this git tree yet.
