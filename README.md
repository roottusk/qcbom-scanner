# QCBOM Scanner

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Security Policy](https://img.shields.io/badge/Security-policy-green.svg)](./SECURITY.md)
[![Latest release](https://img.shields.io/github/v/release/roottusk/qcbom-scanner?display_name=tag&sort=semver)](https://github.com/roottusk/qcbom-scanner/releases)

Scan repositories for **cryptographic usage**, emit a **CBOM** (Cryptographic Bill of Materials), and build a **crypto inventory** with migration-planning classification under a **NIST PQC** lens — planning debt, not urgent “quantum risk right now.”

> **Early inventory MVP** — This is early OSS focused on **crypto inventory and migration planning**, not urgent quantum-risk scoring. Languages covered today: **Python, Java, TypeScript/JavaScript, Go, and C#** (plus light lockfile hints). Scans are **static** (source/lockfile patterns) — incomplete by nature; image/binary analysis is stubbed. Prebuilt binaries and source for **v0.1.0+** are on [Releases](https://github.com/roottusk/qcbom-scanner/releases); you can also build from this tree.

## Docs / Legal

| Doc | What it covers |
|-----|----------------|
| [LICENSE](./LICENSE) | MIT — use, modify, and redistribute under the license terms |
| [SECURITY.md](./SECURITY.md) | How to report vulnerabilities; inventory ≠ guarantee; no secrets in issues |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Local fixtures, detectors vs rules, PR expectations |

## Plain-language glossary

| Term | Meaning |
|------|---------|
| **PQC** | Post-quantum cryptography — algorithms meant to resist large quantum computers. |
| **NIST PQC** | NIST’s standards for those algorithms (e.g. ML-KEM, ML-DSA, SLH-DSA). **MVP inventory classification uses this policy.** |
| **CNSA** | NSA algorithm suites for National Security Systems. Related to NIST PQC but **not the same**; tagging comes later. |
| **CBOM** | Inventory of crypto assets (algorithms, keys, protocols) — like an SBOM, but for crypto. We target **CycloneDX** CBOM. |
| **Finding** | An inventory line item: *where* crypto was found + NIST PQC *classification* for migration planning + a short rationale. |
| **Detector vs rule** | Detectors emit *facts* (e.g. “RSA at file:line”). The `nist_pqc` ruleset classifies them (e.g. `not_pqc_ready` → shown as migration debt). |

## Repository layout

```
scanner/     Go module — CLI (`qcbom`), detectors, nist_pqc rules, report + CBOM
  testdata/fixtures/   Tiny fake projects for local end-to-end scans
ui/          TypeScript + React — findings list (mock data) + login placeholder
LICENSE      MIT
SECURITY.md  Vulnerability reporting + inventory disclaimer
CONTRIBUTING.md
```

## Prerequisites

- **Go** 1.22+
- **Node.js** 20+ and npm (for the UI)

## Test with fixtures

Fixture repos live under `scanner/testdata/fixtures/` so you can exercise discovery without a GitHub org.

| Fixture | What it plants |
|---------|----------------|
| `python-rsa` | `cryptography` / PyCrypto RSA + ECDSA |
| `java-tls` | JCA `Cipher` AES-GCM + `KeyPairGenerator` RSA/EC |
| `ts-jwt` | `jsonwebtoken` RS256 + `createSign('RSA-SHA256')` |
| `go-crypto` | stdlib `crypto/rsa`, `crypto/ecdsa`, `crypto/tls` |
| `csharp-crypto` | .NET `System.Security.Cryptography` RSA/ECDSA/AES/SHA/HMAC/ECDH + NuGet BouncyCastle |
| `mixed-lockfile` | npm / pip / Maven dependency names that imply crypto |
| `clean-nocrrypto` | No classical crypto (assert empty findings) |

### PowerShell (Windows)

From the repo root:

```powershell
cd E:\qcbom-scanner\scanner
go test ./...
go build -o bin\qcbom.exe .\cmd\qcbom

.\bin\qcbom.exe scan .\testdata\fixtures\python-rsa --out .\out\python-rsa
Get-Content .\out\python-rsa\findings.json

# Optional: other fixtures
.\bin\qcbom.exe scan .\testdata\fixtures\java-tls --out .\out\java-tls
.\bin\qcbom.exe scan .\testdata\fixtures\ts-jwt --out .\out\ts-jwt
.\bin\qcbom.exe scan .\testdata\fixtures\go-crypto --out .\out\go-crypto
.\bin\qcbom.exe scan .\testdata\fixtures\csharp-crypto --out .\out\csharp-crypto
.\bin\qcbom.exe scan .\testdata\fixtures\mixed-lockfile --out .\out\mixed-lockfile
.\bin\qcbom.exe scan .\testdata\fixtures\clean-nocrrypto --out .\out\clean
```

### bash / macOS / Linux

```bash
cd scanner
go test ./...
go build -o bin/qcbom ./cmd/qcbom
./bin/qcbom scan ./testdata/fixtures/python-rsa --out ./out/python-rsa
cat ./out/python-rsa/findings.json
```

Outputs per scan:

- `report.json` — full CLI report (UI-shaped findings + metadata)
- `findings.json` — findings array only
- `cbom.json` — CycloneDX CBOM with cryptography registry refs when mapped (`algorithmFamily` + `externalReferences`; see `scanner/internal/cbom/registry/`)

## CLI (local scan / report)

```bash
cd scanner
go test ./...
go build -o bin/qcbom ./cmd/qcbom

./bin/qcbom scan /path/to/repo --out ./out
./bin/qcbom report /path/to/repo --out ./out
./bin/qcbom report --from ./out/report.json
./bin/qcbom ingest --user NAME --limit 5 --out ./out/ingest
./bin/qcbom ingest --org NAME --limit 5 --out ./out/ingest
```

### GitHub org / user ingest

To inventory many GitHub repositories without cloning each one by hand:

```powershell
cd E:\qcbom-scanner\scanner
go build -o bin\qcbom.exe .\cmd\qcbom
.\bin\qcbom.exe ingest --user roottusk --limit 3 --out .\out\ingest
```

`ingest` lists repos for a GitHub **org** or **user**, skips forks and archived repos by default, clones into a retained local cache (`.qcbom-cache\github\<owner>\<repo>`), and runs the same scanner used by `qcbom scan`. Per-repo `report.json` / `findings.json` / `cbom.json` land under `--out\repos\...`, plus `inventory-summary.json` for the batch.

Public repos work without login. Private repos need a token already on the machine (`GITHUB_TOKEN` / `GH_TOKEN`, or `gh auth login`). The CLI never prints tokens. This is a **crypto inventory** across repos for migration planning, not an urgent-risk sweep.

What you get today:

- **Real static discovery** for Python, Java, TS/JS, Go, and C# source + light lockfile hints (image/binary stubs are empty).
- **`nist_pqc` classification** (`not_pqc_ready` → migration debt for RSA/ECDSA-style finds; informational inventory notes for AES/SHA/library hints).
- **JSON findings report** matching the UI line-item shape.
- **Minimal CycloneDX CBOM placeholder** documenting the intended `cryptoProperties` schema.

## UI (findings list)

```bash
cd ui
npm install
npm run typecheck
npm run dev
```

Open [http://127.0.0.1:5173](http://127.0.0.1:5173) — findings page for fixture scans and local GitHub ingest output (`inventory-summary.json` + per-repo findings). `/login` is a non-functional placeholder (production auth is later: default admin + forced password change).

## Product decisions (locked for MVP)

- **GitHub-only** org ingestion. CLI `qcbom ingest --org/--user` lists, retains clones locally, and scans; SaaS GitHub App path is later.
- **SaaS UI + first-class CLI** that runs locally and writes a report.
- **Build stack:** Go scanner core · TypeScript/React UI.
- **MVP scan targets:** Python, Java, TypeScript/JavaScript, Go, C# (plus hooks for lockfiles / images / binaries).
- **MVP policy:** `nist_pqc` only; CNSA tags later.
- **Auth (later):** default admin, forced first password change; tool runner sees findings.
- **Retain clones** locally for CLI ingest (`.qcbom-cache`); SaaS encrypted org-isolated storage is later.
- **OSS-friendly:** no secrets in the repo; signed releases planned (see `SECURITY.md`).

## Releases (binaries)

Tagged releases publish multi-platform `qcbom` binaries via GoReleaser (see `.goreleaser.yaml` and `.github/workflows/release.yml`).

1. On a commit you want to ship: `git tag vX.Y.Z` (semver; use `v0.1.0-rc.1` for prereleases).
2. Push the tag: `git push origin vX.Y.Z` — that creates the GitHub Release and attaches archives + `checksums.txt`.
3. Download binaries from the repo **Releases** page, or build from source (`git clone` / checkout the tag, or GitHub’s source archive).

Local dry-run (optional): from the repo root, `goreleaser release --snapshot --clean` (does not publish).

## What is intentionally out of scope here

SaaS GitHub App ingestion, production auth, database, deploy, and deep image/binary analysis.

## Learn more

Project architecture and NIST PQC vs CNSA notes live in the Project store docs (architecture / learning notes), not necessarily in this git tree yet.
