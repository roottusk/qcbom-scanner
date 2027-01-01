# QCBOM Scanner

QCBOM Scanner builds a **crypto inventory** for a repository or a GitHub organization. It looks for cryptographic use in source and lockfiles, writes a findings list and a CBOM, and labels classical public-key use as **migration debt** to plan for. It does not claim that a system is broken today.

A CBOM is a Cryptographic Bill of Materials: a list of crypto algorithms and related assets, similar to a software bill of materials for packages.

This repository includes GitHub org and user ingest, the findings view for those inventories, classification from standard algorithm names, and call-site detection. The latest published release is [v0.1.2](https://github.com/roottusk/qcbom-scanner/releases/tag/v0.1.2). Build from `main` for the commands below.

The scanner is still a work in progress. A scan is static and incomplete. It does not prove that every crypto use was found.

## What you need

- Git
- Go 1.22 or newer, if you build from source
- Node.js 20 or newer and npm, if you want the findings page
- For private GitHub repositories: a read-only token. Public repositories work with no token.

## Build the scanner

```bash
git clone https://github.com/roottusk/qcbom-scanner.git
cd qcbom-scanner
git checkout main
cd scanner
go build -o bin/qcbom ./cmd/qcbom
```

On Windows, build `bin\qcbom.exe` instead of `bin/qcbom`.

You can also download a published binary from [Releases](https://github.com/roottusk/qcbom-scanner/releases). v0.1.2 and later include ingest.

## Scan one repository

Point the scanner at a checkout already on disk:

```bash
./bin/qcbom scan /path/to/repo --out ./out/my-repo
```

From the `scanner` directory you can also scan a sample project:

```bash
./bin/qcbom scan ./testdata/fixtures/python-rsa --out ./out/python-rsa
```

Each scan writes these files in the output directory:

| File | What it is |
|------|------------|
| `findings.json` | Inventory rows: file, line, algorithm, and the migration-planning label |
| `report.json` | The same findings plus scan metadata, active/unsupported surfaces, and explicit scan coverage (scanned, skipped, truncated, unreadable, and unsupported files) |
| `cbom.json` | A CycloneDX 1.7 CBOM for other tools (with `compositions` recording coverage completeness) |
| `cbom-1.6.json` | The same inventory as CycloneDX 1.6, for importers that still expect 1.6 |

The CBOM uses a real UUID serial number, repo-relative file and line evidence, and portable target names. Classical public-key rows stay migration-planning inventory.

Labels you will see:

- **Migration debt** — classical public-key crypto such as RSA or ECDSA. Plan a replacement or a hybrid. This is not an urgent vulnerability claim.
- **Inventory note** — hashes, AES, TLS, or a library hint kept for completeness.
- **NIST PQC aligned** — the name matches a NIST post-quantum algorithm.
- **Conditional** — a hybrid that still includes a classical component.
- **Unclassified** — a crypto API was found, but the algorithm was not visible in the source.

## Ingest a GitHub organization or user

Ingest lists repositories, skips forks and archived repositories by default, keeps a local clone, and scans each tree.

```bash
./bin/qcbom ingest --org NAME --out ./out/ingest
./bin/qcbom ingest --user NAME --out ./out/ingest
```

Use `--limit N` to scan only the first N eligible repositories.

Output:

- `inventory-summary.json` and `inventory-summary.txt` for the whole run
- `repos/<owner>/<repo>/report.json`, `findings.json`, `cbom.json`, and `cbom-1.6.json` for each scanned repository
- retained clones under `.qcbom-cache/github/<owner>/<repo>`

Public repositories can be ingested with no token.

## Set a read-only token

Private repositories need a token that can read them. Create a fine-grained token with read-only access to the repositories you want to inventory, or a classic token with `repo` read access. Do not put the token in this repository, in a commit, or in a findings file.

Set it in the shell that runs ingest:

```bash
export GITHUB_TOKEN=your-read-only-token
./bin/qcbom ingest --org NAME --out ./out/ingest
```

`GH_TOKEN` also works. If neither variable is set and the GitHub CLI is already logged in, ingest can use that login. The scanner does not print the token.

The token is used to list repositories and to clone them. Listing and cloning are separate steps. A token that can list repositories still has to be accepted by `git clone`.

## Open the findings

The findings page browses a scan or an ingest that has already finished. It does not start a scan or an ingest.

```bash
cd ui
npm install
npm run dev
```

Open [http://127.0.0.1:5173/findings](http://127.0.0.1:5173/findings).

- For one scan, copy `findings.json` into the page, or choose a fixture source after you have written that scan under `scanner/out`.
- For an ingest, write the run under `scanner/out`, for example `scanner/out/ingest`. The development server lists runs that contain `inventory-summary.json`. Choose that run, then browse all repositories or one repository.

You can also open `findings.json` directly. The page is a local viewer for inventory and migration planning.

## What a scan looks at

- Source in Python, Java, TypeScript/JavaScript, Go, and C#
- Lockfile and manifest names, recorded as lower-confidence notes
- Call sites, including calls split across lines, with key size, curve, mode, or algorithm name when the source states them

Image and binary scanning are not implemented yet.

## Limits

- Detection depends on known library calls and dependency names. Hand-written crypto, generated code, and libraries the scanner does not know can be missed.
- If a known crypto API is used and the algorithm is not written in the source, the row stays in the inventory as unclassified.
- Classification uses a NIST post-quantum lens for migration planning. It is not a CNSA compliance verdict.
- The findings page does not launch ingest.

## More

- [scanner/README.md](./scanner/README.md) — scanner commands and packages
- [ui/README.md](./ui/README.md) — findings page
- [SECURITY.md](./SECURITY.md) — how to report a vulnerability
- [CONTRIBUTING.md](./CONTRIBUTING.md) — local development
- [LICENSE](./LICENSE) — MIT
