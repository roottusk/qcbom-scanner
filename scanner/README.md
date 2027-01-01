# Scanner

`qcbom` is the command-line scanner. It writes a crypto inventory for one local tree, or for the repositories in a GitHub organization or user account.

Findings are inventory and migration-planning rows. Classical public-key use is labeled migration debt. The scanner does not describe that use as an urgent break.

GitHub ingest is on `main` and in the published [v0.1.2](https://github.com/roottusk/qcbom-scanner/releases/tag/v0.1.2) release. Build from `main` for the ingest commands.

## Build

From this `scanner` directory:

```bash
go build -o bin/qcbom ./cmd/qcbom
```

Windows: `go build -o bin\qcbom.exe .\cmd\qcbom`

## Scan one repository

```bash
./bin/qcbom scan /path/to/repo --out ./out/my-repo
./bin/qcbom scan ./testdata/fixtures/python-rsa --out ./out/python-rsa
```

The output directory gets `report.json`, `findings.json`, `cbom.json` (CycloneDX 1.7), and `cbom-1.6.json` (CycloneDX 1.6). `report.json` records active vs unsupported surfaces and explicit repo-relative scan coverage (scanned, skipped, truncated >2 MiB, unreadable, and unsupported files). The CBOM is a portable crypto inventory with a UUID serial number, repo-relative occurrence file and line, CycloneDX `compositions` for coverage completeness, and no absolute local scan path.

`findings.json` is the list to read first. Each row has a file, a line, an algorithm name, and a label such as migration debt, inventory note, or unclassified.

## Ingest GitHub repositories

```bash
./bin/qcbom ingest --org NAME --limit 5 --out ./out/ingest
./bin/qcbom ingest --user NAME --limit 5 --out ./out/ingest
```

Public repositories work with no token. For private repositories, set a read-only token in the environment before you run ingest:

```bash
export GITHUB_TOKEN=your-read-only-token
```

`GH_TOKEN` is accepted too. Do not commit the token or paste it into the repository. The command prints an auth source such as `GITHUB_TOKEN` or `none`, never the token itself.

Ingest writes `inventory-summary.json` plus per-repository `report.json`, `findings.json`, `cbom.json`, and `cbom-1.6.json`. Clones stay in `.qcbom-cache`.

The findings page can open a finished ingest. It does not start one. See the root [README](../README.md).

## Tests

```bash
go test ./...
```

Sample trees live in `testdata/fixtures/`.

## Packages

| Package | Role |
|---------|------|
| `internal/detect` | Call-site detectors and lockfile hints |
| `internal/discovery` | Evidence model and scan orchestration |
| `internal/algorithm` | Standard algorithm names and parameter sets |
| `internal/rules/nist_pqc` | Inventory classification for migration planning |
| `internal/report` | Findings JSON |
| `internal/cbom` | CycloneDX 1.6 and 1.7 CBOM |
| `internal/scanrun` | Scan, then write report, findings, and CBOM |
| `internal/githubapi` | List GitHub repositories |
| `internal/ingest` | Clone, scan, and write the org or user inventory |
