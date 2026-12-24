# Scanner (Go)

CLI entrypoint: `cmd/qcbom`.

## Test with fixtures

```powershell
cd E:\qcbom-scanner\scanner
go test ./...
go build -o bin\qcbom.exe .\cmd\qcbom
.\bin\qcbom.exe scan .\testdata\fixtures\python-rsa --out .\out\python-rsa
Get-Content .\out\python-rsa\findings.json
```

Fixtures: `testdata/fixtures/{python-rsa,java-tls,ts-jwt,go-crypto,csharp-crypto,callsite-crypto,mixed-lockfile,clean-nocrrypto}`.

Source detectors read crypto call sites, including calls split across lines. When the source states a key size, curve, mode, or algorithm name as a literal, that value is kept on the inventory row. When a known crypto API is used and the algorithm is not visible, the scan emits an unclassified row instead of staying silent. Lockfile dependency hints stay lower-confidence notes.

After a scan, inspect `cbom.json` for CycloneDX cryptography registry refs (`algorithmFamily` + `externalReferences`) on mapped algorithms (RSA, ECDSA, AES, …). Mapping lives in `internal/cbom/registry/mapping.json` (offline embed; unmapped names stay local and do not fail the scan).

## Packages

| Package | Role |
|---------|------|
| `internal/detect` | Call-site detectors (Python, Java, TS/JS, Go, C#) and lockfile hints |
| `internal/discovery` | Evidence model + `Run` orchestration |
| `internal/algorithm` | Detector facts → standard algorithm family, name, and parameter set |
| `internal/rules/nist_pqc` | Identified facts → inventory classification (migration planning) |
| `internal/report` | CLI/UI findings JSON |
| `internal/cbom` | CycloneDX CBOM + registry refs |
| `internal/cbom/registry` | Offline algorithm → CycloneDX registry family map |
| `internal/scanrun` | Shared scan → report/findings/CBOM writer |
| `internal/githubapi` | List GitHub org/user repos (token optional; never printed) |
| `internal/ingest` | Retain clones, scan each tree, write aggregate inventory |

## GitHub ingest (local)

```powershell
.\bin\qcbom.exe ingest --user roottusk --limit 3 --out .\out\ingest
.\bin\qcbom.exe ingest --org NAME --limit 5 --out .\out\ingest
```

Clones are retained under `.qcbom-cache`. Public listing works unauthenticated; private repos need `GITHUB_TOKEN` or a logged-in `gh` CLI.
