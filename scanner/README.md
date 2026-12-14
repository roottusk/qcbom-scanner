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

Fixtures: `testdata/fixtures/{python-rsa,java-tls,ts-jwt,go-crypto,csharp-crypto,mixed-lockfile,clean-nocrrypto}`.

After a scan, inspect `cbom.json` for CycloneDX cryptography registry refs (`algorithmFamily` + `externalReferences`) on mapped algorithms (RSA, ECDSA, AES, …). Mapping lives in `internal/cbom/registry/mapping.json` (offline embed; unmapped names stay local and do not fail the scan).

## Packages

| Package | Role |
|---------|------|
| `internal/detect` | MVP detectors (Python, Java, TS/JS, Go, C#, lockfile) |
| `internal/discovery` | Evidence model + `Run` orchestration |
| `internal/rules/nist_pqc` | Facts → inventory classification (migration planning) |
| `internal/report` | CLI/UI findings JSON |
| `internal/cbom` | CycloneDX CBOM + registry refs |
| `internal/cbom/registry` | Offline algorithm → CycloneDX registry family map |
