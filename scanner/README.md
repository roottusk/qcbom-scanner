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

Fixtures: `testdata/fixtures/{python-rsa,java-tls,ts-jwt,mixed-lockfile,clean-nocrrypto}`.

## Packages

| Package | Role |
|---------|------|
| `internal/detect` | MVP detectors (Python, Java, TS/JS, lockfile) |
| `internal/discovery` | Evidence model + `Run` orchestration |
| `internal/rules/nist_pqc` | Facts → readiness verdicts |
| `internal/report` | CLI/UI findings JSON |
| `internal/cbom` | CycloneDX-shaped placeholder |
