# QCBOM Scanner UI

React + TypeScript crypto-inventory browser for local `findings.json` scan reports (migration planning, not urgent PQC risk alerts).

```bash
npm install
npm run refresh-findings   # copy last preferred scan → public/findings.json
npm run dev                # http://127.0.0.1:5173
npm run typecheck
npm run build
```

## Refresh `public/findings.json` from a scan

`findings.json` is gitignored (local scan output). After you run the scanner against a fixture or repo, copy the report into the Vite public folder so the default UI source works:

```bash
# from ui/
npm run refresh-findings
# or pick another fixture:
npm run refresh-findings -- python-rsa
npm run refresh-findings -- java-tls
npm run refresh-findings -- ts-jwt
npm run refresh-findings -- go-crypto
npm run refresh-findings -- csharp-crypto
npm run refresh-findings -- clean
```

PowerShell equivalent:

```powershell
Copy-Item ..\scanner\out\python-rsa\findings.json .\public\findings.json -Force
```

Then start the app:

```bash
npm run dev -- --host 127.0.0.1
```

Open **http://127.0.0.1:5173/findings**.

## Switching scans in the UI

- **Source** dropdown: `public/findings.json` (default), or live fixture outs `python-rsa`, `java-tls`, `ts-jwt`, `go-crypto`, `csharp-crypto`, `clean-nocrrypto` (served in dev from `../scanner/out` via Vite middleware).
- **Custom URL**: any path Vite can fetch (e.g. `/fixtures/ts-jwt/findings.json`).
- **Filters**: verdict, algorithm/name text, file path text.

Login remains a placeholder only — no real auth.
