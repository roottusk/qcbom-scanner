# QCBOM Scanner UI

React + TypeScript crypto-inventory browser for local `findings.json` scan reports and GitHub ingest output (migration planning, not urgent PQC risk alerts).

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

- **Source** dropdown: ingest runs found under `../scanner/out/*/inventory-summary.json`, then `public/findings.json`, then fixture outs `python-rsa`, `java-tls`, `ts-jwt`, `go-crypto`, `csharp-crypto`, `clean-nocrrypto` (served in dev from `../scanner/out` via Vite middleware).
- **Ingest view**: loads `inventory-summary.json` plus each scanned repo’s `findings.json`. Header shows listed / scanned / skipped / inventory / migration debt. Left list: All repos and each scanned repo with finding counts. Table includes a Repo column.
- **Custom URL**: any path Vite can fetch (e.g. `/fixtures/ts-jwt/findings.json` or `/ingest/<run>/inventory-summary.json`).
- **Filters**: classification, algorithm/name text, file path text. Filters still apply after picking a repo.

## View a local ingest run

Ingest output is gitignored. After a local ingest:

```powershell
cd E:\qcbom-scanner\scanner
.\bin\qcbom.exe ingest --user NAME --limit 13 --out .\out\ingest-local --cache E:\qcbom-scanner\.qcbom-cache
```

Then start the UI (`npm run dev` from `ui/`). Dev server lists that run in Source automatically — no copy into `public/` required. If a preferred full ingest already exists at `scanner/out/ingest-roottusk-full`, the UI opens that run first.

Login remains a placeholder only — no real auth.
