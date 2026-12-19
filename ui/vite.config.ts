import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

const rootDir = path.dirname(fileURLToPath(import.meta.url));
const scannerOutDir = path.resolve(rootDir, "../scanner/out");

/** Map UI fixture ids → scanner/out directory names. */
const fixtureDirs: Record<string, string> = {
  "python-rsa": "python-rsa",
  "java-tls": "java-tls",
  "ts-jwt": "ts-jwt",
  "go-crypto": "go-crypto",
  "csharp-crypto": "csharp-crypto",
  "clean-nocrrypto": "clean",
};

const SAFE_SEGMENT = /^[A-Za-z0-9._-]+$/;

function sendJson(res: { statusCode: number; setHeader: (k: string, v: string) => void; end: (b: string) => void }, status: number, body: unknown) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json");
  res.end(JSON.stringify(body));
}

function listIngestRuns(): { id: string; label: string; summary_url: string }[] {
  if (!fs.existsSync(scannerOutDir)) return [];
  const entries = fs.readdirSync(scannerOutDir, { withFileTypes: true });
  const runs: { id: string; label: string; summary_url: string }[] = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || !SAFE_SEGMENT.test(entry.name)) continue;
    const summaryPath = path.join(scannerOutDir, entry.name, "inventory-summary.json");
    if (!fs.existsSync(summaryPath)) continue;
    let label = `ingest: ${entry.name}`;
    try {
      const summary = JSON.parse(fs.readFileSync(summaryPath, "utf8")) as {
        owner_kind?: string;
        owner?: string;
      };
      if (summary.owner && summary.owner_kind) {
        label = `ingest: ${summary.owner_kind}/${summary.owner} (${entry.name})`;
      }
    } catch {
      /* keep directory label */
    }
    runs.push({
      id: entry.name,
      label,
      summary_url: `/ingest/${encodeURIComponent(entry.name)}/inventory-summary.json`,
    });
  }
  runs.sort((a, b) => a.id.localeCompare(b.id));
  return runs;
}

/**
 * Dev-only: serve known local scan reports at /fixtures/<id>/findings.json
 * from ../scanner/out (gitignored). Lets the UI switch fixtures without
 * copying into public/.
 */
function serveScannerFixtures(): Plugin {
  return {
    name: "serve-scanner-fixtures",
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const pathname = req.url?.split("?")[0] ?? "";
        const match = pathname.match(/^\/fixtures\/([^/]+)\/findings\.json$/);
        if (!match) {
          next();
          return;
        }

        const id = decodeURIComponent(match[1]);
        const dirName = fixtureDirs[id];
        if (!dirName) {
          sendJson(res, 404, { error: `unknown fixture: ${id}` });
          return;
        }

        const filePath = path.join(scannerOutDir, dirName, "findings.json");
        if (!fs.existsSync(filePath)) {
          sendJson(res, 404, {
            error: `missing ${path.relative(rootDir, filePath)} — run a local scan first`,
          });
          return;
        }

        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        fs.createReadStream(filePath).pipe(res);
      });
    },
  };
}

/**
 * Dev-only: serve gitignored ingest output from ../scanner/out/<run>/.
 * Lists runs at /ingest and files under /ingest/<run>/...
 */
function serveIngestOutput(): Plugin {
  return {
    name: "serve-ingest-output",
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const pathname = req.url?.split("?")[0] ?? "";
        if (pathname === "/ingest" || pathname === "/ingest/") {
          sendJson(res, 200, listIngestRuns());
          return;
        }

        const summaryMatch = pathname.match(/^\/ingest\/([^/]+)\/inventory-summary\.json$/);
        if (summaryMatch) {
          const id = decodeURIComponent(summaryMatch[1]);
          if (!SAFE_SEGMENT.test(id)) {
            sendJson(res, 400, { error: "invalid ingest id" });
            return;
          }
          const filePath = path.join(scannerOutDir, id, "inventory-summary.json");
          if (!fs.existsSync(filePath)) {
            sendJson(res, 404, { error: `missing ingest summary for ${id}` });
            return;
          }
          res.statusCode = 200;
          res.setHeader("Content-Type", "application/json");
          fs.createReadStream(filePath).pipe(res);
          return;
        }

        const findingsMatch = pathname.match(
          /^\/ingest\/([^/]+)\/repos\/([^/]+)\/([^/]+)\/findings\.json$/,
        );
        if (findingsMatch) {
          const id = decodeURIComponent(findingsMatch[1]);
          const owner = decodeURIComponent(findingsMatch[2]);
          const repo = decodeURIComponent(findingsMatch[3]);
          if (!SAFE_SEGMENT.test(id) || !SAFE_SEGMENT.test(owner) || !SAFE_SEGMENT.test(repo)) {
            sendJson(res, 400, { error: "invalid ingest path" });
            return;
          }
          const filePath = path.join(scannerOutDir, id, "repos", owner, repo, "findings.json");
          if (!fs.existsSync(filePath)) {
            sendJson(res, 404, { error: `missing findings for ${owner}/${repo}` });
            return;
          }
          res.statusCode = 200;
          res.setHeader("Content-Type", "application/json");
          fs.createReadStream(filePath).pipe(res);
          return;
        }

        next();
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), serveScannerFixtures(), serveIngestOutput()],
  server: {
    port: 5173,
    host: "127.0.0.1",
    fs: {
      allow: [rootDir, scannerOutDir],
    },
  },
});
