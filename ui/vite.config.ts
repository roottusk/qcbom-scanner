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
          res.statusCode = 404;
          res.setHeader("Content-Type", "application/json");
          res.end(JSON.stringify({ error: `unknown fixture: ${id}` }));
          return;
        }

        const filePath = path.join(scannerOutDir, dirName, "findings.json");
        if (!fs.existsSync(filePath)) {
          res.statusCode = 404;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              error: `missing ${path.relative(rootDir, filePath)} — run a local scan first`,
            }),
          );
          return;
        }

        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        fs.createReadStream(filePath).pipe(res);
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), serveScannerFixtures()],
  server: {
    port: 5173,
    host: "127.0.0.1",
    fs: {
      allow: [rootDir, scannerOutDir],
    },
  },
});
