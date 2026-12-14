#!/usr/bin/env node
/**
 * Copy a scanner/out/<fixture>/findings.json into ui/public/findings.json.
 * Usage: node ./scripts/refresh-findings.mjs [fixture]
 * Default fixture: python-rsa
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const uiRoot = path.resolve(__dirname, "..");
const fixture = process.argv[2] || "python-rsa";
const src = path.resolve(uiRoot, "../scanner/out", fixture, "findings.json");
const destDir = path.join(uiRoot, "public");
const dest = path.join(destDir, "findings.json");

if (!fs.existsSync(src)) {
  console.error(`Missing ${src}`);
  console.error("Run a local scan that writes scanner/out/<fixture>/findings.json first.");
  process.exit(1);
}

fs.mkdirSync(destDir, { recursive: true });
fs.copyFileSync(src, dest);
console.log(`Copied ${path.relative(uiRoot, src)} → ${path.relative(uiRoot, dest)}`);
