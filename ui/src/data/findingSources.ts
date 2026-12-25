/** Preset findings.json sources for local browsing. */
export interface FindingSourceOption {
  id: string;
  label: string;
  /** Absolute URL path served by Vite (public/ or middleware). */
  url: string;
  kind: "findings" | "ingest" | "custom";
}

export const DEFAULT_FINDINGS_URL = "/findings.json";
export const INGEST_INDEX_URL = "/ingest";

export const FINDING_SOURCE_OPTIONS: FindingSourceOption[] = [
  {
    id: "public",
    label: "public/findings.json (default)",
    url: DEFAULT_FINDINGS_URL,
    kind: "findings",
  },
  {
    id: "python-rsa",
    label: "python-rsa",
    url: "/fixtures/python-rsa/findings.json",
    kind: "findings",
  },
  {
    id: "java-tls",
    label: "java-tls",
    url: "/fixtures/java-tls/findings.json",
    kind: "findings",
  },
  {
    id: "ts-jwt",
    label: "ts-jwt",
    url: "/fixtures/ts-jwt/findings.json",
    kind: "findings",
  },
  {
    id: "go-crypto",
    label: "go-crypto",
    url: "/fixtures/go-crypto/findings.json",
    kind: "findings",
  },
  {
    id: "csharp-crypto",
    label: "csharp-crypto",
    url: "/fixtures/csharp-crypto/findings.json",
    kind: "findings",
  },
  {
    id: "clean-nocrrypto",
    label: "clean-nocrrypto",
    url: "/fixtures/clean-nocrrypto/findings.json",
    kind: "findings",
  },
  {
    id: "custom",
    label: "Custom URL…",
    url: "",
    kind: "custom",
  },
];

export function ingestFindingsUrl(summaryUrl: string, fullName: string): string {
  const base = summaryUrl.replace(/inventory-summary\.json(?:\?.*)?$/, "");
  const [owner, name] = fullName.split("/", 2);
  return `${base}repos/${encodeURIComponent(owner ?? "unknown")}/${encodeURIComponent(name ?? fullName)}/findings.json`;
}
