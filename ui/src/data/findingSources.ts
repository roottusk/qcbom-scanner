/** Preset findings.json sources for local browsing. */
export interface FindingSourceOption {
  id: string;
  label: string;
  /** Absolute URL path served by Vite (public/ or /fixtures middleware). */
  url: string;
}

export const DEFAULT_FINDINGS_URL = "/findings.json";

export const FINDING_SOURCE_OPTIONS: FindingSourceOption[] = [
  {
    id: "public",
    label: "public/findings.json (default)",
    url: DEFAULT_FINDINGS_URL,
  },
  {
    id: "python-rsa",
    label: "python-rsa",
    url: "/fixtures/python-rsa/findings.json",
  },
  {
    id: "java-tls",
    label: "java-tls",
    url: "/fixtures/java-tls/findings.json",
  },
  {
    id: "ts-jwt",
    label: "ts-jwt",
    url: "/fixtures/ts-jwt/findings.json",
  },
  {
    id: "go-crypto",
    label: "go-crypto",
    url: "/fixtures/go-crypto/findings.json",
  },
  {
    id: "csharp-crypto",
    label: "csharp-crypto",
    url: "/fixtures/csharp-crypto/findings.json",
  },
  {
    id: "clean-nocrrypto",
    label: "clean-nocrrypto",
    url: "/fixtures/clean-nocrrypto/findings.json",
  },
  {
    id: "custom",
    label: "Custom URL…",
    url: "",
  },
];
