import type { Finding } from "../types/finding";

/** Mock findings matching the CLI report shape (repo, file, line, classification, rationale). */
export const mockFindings: Finding[] = [
  {
    finding_id: "fnd_ev_stub_jwt_rs256",
    repo: "acme/payments-api",
    surface: "source",
    location: { path: "src/auth/jwt.ts", start_line: 42 },
    crypto: {
      name: "RS256",
      primitive: "signature",
      parameter_set: "RSA-2048",
    },
    readiness_verdict: "not_pqc_ready",
    ruleset: "nist_pqc",
    compliance_tags: [],
    title: "RS256/RSA-2048 in inventory — classical public-key (migration planning)",
    rationale:
      "RS256/RSA-2048 (RSA-2048) is classical public-key cryptography in the inventory. Under the NIST PQC classification this is migration debt to plan against (e.g. toward ML-KEM, ML-DSA, SLH-DSA) — not an urgent vulnerability claim.",
    status: "open",
  },
  {
    finding_id: "fnd_ev_stub_ecdsa",
    repo: "acme/payments-api",
    surface: "source",
    location: { path: "pkg/tls/certs.py", start_line: 18 },
    crypto: {
      name: "ECDSA",
      primitive: "signature",
      parameter_set: "P-256",
    },
    readiness_verdict: "not_pqc_ready",
    ruleset: "nist_pqc",
    compliance_tags: [],
    title: "ECDSA/P-256 in inventory — classical public-key (migration planning)",
    rationale:
      "ECDSA/P-256 (P-256) is classical public-key cryptography in the inventory. Under the NIST PQC classification this is migration debt to plan against (e.g. toward ML-KEM, ML-DSA, SLH-DSA) — not an urgent vulnerability claim.",
    status: "open",
  },
  {
    finding_id: "fnd_ev_stub_mlkem",
    repo: "acme/payments-api",
    surface: "source",
    location: { path: "com/example/KEM.java", start_line: 7 },
    crypto: {
      name: "ML-KEM",
      primitive: "key_exchange",
      parameter_set: "ML-KEM-768",
    },
    readiness_verdict: "pqc_ready",
    ruleset: "nist_pqc",
    compliance_tags: [],
    title: "ML-KEM/ML-KEM-768 matches NIST PQC naming in inventory",
    rationale:
      "ML-KEM/ML-KEM-768 looks like a NIST-standardized PQC algorithm/parameter set. Full parameter validation may tighten in later ruleset versions.",
    status: "open",
  },
];
