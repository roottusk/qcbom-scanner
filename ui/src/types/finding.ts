/**
 * Finding line-item shape — mirrors scanner/internal/report Finding JSON.
 * readiness_verdict is NIST PQC classification metadata for migration
 * planning (inventory framing); wire enums stay stable for consumers.
 */
export type ReadinessVerdict =
  | "pqc_ready"
  | "not_pqc_ready"
  | "conditionally_ready"
  | "unknown"
  | "informational";

export interface FindingLocation {
  path: string;
  start_line?: number;
  end_line?: number;
}

export interface FindingCrypto {
  name: string;
  primitive: string;
  parameter_set?: string;
}

export interface Finding {
  finding_id: string;
  repo: string;
  surface: "source" | "lockfile" | "image" | "binary";
  location: FindingLocation;
  crypto: FindingCrypto;
  readiness_verdict: ReadinessVerdict;
  ruleset: string;
  compliance_tags: string[];
  title: string;
  rationale: string;
  status: "open" | "accepted_risk" | "fixed" | "false_positive";
}
