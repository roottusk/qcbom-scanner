/** Local GitHub ingest aggregate written by `qcbom ingest`. */
export interface IngestRepoRow {
  full_name: string;
  status: "scanned" | "skipped" | "failed" | string;
  skip_reason?: string;
  error?: string;
  findings: number;
  migration_debt: number;
  inventory_notes?: number;
}

export interface IngestSummary {
  schema_version: string;
  mode: string;
  owner_kind: string;
  owner: string;
  repos_listed: number;
  repos_eligible?: number;
  repos_scanned: number;
  repos_skipped: number;
  repos_failed?: number;
  findings: number;
  migration_debt: number;
  inventory_notes?: number;
  repos: IngestRepoRow[];
}

export interface IngestIndexEntry {
  id: string;
  label: string;
  summary_url: string;
}

export function isIngestSummary(data: unknown): data is IngestSummary {
  if (!data || typeof data !== "object" || Array.isArray(data)) return false;
  const rec = data as Record<string, unknown>;
  return (
    typeof rec.repos_listed === "number" &&
    typeof rec.repos_scanned === "number" &&
    Array.isArray(rec.repos)
  );
}
