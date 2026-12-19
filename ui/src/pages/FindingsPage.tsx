import { useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import {
  DEFAULT_FINDINGS_URL,
  FINDING_SOURCE_OPTIONS,
  INGEST_INDEX_URL,
  ingestFindingsUrl,
  type FindingSourceOption,
} from "../data/findingSources";
import type { Finding, ReadinessVerdict } from "../types/finding";
import {
  isIngestSummary,
  type IngestIndexEntry,
  type IngestSummary,
} from "../types/ingest";

const ALL_VERDICTS: ReadinessVerdict[] = [
  "not_pqc_ready",
  "conditionally_ready",
  "pqc_ready",
  "informational",
  "unknown",
];

/** Inventory-first labels; wire enums (readiness_verdict) stay unchanged. */
const verdictLabel: Record<ReadinessVerdict, string> = {
  pqc_ready: "NIST PQC aligned",
  not_pqc_ready: "Migration debt",
  conditionally_ready: "Conditional",
  unknown: "Unclassified",
  informational: "Inventory note",
};

type LoadState = "loading" | "ready" | "error";
type ViewMode = "scan" | "ingest";

const ALL_REPOS = "__all__";

function isFindingArray(data: unknown): data is Finding[] {
  return Array.isArray(data);
}

function algorithmLabel(f: Finding): string {
  if (f.crypto.parameter_set) {
    return `${f.crypto.name} · ${f.crypto.parameter_set}`;
  }
  return f.crypto.name;
}

function findingRowKey(f: Finding): string {
  return `${f.repo}::${f.finding_id}::${f.location.path}::${f.location.start_line ?? ""}`;
}

async function readJson(url: string): Promise<unknown> {
  const res = await fetch(url);
  if (!res.ok) {
    const body = await res.text();
    let detail = `HTTP ${res.status}`;
    try {
      const parsed = JSON.parse(body) as { error?: string };
      if (parsed.error) detail = parsed.error;
    } catch {
      /* keep status */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<unknown>;
}

async function loadIngestFindings(summaryUrl: string, summary: IngestSummary): Promise<Finding[]> {
  const scanned = summary.repos.filter((repo) => repo.status === "scanned");
  const chunks = await Promise.all(
    scanned.map(async (repo) => {
      const data = await readJson(ingestFindingsUrl(summaryUrl, repo.full_name));
      if (!isFindingArray(data)) {
        throw new Error(`findings for ${repo.full_name} must be a JSON array`);
      }
      return data.map((finding) => ({
        ...finding,
        repo: finding.repo || repo.full_name,
      }));
    }),
  );
  return chunks.flat();
}

export function FindingsPage() {
  const [sourceOptions, setSourceOptions] = useState<FindingSourceOption[]>(FINDING_SOURCE_OPTIONS);
  const [sourceId, setSourceId] = useState(FINDING_SOURCE_OPTIONS[0]?.id ?? "public");
  const [customUrl, setCustomUrl] = useState("");
  const [activeUrl, setActiveUrl] = useState(DEFAULT_FINDINGS_URL);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [ingestSummary, setIngestSummary] = useState<IngestSummary | null>(null);
  const [viewMode, setViewMode] = useState<ViewMode>("scan");
  const [selectedRepo, setSelectedRepo] = useState(ALL_REPOS);
  const [loadState, setLoadState] = useState<LoadState>("loading");
  const [error, setError] = useState<string | null>(null);
  const [sourcesReady, setSourcesReady] = useState(false);

  const [verdictFilter, setVerdictFilter] = useState<"all" | ReadinessVerdict>("all");
  const [algorithmQuery, setAlgorithmQuery] = useState("");
  const [pathQuery, setPathQuery] = useState("");

  useEffect(() => {
    let cancelled = false;

    async function discoverIngest() {
      try {
        const data = await readJson(INGEST_INDEX_URL);
        if (cancelled || !Array.isArray(data)) {
          setSourcesReady(true);
          return;
        }
        const ingestOptions: FindingSourceOption[] = (data as IngestIndexEntry[])
          .filter((entry) => entry?.id && entry.summary_url)
          .map((entry) => ({
            id: `ingest:${entry.id}`,
            label: entry.label || `ingest: ${entry.id}`,
            url: entry.summary_url,
            kind: "ingest" as const,
          }));
        const custom = FINDING_SOURCE_OPTIONS.find((opt) => opt.id === "custom");
        const fixtures = FINDING_SOURCE_OPTIONS.filter((opt) => opt.id !== "custom");
        setSourceOptions([...ingestOptions, ...fixtures, ...(custom ? [custom] : [])]);
        const preferred =
          ingestOptions.find((opt) => opt.id.includes("ingest-roottusk-full")) ?? ingestOptions[0];
        if (preferred) {
          setSourceId(preferred.id);
          setActiveUrl(preferred.url);
        }
      } catch {
        /* production build or no ingest middleware — keep fixture sources */
      } finally {
        if (!cancelled) setSourcesReady(true);
      }
    }

    void discoverIngest();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!sourcesReady) return;
    let cancelled = false;

    async function load() {
      setLoadState("loading");
      setError(null);
      try {
        const data = await readJson(activeUrl);
        if (cancelled) return;

        if (isFindingArray(data)) {
          setFindings(data);
          setIngestSummary(null);
          setViewMode("scan");
          setSelectedRepo(ALL_REPOS);
          setLoadState("ready");
          return;
        }

        if (isIngestSummary(data)) {
          const merged = await loadIngestFindings(activeUrl, data);
          if (cancelled) return;
          setFindings(merged);
          setIngestSummary(data);
          setViewMode("ingest");
          setSelectedRepo(ALL_REPOS);
          setLoadState("ready");
          return;
        }

        throw new Error("expected a findings.json array or an inventory-summary.json object");
      } catch (err) {
        if (cancelled) return;
        setFindings([]);
        setIngestSummary(null);
        setViewMode("scan");
        setLoadState("error");
        setError(err instanceof Error ? err.message : "failed to load inventory");
      }
    }

    void load();
    return () => {
      cancelled = true;
    };
  }, [activeUrl, sourcesReady]);

  function applySource(nextId: string, nextCustom = customUrl) {
    setSourceId(nextId);
    if (nextId === "custom") {
      const trimmed = nextCustom.trim();
      if (trimmed) setActiveUrl(trimmed);
      return;
    }
    const preset = sourceOptions.find((o) => o.id === nextId);
    if (preset?.url) setActiveUrl(preset.url);
  }

  function onCustomSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = customUrl.trim();
    if (!trimmed) {
      setError("Enter a path or URL to a findings.json or inventory-summary.json");
      setLoadState("error");
      setFindings([]);
      return;
    }
    setSourceId("custom");
    setActiveUrl(trimmed);
  }

  function clearFilters() {
    setVerdictFilter("all");
    setAlgorithmQuery("");
    setPathQuery("");
  }

  const algoNeedle = algorithmQuery.trim().toLowerCase();
  const pathNeedle = pathQuery.trim().toLowerCase();
  const filtersActive =
    verdictFilter !== "all" || algoNeedle.length > 0 || pathNeedle.length > 0;

  const repoScoped = useMemo(() => {
    if (viewMode !== "ingest" || selectedRepo === ALL_REPOS) return findings;
    return findings.filter((f) => f.repo === selectedRepo);
  }, [findings, selectedRepo, viewMode]);

  const filtered = repoScoped.filter((f) => {
    if (verdictFilter !== "all" && f.readiness_verdict !== verdictFilter) return false;
    if (algoNeedle) {
      const hay = `${f.crypto.name} ${f.crypto.parameter_set ?? ""} ${f.crypto.primitive}`.toLowerCase();
      if (!hay.includes(algoNeedle)) return false;
    }
    if (pathNeedle && !f.location.path.toLowerCase().includes(pathNeedle)) return false;
    return true;
  });

  const inventoryCount =
    viewMode === "ingest" ? findings.length : repoScoped.length;
  const migrationDebt = (viewMode === "ingest" ? findings : repoScoped).filter(
    (f) => f.readiness_verdict === "not_pqc_ready",
  ).length;
  const sourceLabel =
    sourceId === "custom"
      ? activeUrl
      : (sourceOptions.find((o) => o.id === sourceId)?.label ?? activeUrl);

  const scannedRepos = ingestSummary?.repos.filter((repo) => repo.status === "scanned") ?? [];
  const selectedRepoRow =
    selectedRepo === ALL_REPOS
      ? null
      : scannedRepos.find((repo) => repo.full_name === selectedRepo) ?? null;

  return (
    <section className="findings">
      <header className="page-header">
        <div>
          <h1>Crypto inventory</h1>
          <p className="lede">
            What cryptography showed up in the scan, classified for migration planning under{" "}
            <code>nist_pqc</code>. Browse a local <code>findings.json</code> or a GitHub ingest
            summary — this is inventory and planning debt, not an urgent vulnerability feed.
          </p>
        </div>
        <dl className="stats">
          {viewMode === "ingest" && ingestSummary ? (
            <>
              <div>
                <dt>Listed</dt>
                <dd>{loadState === "loading" ? "…" : ingestSummary.repos_listed}</dd>
              </div>
              <div>
                <dt>Scanned</dt>
                <dd>{loadState === "loading" ? "…" : ingestSummary.repos_scanned}</dd>
              </div>
              <div>
                <dt>Skipped</dt>
                <dd>{loadState === "loading" ? "…" : ingestSummary.repos_skipped}</dd>
              </div>
            </>
          ) : null}
          <div>
            <dt>Inventory</dt>
            <dd>{loadState === "loading" ? "…" : inventoryCount}</dd>
          </div>
          <div>
            <dt>Migration debt</dt>
            <dd>{loadState === "loading" ? "…" : migrationDebt}</dd>
          </div>
          <div>
            <dt>Showing</dt>
            <dd>{loadState === "loading" ? "…" : filtered.length}</dd>
          </div>
        </dl>
      </header>

      <div className="toolbar">
        <div className="source-controls">
          <label className="field">
            <span>Source</span>
            <select
              value={sourceId}
              onChange={(e) => applySource(e.target.value)}
              aria-label="Findings source"
            >
              {sourceOptions.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>

          {sourceId === "custom" ? (
            <form className="custom-url-form" onSubmit={onCustomSubmit}>
              <label className="field grow">
                <span>Path / URL</span>
                <input
                  value={customUrl}
                  onChange={(e) => setCustomUrl(e.target.value)}
                  placeholder="/findings.json or /ingest/<run>/inventory-summary.json"
                  aria-label="Custom findings or ingest summary URL"
                />
              </label>
              <button type="submit">Load</button>
            </form>
          ) : null}
        </div>

        <p className="source-meta muted">
          Loaded from <code>{sourceLabel}</code>
          {loadState === "error" && error ? (
            <>
              {" "}
              — <span className="error-text">{error}</span>
            </>
          ) : null}
        </p>

        <div className="filters" role="search" aria-label="Filter inventory">
          <label className="field">
            <span>Classification</span>
            <select
              value={verdictFilter}
              onChange={(e) =>
                setVerdictFilter(e.target.value as "all" | ReadinessVerdict)
              }
              aria-label="Filter by classification"
            >
              <option value="all">All classifications</option>
              {ALL_VERDICTS.map((v) => (
                <option key={v} value={v}>
                  {verdictLabel[v]}
                </option>
              ))}
            </select>
          </label>

          <label className="field grow">
            <span>Algorithm / name</span>
            <input
              value={algorithmQuery}
              onChange={(e) => setAlgorithmQuery(e.target.value)}
              placeholder="e.g. RSA, JWT, ML-KEM"
              aria-label="Filter by algorithm or name"
            />
          </label>

          <label className="field grow">
            <span>File path</span>
            <input
              value={pathQuery}
              onChange={(e) => setPathQuery(e.target.value)}
              placeholder="e.g. src/keys.py"
              aria-label="Filter by file path"
            />
          </label>

          <button
            type="button"
            className="ghost-btn"
            onClick={clearFilters}
            disabled={!filtersActive}
          >
            Clear filters
          </button>
        </div>
      </div>

      <div className={viewMode === "ingest" ? "inventory-layout" : undefined}>
        {viewMode === "ingest" ? (
          <aside className="repo-list" aria-label="Scanned repositories">
            <p className="repo-list-title">Repositories</p>
            <button
              type="button"
              className={selectedRepo === ALL_REPOS ? "repo-item active" : "repo-item"}
              onClick={() => setSelectedRepo(ALL_REPOS)}
            >
              <span>All repos</span>
              <span className="repo-count">{findings.length}</span>
            </button>
            {scannedRepos.map((repo) => (
              <button
                type="button"
                key={repo.full_name}
                className={selectedRepo === repo.full_name ? "repo-item active" : "repo-item"}
                onClick={() => setSelectedRepo(repo.full_name)}
              >
                <span className="repo-name">{repo.full_name}</span>
                <span className="repo-count">{repo.findings}</span>
              </button>
            ))}
          </aside>
        ) : null}

        <div className="table-wrap" role="region" aria-label="Crypto inventory list">
          <table className="findings-table">
            <thead>
              <tr>
                <th scope="col">Repo</th>
                <th scope="col">File</th>
                <th scope="col">Line</th>
                <th scope="col">Algorithm</th>
                <th scope="col">Classification</th>
                <th scope="col">Notes</th>
              </tr>
            </thead>
            <tbody>
              {loadState === "loading" ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    Loading inventory…
                  </td>
                </tr>
              ) : loadState === "error" ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    <p className="empty-title">Could not load inventory</p>
                    <p className="empty-body">
                      {error}. Copy a scan report to <code>ui/public/findings.json</code>, pick a
                      fixture or ingest run from the Source menu, or enter a custom URL. See the UI
                      README for refresh steps.
                    </p>
                  </td>
                </tr>
              ) : repoScoped.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    <p className="empty-title">No crypto in this inventory</p>
                    <p className="empty-body">
                      {selectedRepoRow
                        ? `${selectedRepoRow.full_name} was scanned and produced no inventory items.`
                        : "This findings set is empty (for example a clean / no-crypto scan). Switch source or run a scan that emits detections."}
                    </p>
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    <p className="empty-title">No inventory items match these filters</p>
                    <p className="empty-body">
                      {repoScoped.length} item{repoScoped.length === 1 ? "" : "s"} loaded — try
                      clearing filters or broadening the algorithm / path search.
                    </p>
                    <button type="button" className="ghost-btn" onClick={clearFilters}>
                      Clear filters
                    </button>
                  </td>
                </tr>
              ) : (
                filtered.map((f) => (
                  <tr key={findingRowKey(f)}>
                    <td className="mono repo-cell">{f.repo}</td>
                    <td className="mono">{f.location.path}</td>
                    <td className="mono line-cell">
                      {f.location.start_line != null ? f.location.start_line : "—"}
                    </td>
                    <td className="mono">{algorithmLabel(f)}</td>
                    <td>
                      <span className={`verdict verdict-${f.readiness_verdict}`}>
                        {verdictLabel[f.readiness_verdict]}
                      </span>
                    </td>
                    <td className="notes-cell">
                      {f.title ? <p className="finding-title">{f.title}</p> : null}
                      <p className="finding-rationale">{f.rationale}</p>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
