import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  DEFAULT_FINDINGS_URL,
  FINDING_SOURCE_OPTIONS,
} from "../data/findingSources";
import type { Finding, ReadinessVerdict } from "../types/finding";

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

function isFindingArray(data: unknown): data is Finding[] {
  return Array.isArray(data);
}

function algorithmLabel(f: Finding): string {
  if (f.crypto.parameter_set) {
    return `${f.crypto.name} · ${f.crypto.parameter_set}`;
  }
  return f.crypto.name;
}

export function FindingsPage() {
  const [sourceId, setSourceId] = useState(FINDING_SOURCE_OPTIONS[0]?.id ?? "public");
  const [customUrl, setCustomUrl] = useState("");
  const [activeUrl, setActiveUrl] = useState(DEFAULT_FINDINGS_URL);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loadState, setLoadState] = useState<LoadState>("loading");
  const [error, setError] = useState<string | null>(null);

  const [verdictFilter, setVerdictFilter] = useState<"all" | ReadinessVerdict>("all");
  const [algorithmQuery, setAlgorithmQuery] = useState("");
  const [pathQuery, setPathQuery] = useState("");

  useEffect(() => {
    let cancelled = false;

    async function load() {
      setLoadState("loading");
      setError(null);
      try {
        const res = await fetch(activeUrl);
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
        const data: unknown = await res.json();
        if (cancelled) return;
        if (!isFindingArray(data)) {
          throw new Error("findings.json must be a JSON array of findings");
        }
        setFindings(data);
        setLoadState("ready");
      } catch (err) {
        if (cancelled) return;
        setFindings([]);
        setLoadState("error");
        setError(err instanceof Error ? err.message : "failed to load findings.json");
      }
    }

    void load();
    return () => {
      cancelled = true;
    };
  }, [activeUrl]);

  function applySource(nextId: string, nextCustom = customUrl) {
    setSourceId(nextId);
    if (nextId === "custom") {
      const trimmed = nextCustom.trim();
      if (trimmed) setActiveUrl(trimmed);
      return;
    }
    const preset = FINDING_SOURCE_OPTIONS.find((o) => o.id === nextId);
    if (preset?.url) setActiveUrl(preset.url);
  }

  function onCustomSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = customUrl.trim();
    if (!trimmed) {
      setError("Enter a path or URL to a findings.json");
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

  const filtered = findings.filter((f) => {
    if (verdictFilter !== "all" && f.readiness_verdict !== verdictFilter) return false;
    if (algoNeedle) {
      const hay = `${f.crypto.name} ${f.crypto.parameter_set ?? ""} ${f.crypto.primitive}`.toLowerCase();
      if (!hay.includes(algoNeedle)) return false;
    }
    if (pathNeedle && !f.location.path.toLowerCase().includes(pathNeedle)) return false;
    return true;
  });

  const migrationDebt = findings.filter((f) => f.readiness_verdict === "not_pqc_ready").length;
  const sourceLabel =
    sourceId === "custom"
      ? activeUrl
      : (FINDING_SOURCE_OPTIONS.find((o) => o.id === sourceId)?.label ?? activeUrl);

  return (
    <section className="findings">
      <header className="page-header">
        <div>
          <h1>Crypto inventory</h1>
          <p className="lede">
            What cryptography showed up in the scan, classified for migration planning under{" "}
            <code>nist_pqc</code>. Browse any local <code>findings.json</code> — this is inventory
            and planning debt, not an urgent vulnerability feed.
          </p>
        </div>
        <dl className="stats">
          <div>
            <dt>Inventory</dt>
            <dd>{loadState === "loading" ? "…" : findings.length}</dd>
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
              {FINDING_SOURCE_OPTIONS.map((opt) => (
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
                  placeholder="/findings.json or /fixtures/python-rsa/findings.json"
                  aria-label="Custom findings.json URL"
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

      <div className="table-wrap" role="region" aria-label="Crypto inventory list">
        <table className="findings-table">
          <thead>
            <tr>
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
                <td colSpan={5} className="empty-cell">
                  Loading inventory…
                </td>
              </tr>
            ) : loadState === "error" ? (
              <tr>
                <td colSpan={5} className="empty-cell">
                  <p className="empty-title">Could not load inventory</p>
                  <p className="empty-body">
                    {error}. Copy a scan report to <code>ui/public/findings.json</code>, pick a
                    fixture from the Source menu, or enter a custom URL. See the UI README for
                    refresh steps.
                  </p>
                </td>
              </tr>
            ) : findings.length === 0 ? (
              <tr>
                <td colSpan={5} className="empty-cell">
                  <p className="empty-title">No crypto in this inventory</p>
                  <p className="empty-body">
                    This <code>findings.json</code> is empty (for example a clean / no-crypto scan).
                    Switch source or run a scan that emits detections.
                  </p>
                </td>
              </tr>
            ) : filtered.length === 0 ? (
              <tr>
                <td colSpan={5} className="empty-cell">
                  <p className="empty-title">No inventory items match these filters</p>
                  <p className="empty-body">
                    {findings.length} item{findings.length === 1 ? "" : "s"} loaded — try clearing
                    filters or broadening the algorithm / path search.
                  </p>
                  <button type="button" className="ghost-btn" onClick={clearFilters}>
                    Clear filters
                  </button>
                </td>
              </tr>
            ) : (
              filtered.map((f) => (
                <tr key={f.finding_id}>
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
                  <td>
                    {f.title ? <p className="finding-title">{f.title}</p> : null}
                    <p className="finding-rationale">{f.rationale}</p>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
