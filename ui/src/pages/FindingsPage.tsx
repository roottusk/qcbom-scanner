import { useEffect, useState } from "react";
import { mockFindings } from "../data/mockFindings";
import type { Finding, ReadinessVerdict } from "../types/finding";

const verdictLabel: Record<ReadinessVerdict, string> = {
  pqc_ready: "PQC ready",
  not_pqc_ready: "Not PQC ready",
  conditionally_ready: "Conditionally ready",
  unknown: "Unknown",
  informational: "Informational",
};

function locus(f: Finding): string {
  const line = f.location.start_line != null ? `:${f.location.start_line}` : "";
  return `${f.location.path}${line}`;
}

export function FindingsPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [source, setSource] = useState<"loading" | "fixture" | "mock">("loading");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    async function load() {
      try {
        const res = await fetch("/findings.json");
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        const data = (await res.json()) as Finding[];
        if (cancelled) return;
        if (!Array.isArray(data) || data.length === 0) {
          setFindings(mockFindings);
          setSource("mock");
          setError("findings.json empty — showing mock data");
          return;
        }
        setFindings(data);
        setSource("fixture");
        setError(null);
      } catch (err) {
        if (cancelled) return;
        setFindings(mockFindings);
        setSource("mock");
        setError(err instanceof Error ? err.message : "failed to load findings.json");
      }
    }

    void load();
    return () => {
      cancelled = true;
    };
  }, []);

  const needsFix = findings.filter((f) => f.readiness_verdict === "not_pqc_ready").length;

  return (
    <section className="findings">
      <header className="page-header">
        <div>
          <h1>Findings</h1>
          <p className="lede">
            Line items that need fixing under the <code>nist_pqc</code> ruleset.
            {source === "fixture"
              ? " Loaded from the local python-rsa fixture scan."
              : source === "mock"
                ? " Showing mock data (fixture report unavailable)."
                : " Loading report…"}
          </p>
          {error ? <p className="lede muted">Fallback reason: {error}</p> : null}
        </div>
        <dl className="stats">
          <div>
            <dt>Total</dt>
            <dd>{source === "loading" ? "…" : findings.length}</dd>
          </div>
          <div>
            <dt>Needs fix</dt>
            <dd>{source === "loading" ? "…" : needsFix}</dd>
          </div>
        </dl>
      </header>

      <div className="table-wrap" role="region" aria-label="Findings list">
        <table className="findings-table">
          <thead>
            <tr>
              <th scope="col">Verdict</th>
              <th scope="col">Repo</th>
              <th scope="col">Location</th>
              <th scope="col">Crypto</th>
              <th scope="col">Title / rationale</th>
            </tr>
          </thead>
          <tbody>
            {source === "loading" ? (
              <tr>
                <td colSpan={5}>Loading findings…</td>
              </tr>
            ) : (
              findings.map((f) => (
                <tr key={f.finding_id}>
                  <td>
                    <span className={`verdict verdict-${f.readiness_verdict}`}>
                      {verdictLabel[f.readiness_verdict]}
                    </span>
                  </td>
                  <td className="mono">{f.repo}</td>
                  <td className="mono">{locus(f)}</td>
                  <td className="mono">
                    {f.crypto.name}
                    {f.crypto.parameter_set ? (
                      <span className="muted"> · {f.crypto.parameter_set}</span>
                    ) : null}
                  </td>
                  <td>
                    <p className="finding-title">{f.title}</p>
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
