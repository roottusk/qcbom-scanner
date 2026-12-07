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
  const needsFix = mockFindings.filter((f) => f.readiness_verdict === "not_pqc_ready").length;

  return (
    <section className="findings">
      <header className="page-header">
        <div>
          <h1>Findings</h1>
          <p className="lede">
            Line items that need fixing under the <code>nist_pqc</code> ruleset. Mock data matches
            the CLI report shape (repo, file, line, verdict, rationale).
          </p>
        </div>
        <dl className="stats">
          <div>
            <dt>Total</dt>
            <dd>{mockFindings.length}</dd>
          </div>
          <div>
            <dt>Needs fix</dt>
            <dd>{needsFix}</dd>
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
            {mockFindings.map((f) => (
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
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
