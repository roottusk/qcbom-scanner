import { Link, Outlet, useLocation } from "react-router-dom";

export function Shell() {
  const { pathname } = useLocation();

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden />
          <div>
            <p className="brand-name">QCBOM Scanner</p>
            <p className="brand-sub">NIST PQC readiness · scaffold</p>
          </div>
        </div>
        <nav className="nav">
          <Link
            className={pathname.startsWith("/findings") ? "nav-link active" : "nav-link"}
            to="/findings"
          >
            Findings
          </Link>
          <Link className="nav-link muted" to="/login">
            Sign in
          </Link>
        </nav>
      </header>
      <main className="main">
        <Outlet />
      </main>
    </div>
  );
}
