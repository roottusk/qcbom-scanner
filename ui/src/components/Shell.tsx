import { Link, Outlet, useLocation } from "react-router-dom";
import { useTheme } from "../hooks/useTheme";

export function Shell() {
  const { pathname } = useLocation();
  const { theme, toggleTheme } = useTheme();
  const nextLabel = theme === "dark" ? "light" : "dark";

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden />
          <div>
            <p className="brand-name">QCBOM Scanner</p>
            <p className="brand-sub">Crypto inventory · migration planning</p>
          </div>
        </div>
        <div className="topbar-actions">
          <button
            type="button"
            className="theme-toggle"
            onClick={toggleTheme}
            aria-label={`Switch to ${nextLabel} mode`}
            title={`Switch to ${nextLabel} mode`}
          >
            {theme === "dark" ? "Light" : "Dark"}
          </button>
          <nav className="nav">
            <Link
              className={pathname.startsWith("/findings") ? "nav-link active" : "nav-link"}
              to="/findings"
            >
              Inventory
            </Link>
            <Link className="nav-link muted" to="/login">
              Sign in
            </Link>
          </nav>
        </div>
      </header>
      <main className="main">
        <Outlet />
      </main>
    </div>
  );
}
