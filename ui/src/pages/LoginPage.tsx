import { useState } from "react";
import type { FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";

/**
 * Login placeholder — production auth (default admin + forced password change)
 * is out of scope for this scaffold.
 */
export function LoginPage() {
  const navigate = useNavigate();
  const [message, setMessage] = useState<string | null>(null);

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    setMessage(
      "Auth is a placeholder in this scaffold. Production will create a default admin and force a password change on first use (Nessus / ScoutSuite style).",
    );
    window.setTimeout(() => navigate("/findings"), 900);
  }

  return (
    <div className="login-page">
      <div className="login-panel">
        <p className="eyebrow">QCBOM Scanner</p>
        <h1>Sign in</h1>
        <p className="lede">
          Tool runners will see the crypto inventory for orgs they administer. This page is a UI
          shell only — no credentials are accepted or stored.
        </p>
        <form className="login-form" onSubmit={onSubmit}>
          <label>
            Username
            <input name="username" autoComplete="username" placeholder="admin" disabled />
          </label>
          <label>
            Password
            <input
              name="password"
              type="password"
              autoComplete="current-password"
              placeholder="••••••••"
              disabled
            />
          </label>
          <button type="submit">Continue to findings (demo)</button>
        </form>
        {message ? <p className="form-note">{message}</p> : null}
        <p className="form-footer">
          <Link to="/findings">Skip to findings →</Link>
        </p>
      </div>
    </div>
  );
}
