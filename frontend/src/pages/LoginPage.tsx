import React, { useEffect, useState } from 'react';
import { AlertCircle, AlertTriangle, ArrowLeft, Lock, ShieldAlert } from 'lucide-react';
import { PasswordInput } from '../components/auth/PasswordInput';
import { useAuth } from '../context/AuthContext';
import { useAegis } from '../context/AegisContext';
import { ApiError } from '../services/apiClient';

export const LoginPage: React.FC = () => {
  const {
    login,
    isAuthenticated,
    isInitializing,
    mustChangePassword,
    sessionExpired,
    dismissSessionExpired,
    consumeIntendedHash,
  } = useAuth();
  const { navigate } = useAegis();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (isInitializing || !isAuthenticated) return;
    if (mustChangePassword) {
      navigate('change-password');
      return;
    }
    const dest = consumeIntendedHash();
    window.location.hash = dest;
  }, [isInitializing, isAuthenticated, mustChangePassword, consumeIntendedHash, navigate]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    dismissSessionExpired();
    setSubmitting(true);
    try {
      const loggedInUser = await login(email, password);
      setPassword('');
      if (loggedInUser.must_change_password) {
        navigate('change-password');
      } else {
        window.location.hash = consumeIntendedHash();
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.detail);
      } else {
        setError('Unable to reach authentication service. Try again shortly.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-background text-on-background flex flex-col justify-between p-gutter-lg">
      <div className="max-w-6xl w-full mx-auto flex items-center justify-between">
        <button
          type="button"
          onClick={() => navigate('landing')}
          className="inline-flex items-center gap-2 text-on-surface-muted hover:text-on-surface font-label text-label-lg"
        >
          <ArrowLeft className="w-4 h-4" aria-hidden="true" />
          Back to Overview
        </button>
      </div>

      <main className="w-full max-w-md mx-auto my-8">
        <div className="bg-surface border border-border rounded-md shadow-2xl overflow-hidden">
          <div className="px-gutter-lg py-gutter-lg border-b border-border flex items-center gap-3">
            <div className="w-10 h-10 rounded bg-primary-container border border-primary/30 flex items-center justify-center text-primary shrink-0">
              <ShieldAlert className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h1 className="font-headline text-headline-md text-on-surface">Sign in to AegisOps</h1>
              <p className="font-body text-body-sm text-on-surface-muted">
                Enterprise Autonomous Incident Resolution Console
              </p>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="p-gutter-lg flex flex-col gap-gutter-md" noValidate>
            {sessionExpired && (
              <div
                role="status"
                className="p-3 rounded bg-warning-container border border-warning/30 text-on-warning-container flex items-start gap-2 font-body text-body-sm"
              >
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>Your session expired or was revoked. Please sign in again.</span>
              </div>
            )}

            {error && (
              <div
                role="alert"
                className="p-3 rounded bg-critical-container border border-critical/30 text-on-critical-container flex items-start gap-2 font-body text-body-sm"
              >
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{error}</span>
              </div>
            )}

            <div className="flex flex-col gap-1.5">
              <label htmlFor="login-email" className="font-label text-label-md text-on-surface">
                Work Email
              </label>
              <input
                id="login-email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="sre-lead@company.com"
                disabled={submitting}
                className="w-full px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface placeholder:text-on-surface-muted focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary disabled:opacity-60"
              />
            </div>

            <PasswordInput
              id="login-password"
              label="Password"
              value={password}
              onChange={setPassword}
              autoComplete="current-password"
              disabled={submitting}
            />

            <div className="flex items-center justify-between pt-1">
              <span className="inline-flex items-center gap-1.5 font-mono text-mono-sm text-on-surface-muted">
                <Lock className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
                Invite-only workspace
              </span>
              <button
                type="button"
                onClick={() => navigate('forgot-password')}
                className="font-label text-label-md text-primary hover:text-primary-hover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary rounded"
              >
                Forgot password?
              </button>
            </div>

            <button
              type="submit"
              disabled={submitting || !email.trim() || !password}
              className="w-full py-2.5 px-gutter-md rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-lg font-medium transition-colors disabled:opacity-50"
            >
              {submitting ? 'Signing in…' : 'Sign In'}
            </button>
          </form>

          <div className="px-gutter-lg py-gutter-md bg-background/60 border-t border-border">
            <p className="font-body text-body-sm text-on-surface-muted">
              Accounts are provisioned exclusively by AegisOps administrators. Contact your organization administrator if you need access.
            </p>
          </div>
        </div>
      </main>

      <footer className="text-center font-mono text-mono-sm text-on-surface-muted">
        AegisOps Security • Short-lived JWT + HttpOnly Rotating Sessions
      </footer>
    </div>
  );
};
