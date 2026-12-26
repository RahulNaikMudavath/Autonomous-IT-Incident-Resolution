import React, { useEffect, useState } from 'react';
import { AlertCircle, ArrowLeft, CheckCircle2, KeyRound } from 'lucide-react';
import { PasswordInput } from '../components/auth/PasswordInput';
import { PasswordStrength } from '../components/auth/PasswordStrength';
import { useAegis } from '../context/AegisContext';
import { ApiError } from '../services/apiClient';
import { authService } from '../services/authService';

function extractResetTokenFromLocation(): string {
  const hash = window.location.hash || '';
  const qIdx = hash.indexOf('?');
  if (qIdx !== -1) {
    const params = new URLSearchParams(hash.slice(qIdx + 1));
    const t = params.get('token');
    if (t) return t;
  }
  const searchParams = new URLSearchParams(window.location.search || '');
  return searchParams.get('token') || '';
}

export const ResetPasswordPage: React.FC = () => {
  const { navigate } = useAegis();

  const [token, setToken] = useState<string>(() => extractResetTokenFromLocation());
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    // Strip sensitive token parameter from URL bar / history immediately
    if (window.location.hash.includes('token=') || window.location.search.includes('token=')) {
      window.history.replaceState(null, '', `${window.location.pathname}#/reset-password`);
    }
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!token.trim()) {
      setError('A valid single-use reset token is required.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await authService.resetPassword(token, newPassword);
      setSuccessMsg(res.message);
      setNewPassword('');
      setConfirmPassword('');
      setToken('');
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.detail);
      } else {
        setError('Could not complete password reset.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-background text-on-background flex flex-col justify-center p-gutter-lg">
      <div className="w-full max-w-md mx-auto bg-surface border border-border rounded-md shadow-2xl overflow-hidden">
        <div className="px-gutter-lg py-gutter-lg border-b border-border flex items-center gap-3">
          <div className="w-10 h-10 rounded bg-primary-container border border-primary/30 flex items-center justify-center text-primary shrink-0">
            <KeyRound className="w-5 h-5" aria-hidden="true" />
          </div>
          <div>
            <h1 className="font-headline text-headline-md text-on-surface">Set New Password</h1>
            <p className="font-body text-body-sm text-on-surface-muted">
              Complete single-use password recovery
            </p>
          </div>
        </div>

        <div className="p-gutter-lg flex flex-col gap-gutter-md">
          {error && (
            <div
              role="alert"
              className="p-3 rounded bg-critical-container border border-critical/30 text-on-critical-container flex items-start gap-2 font-body text-body-sm"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          {successMsg ? (
            <div className="flex flex-col gap-gutter-md">
              <div
                role="status"
                className="p-3 rounded bg-primary-container border border-primary/30 text-on-primary-container flex items-start gap-2 font-body text-body-sm"
              >
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                <span>{successMsg}</span>
              </div>
              <button
                type="button"
                onClick={() => navigate('login')}
                className="w-full py-2.5 px-gutter-md rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-lg font-medium"
              >
                Continue to Sign In
              </button>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="flex flex-col gap-gutter-md">
              {!token && (
                <div className="flex flex-col gap-1.5">
                  <label htmlFor="reset-token" className="font-label text-label-md text-on-surface">
                    Reset Token
                  </label>
                  <input
                    id="reset-token"
                    type="text"
                    required
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                    placeholder="Paste single-use token from email"
                    className="w-full px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                  />
                </div>
              )}

              <PasswordInput
                id="reset-new-pw"
                label="New Password"
                value={newPassword}
                onChange={setNewPassword}
                autoComplete="new-password"
                placeholder="Minimum 15 characters or passphrase"
              />

              <PasswordStrength password={newPassword} />

              <PasswordInput
                id="reset-confirm-pw"
                label="Confirm New Password"
                value={confirmPassword}
                onChange={setConfirmPassword}
                autoComplete="new-password"
                placeholder="Re-enter new password"
              />

              <button
                type="submit"
                disabled={submitting || !newPassword || !confirmPassword}
                className="w-full py-2.5 px-gutter-md rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-lg font-medium disabled:opacity-50"
              >
                {submitting ? 'Updating Password…' : 'Reset Password'}
              </button>
            </form>
          )}

          <button
            type="button"
            onClick={() => navigate('login')}
            className="inline-flex items-center justify-center gap-1.5 font-label text-label-md text-on-surface-muted hover:text-on-surface"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            Back to Sign In
          </button>
        </div>
      </div>
    </div>
  );
};
