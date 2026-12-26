import React, { useState } from 'react';
import { AlertCircle, AlertTriangle, ArrowLeft, CheckCircle2, Mail } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useAegis } from '../context/AegisContext';
import { ApiError } from '../services/apiClient';
import { authService } from '../services/authService';

export const ForgotPasswordPage: React.FC = () => {
  const { capabilities } = useAuth();
  const { navigate } = useAegis();

  const [email, setEmail] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submittedMsg, setSubmittedMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setSubmittedMsg(null);
    setErrorMsg(null);
    try {
      const res = await authService.forgotPassword(email);
      setSubmittedMsg(res.message);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorMsg(err.detail);
      } else {
        setErrorMsg('Unable to submit password reset request right now.');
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
            <Mail className="w-5 h-5" aria-hidden="true" />
          </div>
          <div>
            <h1 className="font-headline text-headline-md text-on-surface">Reset Password</h1>
            <p className="font-body text-body-sm text-on-surface-muted">
              Request a single-use password recovery link
            </p>
          </div>
        </div>

        <div className="p-gutter-lg flex flex-col gap-gutter-md">
          {!capabilities.email_reset_available && (
            <div
              role="status"
              className="p-3 rounded bg-warning-container border border-warning/30 text-on-warning-container flex items-start gap-2 font-body text-body-sm"
            >
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <div>
                <div className="font-label text-label-md">Email delivery unavailable</div>
                <p className="mt-0.5">
                  SMTP email delivery is not configured on this instance. Self-service reset emails cannot be sent; please ask an AegisOps administrator to issue a temporary reset.
                </p>
              </div>
            </div>
          )}

          {submittedMsg && (
            <div
              role="status"
              className="p-3 rounded bg-primary-container border border-primary/30 text-on-primary-container flex items-start gap-2 font-body text-body-sm"
            >
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{submittedMsg}</span>
            </div>
          )}

          {errorMsg && (
            <div
              role="alert"
              className="p-3 rounded bg-critical-container border border-critical/30 text-on-critical-container flex items-start gap-2 font-body text-body-sm"
            >
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
              <span>{errorMsg}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="flex flex-col gap-gutter-md">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="forgot-email" className="font-label text-label-md text-on-surface">
                Account Email
              </label>
              <input
                id="forgot-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@company.com"
                disabled={submitting || !capabilities.email_reset_available}
                className="w-full px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface placeholder:text-on-surface-muted focus:outline-none focus:border-primary disabled:opacity-60"
              />
            </div>

            <button
              type="submit"
              disabled={submitting || !email.trim() || !capabilities.email_reset_available}
              className="w-full py-2.5 px-gutter-md rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-lg font-medium disabled:opacity-50"
            >
              {submitting ? 'Sending…' : 'Send Reset Instructions'}
            </button>
          </form>

          <button
            type="button"
            onClick={() => navigate('login')}
            className="inline-flex items-center justify-center gap-1.5 font-label text-label-md text-on-surface-muted hover:text-on-surface pt-1"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            Return to Sign In
          </button>
        </div>
      </div>
    </div>
  );
};
