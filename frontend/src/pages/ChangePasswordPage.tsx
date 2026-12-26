import React, { useState } from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, KeyRound } from 'lucide-react';
import { ConsoleShell } from '../components/ConsoleShell';
import { PasswordInput } from '../components/auth/PasswordInput';
import { PasswordStrength } from '../components/auth/PasswordStrength';
import { ProtectedRoute } from '../components/auth/ProtectedRoute';
import { useAuth } from '../context/AuthContext';
import { useAegis } from '../context/AegisContext';
import { ApiError } from '../services/apiClient';
import { authService } from '../services/authService';

export const ChangePasswordPage: React.FC = () => {
  const { mustChangePassword, refreshMe, logout } = useAuth();
  const { navigate, pushToast } = useAegis();

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(false);
    if (newPassword !== confirmPassword) {
      setError('New password and confirmation do not match.');
      return;
    }
    setSubmitting(true);
    try {
      await authService.changePassword(currentPassword, newPassword);
      await refreshMe();
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setSuccess(true);
      pushToast('Password updated', 'Your password was changed and other sessions revoked.', 'primary');
      if (mustChangePassword) {
        navigate('dashboard');
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.detail);
      } else {
        setError('Could not update password.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const formContent = (
    <div className="max-w-lg w-full mx-auto bg-surface border border-border rounded-md overflow-hidden">
      <div className="px-gutter-lg py-gutter-md border-b border-border flex items-center gap-3">
        <div className="w-9 h-9 rounded bg-primary-container border border-primary/30 flex items-center justify-center text-primary shrink-0">
          <KeyRound className="w-4 h-4" aria-hidden="true" />
        </div>
        <div>
          <h1 className="font-headline text-headline-md text-on-surface">Change Password</h1>
          <p className="font-body text-body-sm text-on-surface-muted">
            Minimum 15 characters • Argon2id protected
          </p>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="p-gutter-lg flex flex-col gap-gutter-md">
        {mustChangePassword && (
          <div
            role="status"
            className="p-3 rounded bg-warning-container border border-warning/30 text-on-warning-container flex items-start gap-2 font-body text-body-sm"
          >
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>
              You must set a new permanent password before accessing AegisOps operations.
            </span>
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

        {success && (
          <div
            role="status"
            className="p-3 rounded bg-primary-container border border-primary/30 text-on-primary-container flex items-start gap-2 font-body text-body-sm"
          >
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            <span>Password updated cleanly. All other active sessions have been revoked.</span>
          </div>
        )}

        <PasswordInput
          id="cp-current"
          label="Current Password"
          value={currentPassword}
          onChange={setCurrentPassword}
          autoComplete="current-password"
        />

        <PasswordInput
          id="cp-new"
          label="New Password"
          value={newPassword}
          onChange={setNewPassword}
          autoComplete="new-password"
          placeholder="Minimum 15 characters or passphrase"
        />

        <PasswordStrength password={newPassword} />

        <PasswordInput
          id="cp-confirm"
          label="Confirm New Password"
          value={confirmPassword}
          onChange={setConfirmPassword}
          autoComplete="new-password"
          placeholder="Re-enter new password"
        />

        <div className="flex items-center justify-between gap-gutter-sm pt-2">
          {mustChangePassword ? (
            <button
              type="button"
              onClick={() => void logout().then(() => navigate('login'))}
              className="px-gutter-md py-2 rounded border border-border hover:bg-surface-elevated font-label text-label-md text-on-surface"
            >
              Sign Out
            </button>
          ) : (
            <button
              type="button"
              onClick={() => navigate('profile')}
              className="px-gutter-md py-2 rounded border border-border hover:bg-surface-elevated font-label text-label-md text-on-surface"
            >
              Back to Profile
            </button>
          )}
          <button
            type="submit"
            disabled={submitting || !currentPassword || !newPassword || !confirmPassword}
            className="px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-md font-medium disabled:opacity-50"
          >
            {submitting ? 'Updating…' : 'Update Password'}
          </button>
        </div>
      </form>
    </div>
  );

  return (
    <ProtectedRoute allowPasswordChangePending>
      {mustChangePassword ? (
        <div className="min-h-screen bg-background flex items-center justify-center p-gutter-lg">
          {formContent}
        </div>
      ) : (
        <ConsoleShell activeNav="profile">{formContent}</ConsoleShell>
      )}
    </ProtectedRoute>
  );
};
