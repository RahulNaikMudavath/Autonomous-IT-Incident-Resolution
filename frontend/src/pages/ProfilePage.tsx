import React, { useEffect, useState } from 'react';
import { AlertCircle, CheckCircle2, KeyRound, LogOut, Monitor, Shield, User } from 'lucide-react';
import { ConsoleShell } from '../components/ConsoleShell';
import { ProtectedRoute } from '../components/auth/ProtectedRoute';
import { useAuth } from '../context/AuthContext';
import { useAegis } from '../context/AegisContext';
import { ApiError } from '../services/apiClient';
import { authService } from '../services/authService';

export const ProfilePage: React.FC = () => {
  const { user, refreshMe, logout } = useAuth();
  const { navigate, pushToast } = useAegis();

  const [fullName, setFullName] = useState(user?.full_name || '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (user?.full_name) {
      setFullName(user.full_name);
    }
  }, [user?.full_name]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSaved(false);
    setSaving(true);
    try {
      await authService.updateProfile(fullName);
      await refreshMe();
      setSaved(true);
      pushToast('Profile updated', 'Your display name has been updated.', 'primary');
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : 'Unable to update profile.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <ProtectedRoute>
      <ConsoleShell activeNav="profile">
        <header>
          <h1 className="font-headline text-headline-lg text-on-surface">Profile &amp; Account</h1>
          <p className="font-body text-body-md text-on-surface-muted mt-1">
            Manage your identity, credentials, and active browser sessions
          </p>
        </header>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-start">
          <section className="lg:col-span-7 bg-surface border border-border rounded-md overflow-hidden">
            <div className="px-gutter-lg py-gutter-md border-b border-border flex items-center gap-2">
              <User className="w-4 h-4 text-primary" aria-hidden="true" />
              <h2 className="font-headline text-headline-md text-on-surface">Account Details</h2>
            </div>

            <form onSubmit={handleSave} className="p-gutter-lg flex flex-col gap-gutter-md">
              {error && (
                <div role="alert" className="p-3 rounded bg-critical-container border border-critical/30 text-on-critical-container flex items-center gap-2 font-body text-body-sm">
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  <span>{error}</span>
                </div>
              )}
              {saved && (
                <div role="status" className="p-3 rounded bg-primary-container border border-primary/30 text-on-primary-container flex items-center gap-2 font-body text-body-sm">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>Profile saved cleanly.</span>
                </div>
              )}

              <label className="flex flex-col gap-1.5">
                <span className="font-label text-label-md text-on-surface">Full Name</span>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="px-3 py-2 rounded bg-background border border-border font-body text-body-sm text-on-surface focus:outline-none focus:border-primary"
                />
              </label>

              <div className="flex flex-col gap-1.5">
                <span className="font-label text-label-md text-on-surface">Work Email</span>
                <input
                  type="email"
                  disabled
                  value={user?.email || ''}
                  className="px-3 py-2 rounded bg-background/60 border border-border font-mono text-mono-sm text-on-surface-muted cursor-not-allowed"
                />
                <span className="font-body text-body-sm text-on-surface-muted">
                  Email changes are administrator-controlled to preserve audit continuity.
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-md pt-2 border-t border-border">
                <div>
                  <span className="font-label text-label-sm text-on-surface-muted">Assigned Role</span>
                  <div className="mt-1 inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-background border border-border font-mono text-mono-sm text-primary">
                    <Shield className="w-3.5 h-3.5" aria-hidden="true" />
                    {user?.role}
                  </div>
                </div>
                <div>
                  <span className="font-label text-label-sm text-on-surface-muted">Account Status</span>
                  <div className="mt-1">
                    <span className="inline-flex px-2.5 py-1 rounded-full bg-primary-container border border-primary/30 text-on-primary-container font-label text-label-sm">
                      {user?.is_active ? 'Active' : 'Inactive'}
                    </span>
                  </div>
                </div>
                <div>
                  <span className="font-label text-label-sm text-on-surface-muted">Last Sign-In</span>
                  <div className="mt-1 font-mono text-mono-sm text-on-surface">
                    {user?.last_login_at || 'Current session'}
                  </div>
                </div>
                <div>
                  <span className="font-label text-label-sm text-on-surface-muted">Account Created</span>
                  <div className="mt-1 font-mono text-mono-sm text-on-surface">
                    {user?.created_at || '—'}
                  </div>
                </div>
              </div>

              <div className="flex justify-end pt-2">
                <button
                  type="submit"
                  disabled={saving || !fullName.trim()}
                  className="px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-md font-medium disabled:opacity-50"
                >
                  {saving ? 'Saving…' : 'Save Profile'}
                </button>
              </div>
            </form>
          </section>

          <section className="lg:col-span-5 bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md">
            <h2 className="font-headline text-headline-md text-on-surface">Security Controls</h2>
            <p className="font-body text-body-sm text-on-surface-muted">
              Update your passphrase or review active authenticated browser sessions.
            </p>

            <button
              type="button"
              onClick={() => navigate('change-password')}
              className="w-full px-4 py-3 rounded border border-border bg-background hover:bg-surface-elevated flex items-center justify-between text-left"
            >
              <span className="flex items-center gap-2 font-label text-label-lg text-on-surface">
                <KeyRound className="w-4 h-4 text-primary" aria-hidden="true" />
                Change Password
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">Argon2id</span>
            </button>

            <button
              type="button"
              onClick={() => navigate('sessions')}
              className="w-full px-4 py-3 rounded border border-border bg-background hover:bg-surface-elevated flex items-center justify-between text-left"
            >
              <span className="flex items-center gap-2 font-label text-label-lg text-on-surface">
                <Monitor className="w-4 h-4 text-primary" aria-hidden="true" />
                Manage Active Sessions
              </span>
              <span className="font-mono text-mono-sm text-on-surface-muted">View devices</span>
            </button>

            <button
              type="button"
              onClick={() => void logout().then(() => navigate('login'))}
              className="w-full px-4 py-3 rounded border border-critical/40 bg-critical-container/30 hover:bg-critical-container/50 flex items-center gap-2 font-label text-label-lg text-on-critical-container"
            >
              <LogOut className="w-4 h-4" aria-hidden="true" />
              Sign Out Current Session
            </button>
          </section>
        </div>
      </ConsoleShell>
    </ProtectedRoute>
  );
};
