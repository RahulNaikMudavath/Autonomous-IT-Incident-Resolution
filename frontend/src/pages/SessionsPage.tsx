import React, { useCallback, useEffect, useState } from 'react';
import { LogOut, Monitor, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { ConsoleShell } from '../components/ConsoleShell';
import { ProtectedRoute } from '../components/auth/ProtectedRoute';
import { useAuth } from '../context/AuthContext';
import { useAegis } from '../context/AegisContext';
import { ApiError } from '../services/apiClient';
import { authService } from '../services/authService';
import { AuthSession } from '../types/auth';

export const SessionsPage: React.FC = () => {
  const { logoutAll } = useAuth();
  const { navigate, pushToast } = useAegis();

  const [sessions, setSessions] = useState<AuthSession[]>([]);
  const [loading, setLoading] = useState(true);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [confirmAll, setConfirmAll] = useState(false);

  const loadSessions = useCallback(async () => {
    setLoading(true);
    try {
      const list = await authService.listSessions();
      setSessions(list);
    } catch (err) {
      pushToast(
        'Failed to load sessions',
        err instanceof ApiError ? err.detail : 'Unable to fetch active sessions.',
        'critical'
      );
    } finally {
      setLoading(false);
    }
  }, [pushToast]);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const handleRevoke = async (sessionId: string) => {
    setRevokingId(sessionId);
    try {
      await authService.revokeSession(sessionId);
      pushToast('Session revoked', `Session ${sessionId.slice(0, 8)}… signed out.`, 'warning');
      await loadSessions();
    } catch (err) {
      pushToast(
        'Revoke failed',
        err instanceof ApiError ? err.detail : 'Could not revoke session.',
        'critical'
      );
    } finally {
      setRevokingId(null);
    }
  };

  const handleLogoutAll = async () => {
    await logoutAll();
    setConfirmAll(false);
    navigate('login');
  };

  return (
    <ProtectedRoute>
      <ConsoleShell activeNav="sessions">
        <header className="flex flex-wrap items-center justify-between gap-gutter-md">
          <div>
            <h1 className="font-headline text-headline-lg text-on-surface">Session Management</h1>
            <p className="font-body text-body-md text-on-surface-muted mt-1">
              Review active server-side refresh sessions and revoke devices
            </p>
          </div>
          <div className="flex items-center gap-gutter-sm">
            <button
              type="button"
              onClick={() => void loadSessions()}
              className="inline-flex items-center gap-2 px-3 py-2 rounded border border-border bg-surface hover:bg-surface-elevated font-label text-label-md text-on-surface"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => setConfirmAll(true)}
              className="inline-flex items-center gap-2 px-gutter-md py-2 rounded bg-critical hover:bg-critical/90 text-on-critical font-label text-label-md font-medium"
            >
              <LogOut className="w-4 h-4" aria-hidden="true" />
              Log Out All Devices
            </button>
          </div>
        </header>

        <section className="flex flex-col gap-gutter-md">
          {sessions.length === 0 ? (
            <div className="bg-surface border border-border rounded-md p-gutter-lg text-center font-body text-body-md text-on-surface-muted">
              {loading ? 'Loading active sessions…' : 'No session history found.'}
            </div>
          ) : (
            sessions.map((s) => (
              <div
                key={s.id}
                className="bg-surface border border-border rounded-md p-gutter-md flex flex-wrap items-center justify-between gap-gutter-md"
              >
                <div className="flex items-start gap-3">
                  <div className="w-9 h-9 rounded bg-background border border-border flex items-center justify-center text-primary shrink-0">
                    {s.is_current ? <ShieldCheck className="w-4 h-4" /> : <Monitor className="w-4 h-4 text-on-surface-muted" />}
                  </div>
                  <div className="flex flex-col gap-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono text-mono-md text-on-surface">
                        Session {s.id.slice(0, 12)}…
                      </span>
                      {s.is_current && (
                        <span className="px-2 py-0.5 rounded-full bg-primary-container border border-primary/30 text-on-primary-container font-label text-label-sm">
                          Current Session
                        </span>
                      )}
                      {!s.is_active && (
                        <span className="px-2 py-0.5 rounded-full bg-surface-elevated border border-border text-on-surface-muted font-label text-label-sm">
                          Revoked ({s.revoke_reason || 'inactive'})
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-mono-sm text-on-surface-muted">
                      Created: {s.created_at} • Last activity: {s.last_used_at || s.created_at} • Expires: {s.expires_at}
                    </div>
                    <div className="font-mono text-mono-sm text-on-surface-muted">
                      IP: {s.ip_address || 'Unknown'} • Client: {s.user_agent || 'Browser'}
                    </div>
                  </div>
                </div>

                {s.is_active && (
                  <button
                    type="button"
                    disabled={revokingId === s.id}
                    onClick={() => void handleRevoke(s.id)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-warning/40 text-warning hover:bg-warning-container/40 font-label text-label-md disabled:opacity-50"
                  >
                    <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                    {revokingId === s.id ? 'Revoking…' : 'Revoke'}
                  </button>
                )}
              </div>
            ))
          )}
        </section>

        {confirmAll && (
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Confirm Logout All Devices"
            className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
          >
            <div className="w-full max-w-md bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md shadow-2xl">
              <h2 className="font-headline text-headline-md text-on-surface">Log Out All Devices?</h2>
              <p className="font-body text-body-md text-on-surface-muted">
                This will immediately revoke every active refresh session across all browsers and return you to the sign-in screen.
              </p>
              <div className="flex justify-end gap-gutter-sm">
                <button
                  type="button"
                  onClick={() => setConfirmAll(false)}
                  className="px-gutter-md py-2 rounded border border-border hover:bg-surface-elevated font-label text-label-md text-on-surface"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => void handleLogoutAll()}
                  className="px-gutter-md py-2 rounded bg-critical hover:bg-critical/90 text-on-critical font-label text-label-md font-medium"
                >
                  Revoke All &amp; Sign Out
                </button>
              </div>
            </div>
          </div>
        )}
      </ConsoleShell>
    </ProtectedRoute>
  );
};
