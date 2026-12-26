import React from 'react';
import { AlertTriangle } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useAegis } from '../../context/AegisContext';

export const SessionExpiredDialog: React.FC = () => {
  const { sessionExpired, dismissSessionExpired } = useAuth();
  const { navigate } = useAegis();

  if (!sessionExpired) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Session Expired"
      className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
    >
      <div className="w-full max-w-md bg-surface border border-border rounded-md shadow-2xl overflow-hidden">
        <div className="px-gutter-lg py-gutter-md border-b border-border flex items-center gap-2">
          <AlertTriangle className="w-5 h-5 text-warning shrink-0" aria-hidden="true" />
          <h2 className="font-headline text-headline-md text-on-surface">Session Expired</h2>
        </div>
        <div className="p-gutter-lg flex flex-col gap-gutter-md">
          <p className="font-body text-body-md text-on-surface-muted">
            Your authentication session has expired or was revoked on the server. Sign in again to continue managing AegisOps incidents.
          </p>
          <div className="flex items-center justify-end gap-gutter-sm">
            <button
              type="button"
              onClick={() => {
                dismissSessionExpired();
                navigate('login');
              }}
              className="px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-md font-medium"
            >
              Sign In Again
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
