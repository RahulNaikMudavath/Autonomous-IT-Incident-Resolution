import React from 'react';
import { ShieldOff } from 'lucide-react';
import { ConsoleShell } from '../components/ConsoleShell';
import { useAegis } from '../context/AegisContext';
import { useAuth } from '../context/AuthContext';

export const UnauthorizedPage: React.FC = () => {
  const { navigate } = useAegis();
  const { user } = useAuth();

  return (
    <ConsoleShell activeNav="dashboard">
      <div className="max-w-lg w-full mx-auto my-12 bg-surface border border-border rounded-md p-gutter-lg flex flex-col items-center text-center gap-gutter-md">
        <div className="w-12 h-12 rounded-full bg-critical-container border border-critical/30 flex items-center justify-center text-critical">
          <ShieldOff className="w-6 h-6" aria-hidden="true" />
        </div>
        <h1 className="font-headline text-headline-md text-on-surface">Administrator Access Required</h1>
        <p className="font-body text-body-md text-on-surface-muted">
          Your current role (<code className="font-mono text-on-surface">{user?.role || 'UNKNOWN'}</code>) does not permit access to this administrative section.
        </p>
        <button
          type="button"
          onClick={() => navigate('dashboard')}
          className="px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-md font-medium"
        >
          Return to Dashboard
        </button>
      </div>
    </ConsoleShell>
  );
};
