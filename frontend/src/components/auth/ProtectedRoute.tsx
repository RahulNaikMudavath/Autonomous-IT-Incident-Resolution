import React, { useEffect } from 'react';
import { ShieldAlert } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useAegis } from '../../context/AegisContext';

interface ProtectedRouteProps {
  children: React.ReactNode;
  allowPasswordChangePending?: boolean;
}

export const ProtectedRoute: React.FC<ProtectedRouteProps> = ({
  children,
  allowPasswordChangePending = false,
}) => {
  const { isInitializing, isAuthenticated, mustChangePassword, setIntendedHash } = useAuth();
  const { navigate } = useAegis();

  useEffect(() => {
    if (isInitializing) return;
    if (!isAuthenticated) {
      setIntendedHash(window.location.hash || '#/dashboard');
      navigate('login');
      return;
    }
    if (mustChangePassword && !allowPasswordChangePending) {
      navigate('change-password');
    }
  }, [isInitializing, isAuthenticated, mustChangePassword, allowPasswordChangePending, navigate, setIntendedHash]);

  if (isInitializing) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background text-on-surface">
        <div className="flex flex-col items-center gap-3 p-6 rounded-md bg-surface border border-border">
          <div className="w-10 h-10 rounded bg-primary-container border border-primary/30 flex items-center justify-center text-primary animate-pulse">
            <ShieldAlert className="w-5 h-5" aria-hidden="true" />
          </div>
          <p className="font-label text-label-lg text-on-surface">Verifying AegisOps session…</p>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) return null;
  if (mustChangePassword && !allowPasswordChangePending) return null;

  return <>{children}</>;
};
