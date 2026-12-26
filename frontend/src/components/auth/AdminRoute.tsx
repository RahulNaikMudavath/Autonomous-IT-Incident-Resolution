import React from 'react';
import { useAuth } from '../../context/AuthContext';
import { UnauthorizedPage } from '../../pages/UnauthorizedPage';
import { ProtectedRoute } from './ProtectedRoute';

interface AdminRouteProps {
  children: React.ReactNode;
}

export const AdminRoute: React.FC<AdminRouteProps> = ({ children }) => {
  const { user } = useAuth();

  return (
    <ProtectedRoute>
      {user?.role === 'ADMIN' ? children : <UnauthorizedPage />}
    </ProtectedRoute>
  );
};
