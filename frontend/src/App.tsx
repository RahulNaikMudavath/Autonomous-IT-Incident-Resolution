/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { ProtectedRoute } from './components/auth/ProtectedRoute';
import { SessionExpiredDialog } from './components/auth/SessionExpiredDialog';
import { AegisProvider, useAegis } from './context/AegisContext';
import { AuthProvider } from './context/AuthContext';
import { AgentsPage } from './pages/AgentsPage';
import { ApprovalQueuePage } from './pages/ApprovalQueuePage';
import { AuditTrailPage } from './pages/AuditTrailPage';
import { ChangePasswordPage } from './pages/ChangePasswordPage';
import { DashboardPage } from './pages/DashboardPage';
import { EvaluationPage } from './pages/EvaluationPage';
import { ForgotPasswordPage } from './pages/ForgotPasswordPage';
import { IncidentDetailPage } from './pages/IncidentDetailPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { KnowledgeBasePage } from './pages/KnowledgeBasePage';
import { LandingPage } from './pages/LandingPage';
import { LoginPage } from './pages/LoginPage';
import { ProfilePage } from './pages/ProfilePage';
import { ResetPasswordPage } from './pages/ResetPasswordPage';
import { SessionsPage } from './pages/SessionsPage';
import { SimulatorPage } from './pages/SimulatorPage';
import { UnauthorizedPage } from './pages/UnauthorizedPage';
import { UserManagementPage } from './pages/UserManagementPage';

const ActiveRouteView: React.FC = () => {
  const { route } = useAegis();

  switch (route) {
    case 'landing':
      return <LandingPage />;
    case 'login':
      return <LoginPage />;
    case 'forgot-password':
      return <ForgotPasswordPage />;
    case 'reset-password':
      return <ResetPasswordPage />;
    case 'change-password':
      return <ChangePasswordPage />;
    case 'users':
      return <UserManagementPage />;
    case 'profile':
      return <ProfilePage />;
    case 'sessions':
      return <SessionsPage />;
    case 'unauthorized':
      return (
        <ProtectedRoute>
          <UnauthorizedPage />
        </ProtectedRoute>
      );
    case 'dashboard':
      return (
        <ProtectedRoute>
          <DashboardPage />
        </ProtectedRoute>
      );
    case 'incidents':
      return (
        <ProtectedRoute>
          <IncidentsPage />
        </ProtectedRoute>
      );
    case 'incident-detail':
      return (
        <ProtectedRoute>
          <IncidentDetailPage />
        </ProtectedRoute>
      );
    case 'approvals':
      return (
        <ProtectedRoute>
          <ApprovalQueuePage />
        </ProtectedRoute>
      );
    case 'audit-trail':
      return (
        <ProtectedRoute>
          <AuditTrailPage />
        </ProtectedRoute>
      );
    case 'knowledge-base':
      return (
        <ProtectedRoute>
          <KnowledgeBasePage />
        </ProtectedRoute>
      );
    case 'agents':
      return (
        <ProtectedRoute>
          <AgentsPage />
        </ProtectedRoute>
      );
    case 'simulator':
      return (
        <ProtectedRoute>
          <SimulatorPage />
        </ProtectedRoute>
      );
    case 'evaluation':
      return (
        <ProtectedRoute>
          <EvaluationPage />
        </ProtectedRoute>
      );
  }
};

export default function App() {
  return (
    <AuthProvider>
      <AegisProvider>
        <ActiveRouteView />
        <SessionExpiredDialog />
      </AegisProvider>
    </AuthProvider>
  );
}
