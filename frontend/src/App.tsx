/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { AegisProvider, useAegis } from './context/AegisContext';
import { AgentsPage } from './pages/AgentsPage';
import { ApprovalQueuePage } from './pages/ApprovalQueuePage';
import { AuditTrailPage } from './pages/AuditTrailPage';
import { DashboardPage } from './pages/DashboardPage';
import { EvaluationPage } from './pages/EvaluationPage';
import { IncidentDetailPage } from './pages/IncidentDetailPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { KnowledgeBasePage } from './pages/KnowledgeBasePage';
import { LandingPage } from './pages/LandingPage';
import { SimulatorPage } from './pages/SimulatorPage';

const ActiveRouteView: React.FC = () => {
  const { route } = useAegis();

  switch (route) {
    case 'landing':
      return <LandingPage />;
    case 'dashboard':
      return <DashboardPage />;
    case 'incidents':
      return <IncidentsPage />;
    case 'incident-detail':
      return <IncidentDetailPage />;
    case 'approvals':
      return <ApprovalQueuePage />;
    case 'audit-trail':
      return <AuditTrailPage />;
    case 'knowledge-base':
      return <KnowledgeBasePage />;
    case 'agents':
      return <AgentsPage />;
    case 'simulator':
      return <SimulatorPage />;
    case 'evaluation':
      return <EvaluationPage />;
  }
};

export default function App() {
  return (
    <AegisProvider>
      <ActiveRouteView />
    </AegisProvider>
  );
}
