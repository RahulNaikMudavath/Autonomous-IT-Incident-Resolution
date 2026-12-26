import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  AgentInfo,
  ApprovalRequest,
  AuditEvent,
  AuditVerificationResult,
  DashboardStats,
  EvaluationData,
  ExecutionMode,
  HostTelemetry,
  Incident,
  KnowledgeDoc,
  NotificationItem,
  RoutePath,
  SandboxStatus,
  ServiceTelemetryItem,
  Severity,
  SimulatorScenario,
} from '../types/aegis';
import { apiFetch } from '../services/apiClient';
import { useAuth } from './AuthContext';

export interface ToastMessage {
  id: string;
  title: string;
  description?: string;
  tone: 'primary' | 'warning' | 'critical';
}

interface NavigationState {
  route: RoutePath;
  incidentId: string;
}

interface AegisContextValue {
  route: RoutePath;
  selectedIncidentId: string;
  navigate: (route: RoutePath, incidentId?: string) => void;
  incidents: Incident[];
  approvals: ApprovalRequest[];
  auditEvents: AuditEvent[];
  agents: AgentInfo[];
  kbDocs: KnowledgeDoc[];
  telemetry: ServiceTelemetryItem[];
  hostTelemetry: HostTelemetry | null;
  sandboxStatus: SandboxStatus | null;
  dashboardStats: DashboardStats | null;
  evaluationData: EvaluationData | null;
  isLoading: boolean;
  geminiLive: boolean;
  integrityVerified: boolean;
  executionMode: ExecutionMode;
  setExecutionMode: (mode: ExecutionMode) => Promise<boolean>;
  authFetch: (input: string, init?: RequestInit) => Promise<Response>;
  notifications: NotificationItem[];
  toasts: ToastMessage[];
  dismissToast: (id: string) => void;
  pushToast: (title: string, description?: string, tone?: 'primary' | 'warning' | 'critical') => void;
  openIncidentsCount: number;
  autoResolvedTodayCount: number;
  pendingApprovalsCount: number;
  totalAuditCount: number;
  headHash: string;
  approveApproval: (approvalId: string, note?: string) => void;
  rejectApproval: (approvalId: string, note?: string) => void;
  approveIncidentGate: (incidentId: string, note?: string) => Promise<string | null>;
  rejectIncidentGate: (incidentId: string, note?: string) => Promise<string | null>;
  requestMoreEvidence: (incidentId: string) => void;
  escalateIncident: (incidentId: string) => void;
  rollbackIncident: (incidentId: string) => void;
  injectSimulatedIncident: (params: {
    scenario: SimulatorScenario;
    severity: Severity;
    service: string;
    requireApproval: boolean;
    autoApproved?: boolean;
  }) => Incident;
  ingestIncident: (params: {
    title: string;
    service: string;
    severity: Severity;
    rawAlerts: string[];
    rawLogs: string[];
    requireHumanApproval: boolean;
    simulateValidationFailure: boolean;
  }) => Promise<{ incidentId: string; status: string } | null>;
  addKbDocument: (params: {
    category: 'Runbook' | 'Historical Ticket' | 'System Doc';
    title: string;
    summary: string;
    owner: string;
    commands?: string;
  }) => Promise<string | null>;
  refreshAll: () => Promise<void>;
  configureGeminiKey: (apiKey: string, model?: string) => Promise<boolean>;
  refreshHostMetrics: () => Promise<void>;
  triggerSandboxFault: (faultType?: string, requireApproval?: boolean) => Promise<string | null>;
  resetSandboxTarget: () => Promise<void>;
  markAllNotificationsRead: () => void;
  resetDemoData: () => void;
  refreshEvaluation: (range?: string, suite?: string) => Promise<void>;
  runEvaluationBenchmark: (range?: string, suite?: string) => Promise<void>;
  verifyAuditChain: () => Promise<AuditVerificationResult | null>;
  fetchIncidentSummary: (incidentId: string) => Promise<string | null>;
}

const AegisContext = createContext<AegisContextValue | null>(null);

function parseHash(): NavigationState {
  const fullHash = window.location.hash.replace(/^#/, '') || '/';
  const raw = fullHash.split('?')[0] || '/';
  if (raw === '/' || raw === '') return { route: 'landing', incidentId: 'INC-2041' };
  if (raw === '/login') return { route: 'login', incidentId: 'INC-2041' };
  if (raw === '/forgot-password') return { route: 'forgot-password', incidentId: 'INC-2041' };
  if (raw === '/reset-password') return { route: 'reset-password', incidentId: 'INC-2041' };
  if (raw === '/change-password') return { route: 'change-password', incidentId: 'INC-2041' };
  if (raw === '/users') return { route: 'users', incidentId: 'INC-2041' };
  if (raw === '/profile') return { route: 'profile', incidentId: 'INC-2041' };
  if (raw === '/sessions') return { route: 'sessions', incidentId: 'INC-2041' };
  if (raw === '/unauthorized') return { route: 'unauthorized', incidentId: 'INC-2041' };
  if (raw === '/dashboard') return { route: 'dashboard', incidentId: 'INC-2041' };
  if (raw === '/incidents') return { route: 'incidents', incidentId: 'INC-2041' };
  if (raw.startsWith('/incidents/')) {
    const id = raw.replace('/incidents/', '').trim() || 'INC-2041';
    return { route: 'incident-detail', incidentId: id };
  }
  if (raw === '/approvals') return { route: 'approvals', incidentId: 'INC-2041' };
  if (raw === '/audit-trail') return { route: 'audit-trail', incidentId: 'INC-2041' };
  if (raw === '/knowledge-base') return { route: 'knowledge-base', incidentId: 'INC-2041' };
  if (raw === '/agents') return { route: 'agents', incidentId: 'INC-2041' };
  if (raw === '/simulator') return { route: 'simulator', incidentId: 'INC-2041' };
  if (raw === '/evaluation') return { route: 'evaluation', incidentId: 'INC-2041' };
  return { route: 'landing', incidentId: 'INC-2041' };
}

function routeToHash(route: RoutePath, incidentId?: string): string {
  switch (route) {
    case 'landing':
      return '#/';
    case 'login':
      return '#/login';
    case 'forgot-password':
      return '#/forgot-password';
    case 'reset-password':
      return '#/reset-password';
    case 'change-password':
      return '#/change-password';
    case 'users':
      return '#/users';
    case 'profile':
      return '#/profile';
    case 'sessions':
      return '#/sessions';
    case 'unauthorized':
      return '#/unauthorized';
    case 'dashboard':
      return '#/dashboard';
    case 'incidents':
      return '#/incidents';
    case 'incident-detail':
      return `#/incidents/${incidentId || 'INC-2041'}`;
    case 'approvals':
      return '#/approvals';
    case 'audit-trail':
      return '#/audit-trail';
    case 'knowledge-base':
      return '#/knowledge-base';
    case 'agents':
      return '#/agents';
    case 'simulator':
      return '#/simulator';
    case 'evaluation':
      return '#/evaluation';
  }
}

function nowUtcTime(): string {
  const d = new Date();
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss} UTC`;
}

function nowFullUtc(): string {
  const d = new Date();
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export const AegisProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const {
    isInitializing: authInitializing,
    isAuthenticated,
    mustChangePassword,
    setForbiddenNotifier,
  } = useAuth();
  const initialNav = parseHash();
  const [route, setRoute] = useState<RoutePath>(initialNav.route);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(initialNav.incidentId);

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [agents, setAgents] = useState<AgentInfo[]>([]);
  const [kbDocs, setKbDocs] = useState<KnowledgeDoc[]>([]);
  const [telemetry, setTelemetry] = useState<ServiceTelemetryItem[]>([]);
  const [hostTelemetry, setHostTelemetry] = useState<HostTelemetry | null>(null);
  const [sandboxStatus, setSandboxStatus] = useState<SandboxStatus | null>(null);
  const [dashboardStats, setDashboardStats] = useState<DashboardStats | null>(null);
  const [evaluationData, setEvaluationData] = useState<EvaluationData | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [geminiLive, setGeminiLive] = useState<boolean>(false);
  const [integrityVerified, setIntegrityVerified] = useState<boolean>(true);
  const [executionMode, setExecutionModeState] = useState<ExecutionMode>('DEMO');
  const [backendHeadHash, setBackendHeadHash] = useState<string | null>(null);
  const [backendAuditTotal, setBackendAuditTotal] = useState<number | null>(null);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const clearOperationalState = useCallback(() => {
    setIncidents([]);
    setApprovals([]);
    setAuditEvents([]);
    setAgents([]);
    setKbDocs([]);
    setTelemetry([]);
    setHostTelemetry(null);
    setSandboxStatus(null);
    setDashboardStats(null);
    setEvaluationData(null);
    setBackendHeadHash(null);
    setBackendAuditTotal(null);
    setNotifications([]);
  }, []);

  const applyBootstrapPayload = useCallback((data: Record<string, any>) => {
    if (Array.isArray(data.incidents)) setIncidents(data.incidents);
    if (Array.isArray(data.approvals)) setApprovals(data.approvals);
    if (Array.isArray(data.auditEvents)) setAuditEvents(data.auditEvents);
    if (Array.isArray(data.agents)) setAgents(data.agents);
    if (Array.isArray(data.kbDocs)) setKbDocs(data.kbDocs);
    if (Array.isArray(data.telemetry)) setTelemetry(data.telemetry);
    if (data.hostTelemetry) setHostTelemetry(data.hostTelemetry);
    if (data.sandboxStatus) setSandboxStatus(data.sandboxStatus);
    if (Array.isArray(data.notifications)) setNotifications(data.notifications);
    if (data.dashboardStats) setDashboardStats(data.dashboardStats);
    if (data.evaluation) setEvaluationData(data.evaluation);
    if (data.integrity?.head_sha256_short) setBackendHeadHash(data.integrity.head_sha256_short);
    if (typeof data.integrity?.verified === 'boolean') setIntegrityVerified(data.integrity.verified);
    if (typeof data.integrity?.total_events === 'number') setBackendAuditTotal(data.integrity.total_events);
    if (typeof data.gemini_live === 'boolean') setGeminiLive(data.gemini_live);
    if (
      data.execution_mode === 'DEMO' ||
      data.execution_mode === 'SANDBOX' ||
      data.execution_mode === 'LIVE'
    ) {
      setExecutionModeState(data.execution_mode);
    }
  }, []);

  const syncFromBackend = useCallback(async () => {
    if (authInitializing || !isAuthenticated || mustChangePassword) {
      setIsLoading(false);
      return;
    }
    try {
      const res = await apiFetch('/api/bootstrap');
      if (!res.ok) return;
      const data = await res.json();
      applyBootstrapPayload(data);
    } catch {
      // Backend temporarily unreachable
    } finally {
      setIsLoading(false);
    }
  }, [applyBootstrapPayload, authInitializing, isAuthenticated, mustChangePassword]);

  useEffect(() => {
    if (authInitializing) return;
    if (!isAuthenticated) {
      clearOperationalState();
      setIsLoading(false);
      return;
    }
    if (!mustChangePassword) {
      setIsLoading(true);
      void syncFromBackend();
    } else {
      setIsLoading(false);
    }
  }, [authInitializing, isAuthenticated, mustChangePassword, clearOperationalState, syncFromBackend]);

  useEffect(() => {
    const onHashChange = () => {
      const next = parseHash();
      setRoute(next.route);
      setSelectedIncidentId(next.incidentId);
      window.scrollTo({ top: 0 });
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const navigate = useCallback((nextRoute: RoutePath, incidentId?: string) => {
    const targetId = incidentId || 'INC-2041';
    const nextHash = routeToHash(nextRoute, targetId);
    if (window.location.hash !== nextHash) {
      window.location.hash = nextHash;
    }
    setRoute(nextRoute);
    if (incidentId) {
      setSelectedIncidentId(incidentId);
    }
    window.scrollTo({ top: 0 });
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback(
    (title: string, description?: string, tone: 'primary' | 'warning' | 'critical' = 'primary') => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [...prev, { id, title, description, tone }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4500);
    },
    []
  );

  const authFetch = useCallback(
    async (input: string, init: RequestInit = {}): Promise<Response> => {
      return apiFetch(input, { ...init, retryOn401: false });
    },
    []
  );

  useEffect(() => {
    setForbiddenNotifier((detail) => {
      pushToast('Permission denied', detail, 'critical');
    });
    return () => setForbiddenNotifier(null);
  }, [pushToast, setForbiddenNotifier]);

  const setExecutionMode = useCallback(
    async (mode: ExecutionMode): Promise<boolean> => {
      try {
        const res = await authFetch('/api/system/execution-mode', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ execution_mode: mode }),
        });
        if (!res.ok) return false;
        const data = await res.json();
        if (data.execution_mode) {
          setExecutionModeState(data.execution_mode as ExecutionMode);
        }
        pushToast('Execution mode updated', `Active environment mode: ${data.execution_mode || mode}.`, 'primary');
        await syncFromBackend();
        return true;
      } catch {
        pushToast('Mode switch failed', 'Could not update execution mode.', 'critical');
        return false;
      }
    },
    [authFetch, pushToast, syncFromBackend]
  );

  const appendAudit = useCallback((event: Omit<AuditEvent, 'id' | 'timestamp' | 'dateBucket'>) => {
    setAuditEvents((prev) => {
      const nextNum = 98403 + prev.length;
      const newEvent: AuditEvent = {
        ...event,
        id: `evt_${nextNum}`,
        timestamp: nowUtcTime(),
        dateBucket: '24h',
      };
      return [newEvent, ...prev];
    });
  }, []);

  const approveIncidentGate = useCallback(
    async (incidentId: string, note = ''): Promise<string | null> => {
      try {
        const res = await authFetch(`/api/incidents/${encodeURIComponent(incidentId)}/decide`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'approve', note }),
        });
        if (!res.ok) {
          if (res.status !== 401 && res.status !== 403) {
            let detail = 'Approval failed.';
            try {
              const err = await res.json();
              if (err?.detail) detail = String(err.detail);
            } catch {
              // ignore parse error
            }
            pushToast(`Approval error (${incidentId})`, detail, 'critical');
          }
          await syncFromBackend();
          return null;
        }
        const data = await res.json();
        const incStatus = (data.incident_status as string) || 'Resolved';
        if (incStatus === 'Resolved') {
          pushToast(
            `Resolved ${incidentId}`,
            `Approved remediation executed and health probes passed${data.ttr_display ? ` (${data.ttr_display})` : ''}.`,
            'primary'
          );
        } else if (incStatus === 'Rolled Back') {
          pushToast(
            `Rolled back ${incidentId}`,
            'Execution or validation failed; automatic rollback restored baseline.',
            'critical'
          );
        } else {
          pushToast(
            `${incidentId}: ${incStatus}`,
            'Remediation did not pass validation and was escalated safely.',
            'critical'
          );
        }
        await syncFromBackend();
        return incStatus;
      } catch {
        pushToast(`Approval error (${incidentId})`, 'Could not reach approval endpoint.', 'critical');
        return null;
      }
    },
    [authFetch, pushToast, syncFromBackend]
  );

  const rejectIncidentGate = useCallback(
    async (incidentId: string, note = ''): Promise<string | null> => {
      try {
        const res = await authFetch(`/api/incidents/${encodeURIComponent(incidentId)}/decide`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'reject', note }),
        });
        if (!res.ok) {
          await syncFromBackend();
          return null;
        }
        const data = await res.json();
        pushToast(`Rejected ${incidentId}`, 'Execution blocked and incident escalated to on-call SRE.', 'critical');
        await syncFromBackend();
        return (data.incident_status as string) || 'Escalated';
      } catch {
        pushToast(`Reject error (${incidentId})`, 'Could not reach approval endpoint.', 'critical');
        return null;
      }
    },
    [authFetch, pushToast, syncFromBackend]
  );

  const approveApproval = useCallback(
    (approvalId: string, note?: string) => {
      const found = approvals.find((a) => a.id === approvalId);
      if (!found) return;
      void approveIncidentGate(found.incidentId, note);
    },
    [approvals, approveIncidentGate]
  );

  const rejectApproval = useCallback(
    (approvalId: string, note?: string) => {
      const found = approvals.find((a) => a.id === approvalId);
      if (!found) return;
      void rejectIncidentGate(found.incidentId, note);
    },
    [approvals, rejectIncidentGate]
  );

  const requestMoreEvidence = useCallback(
    (incidentId: string) => {
      void authFetch(`/api/incidents/${encodeURIComponent(incidentId)}/decide`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'request_evidence' }),
      })
        .then(async (res) => {
          if (!res.ok) return;
          pushToast('Supplemental evidence collected', `Added fresh diagnostic trace to ${incidentId} timeline.`, 'primary');
          await syncFromBackend();
        })
        .catch(() => { });
    },
    [authFetch, pushToast, syncFromBackend]
  );

  const escalateIncident = useCallback(
    (incidentId: string) => {
      void authFetch(`/api/incidents/${encodeURIComponent(incidentId)}/escalate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      })
        .then(async (res) => {
          if (!res.ok) return;
          pushToast(`Escalated ${incidentId}`, 'Incident handed off to sre-primary.', 'warning');
          await syncFromBackend();
        })
        .catch(() => { });
    },
    [authFetch, pushToast, syncFromBackend]
  );

  const rollbackIncident = useCallback(
    (incidentId: string) => {
      void authFetch(`/api/incidents/${encodeURIComponent(incidentId)}/rollback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      })
        .then(async (res) => {
          if (!res.ok) return;
          const data = await res.json();
          if (data.status === 'Escalated') {
            pushToast(`Escalated ${incidentId}`, 'No verified rollback procedure existed; escalated safely.', 'critical');
          } else {
            pushToast(`Rolled back ${incidentId}`, 'Verified rollback restored prior baseline.', 'warning');
          }
          await syncFromBackend();
        })
        .catch(() => { });
    },
    [authFetch, pushToast, syncFromBackend]
  );

  const injectSimulatedIncident = useCallback(
    ({
      scenario,
      severity,
      service,
      requireApproval,
      autoApproved = false,
    }: {
      scenario: SimulatorScenario;
      severity: Severity;
      service: string;
      requireApproval: boolean;
      autoApproved?: boolean;
    }): Incident => {
      const maxNum = incidents.reduce((acc, inc) => {
        const parsed = parseInt(inc.id.replace(/\D/g, ''), 10);
        return Number.isNaN(parsed) ? acc : Math.max(acc, parsed);
      }, 2041);
      const newId = `INC-${maxNum + 1}`;
      const ts = nowUtcTime();
      const shortUtc = ts.slice(0, 5) + ' UTC';
      const isAwaiting = requireApproval && !autoApproved;

      const newIncident: Incident = {
        id: newId,
        title: `${scenario.name} on ${service}`,
        service,
        serviceDetail: `${service} (Simulated Cluster Node)`,
        severity,
        status: isAwaiting ? 'Awaiting Approval' : 'Investigating',
        assignedAgent: isAwaiting ? 'Remediation Planner' : 'Validation & Reporting',
        assignedAgentId: isAwaiting ? 'planner' : 'validation',
        agentShortId: isAwaiting ? 'planner-01' : 'validator-01',
        ttr: '—',
        openedRelative: 'just now',
        openedUtc: shortUtc,
        openedTimestamp: nowFullUtc(),
        needsApproval: isAwaiting,
        dateBucket: '24h',
        pipeline: [
          { id: 'orchestrator', label: 'Orchestrator', status: 'Completed' },
          { id: 'triage', label: 'Triage', status: 'Completed' },
          { id: 'investigation', label: 'Investigation', status: 'Completed' },
          {
            id: 'planner',
            label: 'Remediation Planner',
            status: isAwaiting ? 'Awaiting Approval' : 'Completed',
          },
          { id: 'executor', label: 'Executor', status: isAwaiting ? 'Pending' : 'Completed' },
          { id: 'validation', label: 'Validation', status: isAwaiting ? 'Pending' : 'Completed' },
        ],
        timeline: [
          {
            id: `tl-sim-1-${newId}`,
            agent: 'Triage Agent',
            timestamp: ts,
            summary: `Grouped correlated ${scenario.name.toLowerCase()} alerts on ${service} into ${newId}.`,
            toolName: 'correlate_alerts',
            toolCall: `correlate_alerts(service="${service}", scenario="${scenario.id}")\n→ severity=${severity}, incident=${newId}`,
            status: 'ok',
          },
          {
            id: `tl-sim-2-${newId}`,
            agent: 'Investigation Agent',
            timestamp: ts,
            summary: `Matched root cause "${scenario.rootCause}" (${scenario.confidence}% confidence).`,
            toolName: 'search_knowledge_base',
            toolCall: `search_knowledge_base(service="${service}", symptom="${scenario.name}")\n→ confidence=${scenario.confidence}%`,
            status: 'ok',
          },
          {
            id: `tl-sim-3-${newId}`,
            agent: 'Remediation Planner',
            timestamp: ts,
            summary: isAwaiting
              ? `Paused execution at approval gate: ${scenario.approvalActionLabel}.`
              : `Auto-executed policy-approved plan: ${scenario.approvalActionLabel}.`,
            toolName: isAwaiting ? 'request_human_approval' : 'execute_remediation_step',
            toolCall: isAwaiting
              ? `request_human_approval(incident="${newId}", action="${scenario.approvalActionLabel}")`
              : `execute_remediation_step(incident="${newId}", status="PASS")`,
            status: isAwaiting ? 'warning' : 'ok',
          },
        ],
        logs: [
          {
            timestamp: ts.replace(' UTC', ''),
            source: service,
            level: 'ERROR',
            message: `Simulated fault injected: ${scenario.description} (${scenario.peakLabel})`,
          },
          {
            timestamp: ts.replace(' UTC', ''),
            source: 'investigation-02',
            level: 'INFO',
            message: `Root cause identified: ${scenario.rootCause} (${scenario.confidence}% confidence)`,
          },
        ],
        metrics: [
          {
            label: scenario.metricTitle,
            value: isAwaiting ? scenario.peakLabel.replace('Peak ', '') : scenario.postFixLabel.replace('Post-fix ', ''),
            sublabel: isAwaiting ? 'Threshold breached' : `Recovered from ${scenario.peakLabel}`,
            tone: isAwaiting ? 'critical' : 'primary',
          },
          {
            label: 'RCA Confidence',
            value: `${scenario.confidence}%`,
            sublabel: scenario.rootCause,
            tone: 'primary',
          },
          {
            label: 'Target Service',
            value: service,
            sublabel: 'us-east-prod',
            tone: 'normal',
          },
        ],
        relatedTickets: [
          { id: 'INC-2041', title: 'Disk usage at 94% on prod-db-02', status: 'Awaiting Approval' },
        ],
        runbookExcerpt: {
          id: 'RB-104',
          title: `Automated Playbook • ${scenario.name}`,
          matchRate: `${scenario.confidence}% historical match`,
          summary: `Standardized remediation for ${scenario.name} on ${service}: ${scenario.approvalActionLabel}.`,
        },
        hypotheses: [
          { label: `1. ${scenario.rootCause}`, confidence: scenario.confidence, tone: 'primary' },
          { label: '2. Downstream dependency saturation', confidence: 100 - scenario.confidence, tone: 'warning' },
        ],
        remediationPlan: [
          {
            stepNumber: 1,
            title: `1. Capture diagnostic snapshot on ${service}`,
            risk: 'Low',
            tool: 'tool: fs_snapshot_readonly',
            policyNote: 'Auto-approved by policy',
            rollback: 'Rollback: Read-only snapshot; no state mutation.',
            executed: true,
          },
          {
            stepNumber: 2,
            title: `2. ${scenario.approvalActionLabel}`,
            risk: 'High',
            tool: 'tool: policy_gated_exec',
            policyNote: isAwaiting ? 'Needs human approval' : 'Executed in Simulation Lab',
            rollback: `Rollback: Restore pre-remediation state on ${service}.`,
            requiresApproval: true,
            executed: !isAwaiting,
          },
        ],
        approvalGate: isAwaiting
          ? {
            stepNumber: 2,
            title: `${scenario.approvalActionLabel}`,
            risk: 'High',
            description: `Simulated high-risk remediation on ${service}. Rollback snapshot verified.`,
          }
          : undefined,
        validation: {
          verified: !isAwaiting,
          note: isAwaiting
            ? 'Health checks will run automatically after operator sign-off.'
            : `Verified ${scenario.metricTitle} recovered (${scenario.peakLabel} → ${scenario.postFixLabel}).`,
          pairs: [
            {
              label: scenario.metricTitle,
              before: scenario.peakLabel.replace('Peak ', ''),
              beforeTone: 'critical',
              after: scenario.postFixLabel.replace('Post-fix ', ''),
            },
          ],
        },
      };

      setIncidents((prev) => [newIncident, ...prev]);

      if (isAwaiting) {
        const newApproval: ApprovalRequest = {
          id: `APR-${Date.now().toString().slice(-4)}`,
          incidentId: newId,
          risk: 'High',
          agentId: 'planner-01',
          requestedAgo: 'Requested just now',
          title: `${scenario.approvalActionLabel}`,
          summary: `${scenario.description} on ${service}. Root cause matched: ${scenario.rootCause} (${scenario.confidence}% confidence).`,
          expectedImpact: `${scenario.metricTitle}: ${scenario.peakLabel} → ${scenario.postFixLabel}`,
          rollbackPlan: `Restore pre-change snapshot on ${service}`,
        };
        setApprovals((prev) => [newApproval, ...prev]);
        setNotifications((prev) => [
          {
            id: `notif-${Date.now()}`,
            title: `Simulated gate awaiting approval on ${service}`,
            incidentId: newId,
            time: 'just now',
            tone: 'warning',
            read: false,
          },
          ...prev,
        ]);
      }

      appendAudit({
        incidentId: newId,
        agent: isAwaiting ? 'Planner' : 'Validation',
        agentKey: isAwaiting ? 'planner' : 'validation',
        eventType: isAwaiting ? 'Approval' : 'Outcome',
        risk: 'High',
        details: isAwaiting
          ? `Simulated ${scenario.name} on ${service}; paused for human approval`
          : `Simulated ${scenario.name} on ${service}; resolved autonomously`,
        actor: 'simulator-lab',
        result: isAwaiting ? 'Blocked' : 'Success',
        payload: {
          incident: newId,
          scenario: scenario.id,
          service,
          severity,
          require_human_approval: requireApproval,
        },
      });

      void authFetch('/api/simulator/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scenario_key: scenario.id,
          target_service: service,
          severity,
          require_human_approval: requireApproval,
          incident_id: newId,
        }),
      })
        .then(() => syncFromBackend())
        .catch(() => { });

      return newIncident;
    },
    [appendAudit, authFetch, incidents, syncFromBackend]
  );

  const markAllNotificationsRead = useCallback(() => {
    void authFetch('/api/notifications/read-all', { method: 'POST' })
      .then((res) => {
        if (res.ok) {
          setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
        }
      })
      .catch(() => { });
  }, [authFetch]);

  const resetDemoData = useCallback(() => {
    void authFetch('/api/reset', { method: 'POST' })
      .then(async (res) => {
        if (!res.ok) return;
        const data = await res.json();
        applyBootstrapPayload(data);
        pushToast('Demo environment reset', 'Restored initial simulated production state.', 'primary');
      })
      .catch(() => { });
  }, [applyBootstrapPayload, authFetch, pushToast]);

  const refreshEvaluation = useCallback(async (range = '7d', suite = 'all') => {
    try {
      const params = new URLSearchParams({ range, suite });
      const res = await apiFetch(`/api/evaluation?${params.toString()}`);
      if (!res.ok) return;
      const data = (await res.json()) as EvaluationData;
      setEvaluationData(data);
    } catch {
      // Ignore transient network errors
    }
  }, []);

  const runEvaluationBenchmark = useCallback(
    async (range = '7d', suite = 'all') => {
      try {
        const params = new URLSearchParams({ range, suite });
        const res = await authFetch(`/api/evaluation/run?${params.toString()}`, { method: 'POST' });
        if (!res.ok) return;
        const data = (await res.json()) as EvaluationData;
        setEvaluationData(data);
        pushToast('Evaluation suite completed', `Evaluated ${data.scenarios.length} benchmark scenarios.`, 'primary');
      } catch {
        pushToast('Evaluation failed', 'Could not reach evaluation endpoint.', 'critical');
      }
    },
    [authFetch, pushToast]
  );

  const verifyAuditChain = useCallback(async (): Promise<AuditVerificationResult | null> => {
    try {
      const res = await apiFetch('/api/audit/verify');
      if (!res.ok) return null;
      const result = (await res.json()) as AuditVerificationResult;
      setIntegrityVerified(result.verified);
      setBackendHeadHash(result.head_sha256_short);
      setBackendAuditTotal(result.total_events);
      pushToast(
        result.verified ? 'Hash chain verified' : 'Hash chain integrity alert',
        `${result.total_events} audit events • head ${result.head_sha256_short}`,
        result.verified ? 'primary' : 'critical'
      );
      return result;
    } catch {
      return null;
    }
  }, [pushToast]);

  const fetchIncidentSummary = useCallback(async (incidentId: string): Promise<string | null> => {
    try {
      const res = await apiFetch(`/api/incidents/${encodeURIComponent(incidentId)}/summary`);
      if (!res.ok) return null;
      const data = (await res.json()) as { summary?: string };
      return data.summary || null;
    } catch {
      return null;
    }
  }, []);

  const ingestIncident = useCallback(
    async (params: {
      title: string;
      service: string;
      severity: Severity;
      rawAlerts: string[];
      rawLogs: string[];
      requireHumanApproval: boolean;
      simulateValidationFailure: boolean;
    }): Promise<{ incidentId: string; status: string } | null> => {
      try {
        const res = await authFetch('/api/incidents/ingest', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            title: params.title,
            service: params.service,
            severity: params.severity,
            raw_alerts: params.rawAlerts,
            raw_logs: params.rawLogs,
            require_human_approval: params.requireHumanApproval,
            simulate_validation_failure: params.simulateValidationFailure,
          }),
        });
        if (!res.ok) return null;
        const data = await res.json();
        await syncFromBackend();
        const incId = data.incident?.incident_id;
        const status = data.incident?.status;
        if (incId) {
          pushToast(
            `Ingested ${incId}`,
            `Status: ${status} • Root cause: ${data.incident?.root_cause ?? 'Analyzed'}`,
            status === 'Rolled Back' ? 'critical' : status === 'Awaiting Approval' ? 'warning' : 'primary'
          );
          return { incidentId: incId, status };
        }
        return null;
      } catch {
        pushToast('Ingestion failed', 'Could not reach /api/incidents/ingest.', 'critical');
        return null;
      }
    },
    [authFetch, pushToast, syncFromBackend]
  );

  const addKbDocument = useCallback(
    async (params: {
      category: 'Runbook' | 'Historical Ticket' | 'System Doc';
      title: string;
      summary: string;
      owner: string;
      commands?: string;
    }): Promise<string | null> => {
      try {
        const steps = params.commands?.trim()
          ? [{ order: 1, title: '1. Execute documented verification & command', risk: 'Low', commands: params.commands.trim() }]
          : [];
        const res = await authFetch('/api/kb', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            category: params.category,
            title: params.title,
            summary: params.summary,
            owner: params.owner || 'sre-core',
            steps,
          }),
        });
        if (!res.ok) return null;
        const data = await res.json();
        await syncFromBackend();
        const docId = data.document?.doc_id ?? null;
        pushToast('KB document indexed', `${docId || 'New doc'} added to live RAG index.`, 'primary');
        return docId;
      } catch {
        pushToast('KB save failed', 'Could not save document to /api/kb.', 'critical');
        return null;
      }
    },
    [authFetch, pushToast, syncFromBackend]
  );

  const configureGeminiKey = useCallback(
    async (apiKey: string, model?: string): Promise<boolean> => {
      try {
        const res = await authFetch('/api/system/gemini-key', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ api_key: apiKey, model: model || null }),
        });
        if (!res.ok) return false;
        const data = await res.json();
        setGeminiLive(Boolean(data.gemini_live));
        pushToast(
          data.gemini_live ? 'Gemini Live Connected' : 'Deterministic Fallback Active',
          `Model: ${data.gemini_model || 'gemini-3.5-flash-lite'}`,
          data.gemini_live ? 'primary' : 'warning'
        );
        await syncFromBackend();
        return Boolean(data.gemini_live);
      } catch {
        pushToast('Gemini config failed', 'Could not update runtime configuration.', 'critical');
        return false;
      }
    },
    [authFetch, pushToast, syncFromBackend]
  );

  const refreshHostMetrics = useCallback(async () => {
    try {
      const res = await apiFetch('/api/host/metrics');
      if (!res.ok) return;
      const data = (await res.json()) as HostTelemetry;
      setHostTelemetry(data);
    } catch {
      // Ignore transient network errors
    }
  }, []);

  const triggerSandboxFault = useCallback(
    async (faultType = 'disk-full', requireApproval = true): Promise<string | null> => {
      try {
        const res = await authFetch('/api/sandbox/fault', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            fault_type: faultType,
            dispatch_incident: true,
            require_human_approval: requireApproval,
          }),
        });
        if (!res.ok) return null;
        const data = await res.json();
        if (data.sandbox) setSandboxStatus(data.sandbox);
        await syncFromBackend();
        const incId = data.incident?.incident_id ?? null;
        pushToast(
          incId ? `Sandbox fault -> ${incId}` : 'Sandbox fault injected',
          `Created real rotated logs in sandbox_target/ (${data.sandbox?.archive_files ?? 12} files).`,
          'warning'
        );
        return incId;
      } catch {
        pushToast('Sandbox error', 'Could not trigger sandbox fault.', 'critical');
        return null;
      }
    },
    [authFetch, pushToast, syncFromBackend]
  );

  const resetSandboxTarget = useCallback(async () => {
    try {
      const res = await authFetch('/api/sandbox/reset', { method: 'POST' });
      if (!res.ok) return;
      const data = await res.json();
      if (data.sandbox) setSandboxStatus(data.sandbox);
      pushToast('Sandbox reset', 'Cleared sandbox log archives and restored baseline.', 'primary');
    } catch {
      // ignore
    }
  }, [authFetch, pushToast]);

  const openIncidentsCount = useMemo(
    () =>
      incidents.filter((i) => i.status !== 'Resolved' && i.status !== 'Rolled Back').length,
    [incidents]
  );

  const autoResolvedTodayCount = useMemo(
    () => incidents.filter((i) => i.status === 'Resolved').length,
    [incidents]
  );
  const pendingApprovalsCount = approvals.length;
  const totalAuditCount = useMemo(
    () => (backendAuditTotal !== null ? backendAuditTotal : auditEvents.length),
    [auditEvents.length, backendAuditTotal]
  );
  const headHash = useMemo(() => backendHeadHash || '0000…0000', [backendHeadHash]);

  const value: AegisContextValue = {
    route,
    selectedIncidentId,
    navigate,
    incidents,
    approvals,
    auditEvents,
    agents,
    kbDocs,
    telemetry,
    hostTelemetry,
    sandboxStatus,
    dashboardStats,
    evaluationData,
    isLoading,
    geminiLive,
    integrityVerified,
    executionMode,
    setExecutionMode,
    authFetch,
    notifications,
    toasts,
    dismissToast,
    pushToast,
    openIncidentsCount,
    autoResolvedTodayCount,
    pendingApprovalsCount,
    totalAuditCount,
    headHash,
    approveApproval,
    rejectApproval,
    approveIncidentGate,
    rejectIncidentGate,
    requestMoreEvidence,
    escalateIncident,
    rollbackIncident,
    injectSimulatedIncident,
    markAllNotificationsRead,
    resetDemoData,
    refreshEvaluation,
    runEvaluationBenchmark,
    verifyAuditChain,
    fetchIncidentSummary,
    ingestIncident,
    addKbDocument,
    refreshAll: syncFromBackend,
    configureGeminiKey,
    refreshHostMetrics,
    triggerSandboxFault,
    resetSandboxTarget,
  };

  return <AegisContext.Provider value={value}>{children}</AegisContext.Provider>;
};

export function useAegis(): AegisContextValue {
  const ctx = useContext(AegisContext);
  if (!ctx) throw new Error('useAegis must be used inside AegisProvider');
  return ctx;
}
