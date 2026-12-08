import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  INITIAL_AGENTS,
  INITIAL_APPROVALS,
  INITIAL_AUDIT_EVENTS,
  INITIAL_INCIDENTS,
  INITIAL_NOTIFICATIONS,
  KNOWLEDGE_DOCS,
} from '../data/mockData';
import {
  AgentInfo,
  ApprovalRequest,
  AuditEvent,
  Incident,
  KnowledgeDoc,
  NotificationItem,
  RoutePath,
  Severity,
  SimulatorScenario,
} from '../types/aegis';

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
  geminiLive: boolean;
  notifications: NotificationItem[];
  toasts: ToastMessage[];
  dismissToast: (id: string) => void;
  pushToast: (title: string, description?: string, tone?: 'primary' | 'warning' | 'critical') => void;
  openIncidentsCount: number;
  autoResolvedTodayCount: number;
  pendingApprovalsCount: number;
  totalAuditCount: number;
  headHash: string;
  approveApproval: (approvalId: string) => void;
  rejectApproval: (approvalId: string) => void;
  approveIncidentGate: (incidentId: string) => void;
  rejectIncidentGate: (incidentId: string) => void;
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
  markAllNotificationsRead: () => void;
  resetDemoData: () => void;
}

const AegisContext = createContext<AegisContextValue | null>(null);

function parseHash(): NavigationState {
  const raw = window.location.hash.replace(/^#/, '') || '/';
  if (raw === '/' || raw === '') return { route: 'landing', incidentId: 'INC-2041' };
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

function shortHashFromCount(count: number): string {
  const hex = ((count * 2654435761) >>> 0).toString(16).padStart(8, '0');
  return `${hex.slice(0, 4)}…${hex.slice(4, 8)}`;
}

export const AegisProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const initialNav = parseHash();
  const [route, setRoute] = useState<RoutePath>(initialNav.route);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(initialNav.incidentId);

  const [incidents, setIncidents] = useState<Incident[]>(INITIAL_INCIDENTS);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>(INITIAL_APPROVALS);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>(INITIAL_AUDIT_EVENTS);
  const [agents, setAgents] = useState<AgentInfo[]>(INITIAL_AGENTS);
  const [kbDocs, setKbDocs] = useState<KnowledgeDoc[]>(KNOWLEDGE_DOCS);
  const [geminiLive, setGeminiLive] = useState<boolean>(false);
  const [backendHeadHash, setBackendHeadHash] = useState<string | null>(null);
  const [backendAuditTotal, setBackendAuditTotal] = useState<number | null>(null);
  const [notifications, setNotifications] = useState<NotificationItem[]>(INITIAL_NOTIFICATIONS);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [autoResolvedOffset, setAutoResolvedOffset] = useState(0);

  const syncFromBackend = useCallback(async () => {
    try {
      const res = await fetch('/api/bootstrap');
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data.incidents) && data.incidents.length > 0) setIncidents(data.incidents);
      if (Array.isArray(data.approvals)) setApprovals(data.approvals);
      if (Array.isArray(data.auditEvents)) setAuditEvents(data.auditEvents);
      if (Array.isArray(data.agents) && data.agents.length > 0) setAgents(data.agents);
      if (Array.isArray(data.kbDocs) && data.kbDocs.length > 0) setKbDocs(data.kbDocs);
      if (data.integrity?.head_sha256_short) setBackendHeadHash(data.integrity.head_sha256_short);
      if (typeof data.integrity?.total_events === 'number') setBackendAuditTotal(data.integrity.total_events);
      if (typeof data.gemini_live === 'boolean') setGeminiLive(data.gemini_live);
    } catch {
      // Fallback to local state if backend is not reachable
    }
  }, []);

  useEffect(() => {
    void syncFromBackend();
  }, [syncFromBackend]);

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

  const appendAudit = useCallback((event: Omit<AuditEvent, 'id' | 'timestamp' | 'dateBucket'>) => {
    setAuditEvents((prev) => {
      const nextNum = 98413 + prev.length - INITIAL_AUDIT_EVENTS.length;
      const newEvent: AuditEvent = {
        ...event,
        id: `evt_${nextNum}`,
        timestamp: nowUtcTime(),
        dateBucket: '24h',
      };
      return [newEvent, ...prev];
    });
  }, []);

  const markIncidentResolved = useCallback(
    (incidentId: string, actor = 'Alex Kim', viaApproval = true) => {
      const ts = nowUtcTime();
      setIncidents((prev) =>
        prev.map((inc) => {
          if (inc.id !== incidentId) return inc;
          return {
            ...inc,
            status: 'Resolved',
            needsApproval: false,
            assignedAgent: 'Validation & Reporting',
            assignedAgentId: 'validation',
            agentShortId: 'validator-01',
            ttr: inc.ttr === '—' ? '4m 12s' : inc.ttr,
            pipeline: inc.pipeline.map((step) => ({ ...step, status: 'Completed' })),
            remediationPlan: inc.remediationPlan.map((step) => ({
              ...step,
              executed: true,
              policyNote: step.requiresApproval ? `Approved by ${actor}` : step.policyNote,
            })),
            timeline: [
              ...inc.timeline,
              {
                id: `tl-exec-${Date.now()}`,
                agent: 'Executor Agent',
                timestamp: ts,
                summary: viaApproval
                  ? `Operator ${actor} approved gated remediation step; Executor applied change cleanly.`
                  : 'Executor applied automated remediation step under policy.',
                toolName: 'execute_remediation_step',
                toolCall: `execute_remediation_step(incident="${inc.id}", approved_by="${actor}")\n→ exit_code=0; rollback checkpoint retained`,
                status: 'ok',
              },
              {
                id: `tl-val-${Date.now() + 1}`,
                agent: 'Validation & Reporting',
                timestamp: ts,
                summary: 'Post-execution SLO health probes passed; incident marked Resolved.',
                toolName: 'slo_verify',
                toolCall: `slo_verify(incident="${inc.id}", service="${inc.service}")\n→ all health checks nominal (PASS)`,
                status: 'ok',
              },
            ],
            validation: {
              ...inc.validation,
              verified: true,
              note: 'All post-execution health probes passed for 5 consecutive minutes.',
            },
          };
        })
      );

      setAgents((prev) =>
        prev.map((ag) => {
          if (ag.id === 'executor' || ag.id === 'validation') {
            return {
              ...ag,
              status: 'Healthy',
              tasks: ag.tasks + 1,
              logs: [
                {
                  time: ts.replace(' UTC', ''),
                  level: 'INFO',
                  text:
                    ag.id === 'executor'
                      ? `Executed approved remediation for ${incidentId}`
                      : `Verified SLO recovery on ${incidentId}`,
                },
                ...ag.logs,
              ],
            };
          }
          return ag;
        })
      );

      setNotifications((prev) =>
        prev.map((n) => (n.incidentId === incidentId ? { ...n, read: true } : n))
      );

      setAutoResolvedOffset((n) => n + 1);
    },
    []
  );

  const approveIncidentGate = useCallback(
    (incidentId: string) => {
      const targetApproval = approvals.find((a) => a.incidentId === incidentId);
      setApprovals((prev) => prev.filter((a) => a.incidentId !== incidentId));
      markIncidentResolved(incidentId, 'Alex Kim', true);
      appendAudit({
        incidentId,
        agent: 'Executor',
        agentKey: 'executor',
        eventType: 'Approval',
        risk: targetApproval?.risk || 'High',
        details: `Operator Alex Kim approved remediation for ${incidentId}`,
        actor: 'Alex Kim',
        result: 'Success',
        payload: {
          incident: incidentId,
          approved_by: 'Alex Kim',
          policy: 'v2.4-strict',
          execution: 'COMPLETED',
        },
      });
      pushToast(`Approved ${incidentId}`, 'Executor completed the gated step and verified SLO recovery.', 'primary');
      void fetch(`/api/incidents/${encodeURIComponent(incidentId)}/decide`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'approve', actor: 'Alex Kim' }),
      })
        .then(() => syncFromBackend())
        .catch(() => {});
    },
    [approvals, appendAudit, markIncidentResolved, pushToast, syncFromBackend]
  );

  const rejectIncidentGate = useCallback(
    (incidentId: string) => {
      const ts = nowUtcTime();
      setApprovals((prev) => prev.filter((a) => a.incidentId !== incidentId));
      setIncidents((prev) =>
        prev.map((inc) => {
          if (inc.id !== incidentId) return inc;
          return {
            ...inc,
            status: 'Escalated',
            needsApproval: false,
            assignedAgent: 'Orchestrator',
            assignedAgentId: 'orchestrator',
            pipeline: inc.pipeline.map((step) =>
              step.id === 'planner' ? { ...step, status: 'Failed' } : step
            ),
            timeline: [
              ...inc.timeline,
              {
                id: `tl-rej-${Date.now()}`,
                agent: 'Human Operator (Alex Kim)',
                timestamp: ts,
                summary: 'Rejected proposed high-risk action; incident escalated to on-call SRE.',
                toolName: 'reject_human_approval',
                toolCall: `reject_human_approval(incident="${incidentId}", operator="Alex Kim")\n→ execution halted; paged sre-primary`,
                status: 'critical',
              },
            ],
          };
        })
      );
      appendAudit({
        incidentId,
        agent: 'Planner',
        agentKey: 'planner',
        eventType: 'Approval',
        risk: 'High',
        details: `Operator Alex Kim rejected high-risk remediation on ${incidentId}; escalated`,
        actor: 'Alex Kim',
        result: 'Blocked',
        payload: {
          incident: incidentId,
          decision: 'REJECTED',
          operator: 'Alex Kim',
          escalated_to: 'sre-primary',
        },
      });
      pushToast(`Rejected ${incidentId}`, 'Execution blocked and incident escalated to on-call SRE.', 'critical');
      void fetch(`/api/incidents/${encodeURIComponent(incidentId)}/decide`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'reject', actor: 'Alex Kim' }),
      })
        .then(() => syncFromBackend())
        .catch(() => {});
    },
    [appendAudit, pushToast, syncFromBackend]
  );

  const approveApproval = useCallback(
    (approvalId: string) => {
      const found = approvals.find((a) => a.id === approvalId);
      if (!found) return;
      approveIncidentGate(found.incidentId);
    },
    [approvals, approveIncidentGate]
  );

  const rejectApproval = useCallback(
    (approvalId: string) => {
      const found = approvals.find((a) => a.id === approvalId);
      if (!found) return;
      rejectIncidentGate(found.incidentId);
    },
    [approvals, rejectIncidentGate]
  );

  const requestMoreEvidence = useCallback(
    (incidentId: string) => {
      const ts = nowUtcTime();
      setIncidents((prev) =>
        prev.map((inc) => {
          if (inc.id !== incidentId) return inc;
          return {
            ...inc,
            timeline: [
              ...inc.timeline,
              {
                id: `tl-ev-${Date.now()}`,
                agent: 'Investigation Agent',
                timestamp: ts,
                summary:
                  'Collected supplemental kernel I/O & inode diagnostics requested by operator Alex Kim.',
                toolName: 'collect_deep_diagnostics',
                toolCall: `collect_deep_diagnostics(service="${inc.service}", include_strace=true)\n→ inode_usage=41%, open_fds=1,420, lock_contention=none`,
                status: 'ok',
              },
            ],
          };
        })
      );
      appendAudit({
        incidentId,
        agent: 'Investigation',
        agentKey: 'investigation',
        eventType: 'Evidence',
        risk: 'Low',
        details: `Collected supplemental diagnostics on ${incidentId} per operator request`,
        actor: 'investigator-02',
        result: 'Success',
        payload: {
          incident: incidentId,
          requested_by: 'Alex Kim',
          tool: 'collect_deep_diagnostics',
        },
      });
      pushToast('Supplemental evidence collected', `Added fresh diagnostic trace to ${incidentId} timeline.`, 'primary');
      void fetch(`/api/incidents/${encodeURIComponent(incidentId)}/decide`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'request_evidence', actor: 'Alex Kim' }),
      })
        .then(() => syncFromBackend())
        .catch(() => {});
    },
    [appendAudit, pushToast, syncFromBackend]
  );

  const escalateIncident = useCallback(
    (incidentId: string) => {
      const ts = nowUtcTime();
      setApprovals((prev) => prev.filter((a) => a.incidentId !== incidentId));
      setIncidents((prev) =>
        prev.map((inc) => {
          if (inc.id !== incidentId) return inc;
          return {
            ...inc,
            status: 'Escalated',
            needsApproval: false,
            assignedAgent: 'Orchestrator',
            assignedAgentId: 'orchestrator',
            timeline: [
              ...inc.timeline,
              {
                id: `tl-esc-${Date.now()}`,
                agent: 'Orchestrator',
                timestamp: ts,
                summary: 'Escalated incident manually to on-call SRE primary.',
                toolName: 'escalate_to_sre',
                toolCall: `escalate_to_sre(incident="${incidentId}", triggered_by="Alex Kim")\n→ paged sre-primary`,
                status: 'critical',
              },
            ],
          };
        })
      );
      appendAudit({
        incidentId,
        agent: 'Orchestrator',
        agentKey: 'orchestrator',
        eventType: 'Decision',
        risk: 'Medium',
        details: `Escalated ${incidentId} to on-call SRE`,
        actor: 'Alex Kim',
        result: 'Success',
        payload: {
          incident: incidentId,
          escalated_to: 'sre-primary',
          actor: 'Alex Kim',
        },
      });
      pushToast(`Escalated ${incidentId}`, 'Incident handed off to sre-primary.', 'warning');
      void fetch(`/api/incidents/${encodeURIComponent(incidentId)}/escalate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ actor: 'Alex Kim' }),
      })
        .then(() => syncFromBackend())
        .catch(() => {});
    },
    [appendAudit, pushToast, syncFromBackend]
  );

  const rollbackIncident = useCallback(
    (incidentId: string) => {
      const ts = nowUtcTime();
      setApprovals((prev) => prev.filter((a) => a.incidentId !== incidentId));
      setIncidents((prev) =>
        prev.map((inc) => {
          if (inc.id !== incidentId) return inc;
          return {
            ...inc,
            status: 'Rolled Back',
            needsApproval: false,
            assignedAgent: 'Executor',
            assignedAgentId: 'executor',
            ttr: inc.ttr === '—' ? '5m 10s' : inc.ttr,
            pipeline: inc.pipeline.map((step) => ({ ...step, status: 'Completed' })),
            timeline: [
              ...inc.timeline,
              {
                id: `tl-rb-${Date.now()}`,
                agent: 'Executor Agent',
                timestamp: ts,
                summary: 'Executed pre-computed rollback plan and restored prior snapshot state.',
                toolName: 'execute_rollback',
                toolCall: `execute_rollback(incident="${incidentId}", operator="Alex Kim")\n→ state restored cleanly`,
                status: 'critical',
              },
            ],
          };
        })
      );
      appendAudit({
        incidentId,
        agent: 'Executor',
        agentKey: 'executor',
        eventType: 'Outcome',
        risk: 'High',
        details: `Executed rollback for ${incidentId}`,
        actor: 'Alex Kim',
        result: 'Success',
        payload: {
          incident: incidentId,
          action: 'ROLLBACK_EXECUTED',
          operator: 'Alex Kim',
        },
      });
      pushToast(`Rolled back ${incidentId}`, 'Pre-computed snapshot restored cleanly.', 'warning');
      void fetch(`/api/incidents/${encodeURIComponent(incidentId)}/rollback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ actor: 'Alex Kim' }),
      })
        .then(() => syncFromBackend())
        .catch(() => {});
    },
    [appendAudit, pushToast, syncFromBackend]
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
        status: isAwaiting ? 'Awaiting Approval' : 'Resolved',
        assignedAgent: isAwaiting ? 'Remediation Planner' : 'Validation & Reporting',
        assignedAgentId: isAwaiting ? 'planner' : 'validation',
        agentShortId: isAwaiting ? 'planner-01' : 'validator-01',
        ttr: isAwaiting ? '—' : '3m 54s',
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
      } else {
        setAutoResolvedOffset((n) => n + 1);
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

      void fetch('/api/simulator/run', {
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
        .catch(() => {});

      return newIncident;
    },
    [appendAudit, incidents, syncFromBackend]
  );

  const markAllNotificationsRead = useCallback(() => {
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
  }, []);

  const resetDemoData = useCallback(() => {
    setIncidents(INITIAL_INCIDENTS);
    setApprovals(INITIAL_APPROVALS);
    setAuditEvents(INITIAL_AUDIT_EVENTS);
    setAgents(INITIAL_AGENTS);
    setKbDocs(KNOWLEDGE_DOCS);
    setAutoResolvedOffset(0);
    pushToast('Demo environment reset', 'Restored initial simulated production state.', 'primary');
    void fetch('/api/reset', { method: 'POST' })
      .then(() => syncFromBackend())
      .catch(() => {});
  }, [pushToast, syncFromBackend]);

  const openIncidentsCount = useMemo(() => {
    const activeCount = incidents.filter(
      (i) => i.status !== 'Resolved' && i.status !== 'Rolled Back'
    ).length;
    // Base open incidents displayed in Stitch is 12; reflect live deltas cleanly
    const initialActive = INITIAL_INCIDENTS.filter(
      (i) => i.status !== 'Resolved' && i.status !== 'Rolled Back'
    ).length;
    return Math.max(0, 12 + (activeCount - initialActive));
  }, [incidents]);

  const autoResolvedTodayCount = useMemo(() => 38 + autoResolvedOffset, [autoResolvedOffset]);
  const pendingApprovalsCount = approvals.length;
  const totalAuditCount = useMemo(
    () =>
      backendAuditTotal !== null
        ? 1284 + Math.max(0, backendAuditTotal - INITIAL_AUDIT_EVENTS.length)
        : 1284 + (auditEvents.length - INITIAL_AUDIT_EVENTS.length),
    [auditEvents.length, backendAuditTotal]
  );
  const headHash = useMemo(
    () => backendHeadHash || shortHashFromCount(totalAuditCount),
    [backendHeadHash, totalAuditCount]
  );

  const value: AegisContextValue = {
    route,
    selectedIncidentId,
    navigate,
    incidents,
    approvals,
    auditEvents,
    agents,
    kbDocs,
    geminiLive,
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
  };

  return <AegisContext.Provider value={value}>{children}</AegisContext.Provider>;
};

export function useAegis(): AegisContextValue {
  const ctx = useContext(AegisContext);
  if (!ctx) throw new Error('useAegis must be used inside AegisProvider');
  return ctx;
}
