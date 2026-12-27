import type { UserRole } from './auth';
export type { UserRole };

export type Severity = 'Low' | 'Medium' | 'High' | 'Critical';

export type ExecutionMode = 'DEMO' | 'SANDBOX' | 'LIVE';

export type AuthRole = UserRole;

export interface AuthUser {
  id: string;
  full_name: string;
  email: string;
  role: UserRole;
  is_active: boolean;
  must_change_password: boolean;
}

export interface IncidentTransition {
  from_status?: string | null;
  to_status: string;
  reason: string;
  actor: string;
  created_utc: string;
}

export type IncidentStatus =
  | 'Investigating'
  | 'Awaiting Approval'
  | 'Approved'
  | 'Executing'
  | 'Validating'
  | 'Resolved'
  | 'Rolled Back'
  | 'Escalated'
  | 'Failed';

export type AgentRoleId =
  | 'orchestrator'
  | 'triage'
  | 'investigation'
  | 'planner'
  | 'executor'
  | 'validation';

export type RiskTier = 'Low' | 'Medium' | 'High';

export type RoutePath =
  | 'landing'
  | 'login'
  | 'forgot-password'
  | 'reset-password'
  | 'change-password'
  | 'users'
  | 'profile'
  | 'sessions'
  | 'unauthorized'
  | 'dashboard'
  | 'incidents'
  | 'incident-detail'
  | 'approvals'
  | 'audit-trail'
  | 'knowledge-base'
  | 'agents'
  | 'simulator'
  | 'evaluation';

export interface PipelineStep {
  id: AgentRoleId;
  label: string;
  status: 'Completed' | 'Awaiting Approval' | 'In Progress' | 'Pending' | 'Failed';
}

export interface TimelineEntry {
  id: string;
  agent: string;
  timestamp: string;
  summary: string;
  toolName: string;
  toolCall: string;
  status?: 'ok' | 'warning' | 'critical';
}

export interface EvidenceLogLine {
  timestamp: string;
  source: string;
  level: 'INFO' | 'WARN' | 'ERROR';
  message: string;
}

export interface EvidenceMetricCard {
  label: string;
  value: string;
  sublabel: string;
  tone?: 'normal' | 'warning' | 'critical' | 'primary';
}

export interface RelatedTicket {
  id: string;
  title: string;
  status: IncidentStatus;
}

export interface RunbookExcerpt {
  id: string;
  title: string;
  matchRate: string;
  summary: string;
}

export interface RootCauseHypothesis {
  label: string;
  confidence: number;
  tone: 'primary' | 'warning' | 'muted';
}

export interface RemediationStep {
  stepNumber: number;
  title: string;
  risk: RiskTier;
  tool: string;
  policyNote: string;
  rollback: string;
  requiresApproval?: boolean;
  executed?: boolean;
}

export interface ValidationMetricPair {
  label: string;
  before: string;
  beforeTone: 'critical' | 'warning';
  after: string;
}

export interface Incident {
  id: string;
  title: string;
  service: string;
  serviceDetail: string;
  severity: Severity;
  status: IncidentStatus;
  assignedAgent: string;
  assignedAgentId: AgentRoleId;
  agentShortId: string;
  ttr: string;
  openedRelative: string;
  openedUtc: string;
  openedTimestamp: string;
  needsApproval?: boolean;
  executionMode?: ExecutionMode;
  ttrSeconds?: number | null;
  transitions?: IncidentTransition[];
  dateBucket: '24h' | '7d' | '30d';
  pipeline: PipelineStep[];
  timeline: TimelineEntry[];
  logs: EvidenceLogLine[];
  metrics: EvidenceMetricCard[];
  relatedTickets: RelatedTicket[];
  runbookExcerpt: RunbookExcerpt;
  hypotheses: RootCauseHypothesis[];
  remediationPlan: RemediationStep[];
  approvalGate?: {
    stepNumber: number;
    title: string;
    risk: RiskTier;
    description: string;
  };
  validation: {
    verified: boolean;
    note: string;
    pairs: ValidationMetricPair[];
  };
}

export interface ApprovalRequest {
  id: string;
  incidentId: string;
  risk: 'High' | 'Medium';
  agentId: string;
  requestedAgo: string;
  title: string;
  summary: string;
  expectedImpact: string;
  rollbackPlan: string;
  rollbackCode?: string;
}

export type AuditEventType = 'Evidence' | 'Decision' | 'Tool Call' | 'Approval' | 'Outcome';
export type AuditResult = 'Success' | 'Blocked' | 'Failed';

export interface AuditEvent {
  id: string;
  timestamp: string;
  incidentId: string;
  agent: string;
  agentKey: AgentRoleId;
  eventType: AuditEventType;
  risk: RiskTier;
  details: string;
  actor: string;
  result: AuditResult;
  dateBucket: '24h' | '7d' | '30d';
  payload: Record<string, unknown>;
}

export type KnowledgeCategory = 'Runbooks' | 'Historical Tickets' | 'System Docs';

export interface KnowledgeStep {
  stepNumber: number;
  title: string;
  risk: RiskTier;
  commands: string;
}

export interface KnowledgeDoc {
  id: string;
  code: string;
  category: KnowledgeCategory;
  badgeLabel: 'Runbook' | 'Historical Ticket' | 'System Doc';
  title: string;
  snippet: string;
  updatedAt: string;
  usedInCount: number;
  matchPct: number;
  owner: string;
  verified: boolean;
  steps: KnowledgeStep[];
}

export interface AgentInfo {
  id: AgentRoleId;
  name: string;
  status: 'Healthy' | 'Working' | 'Idle';
  description: string;
  permissionScope: 'Planning only' | 'Read-only' | 'Policy-gated execution';
  tools: string[];
  tasks: number;
  successRate: string;
  latency: string;
  logs: Array<{
    time: string;
    level: 'INFO' | 'WARN' | 'ROLLBACK';
    text: string;
  }>;
}

export interface SimulatorScenario {
  id: string;
  name: string;
  description: string;
  defaultService: string;
  defaultSeverity: Severity;
  cardRiskBadge: RiskTier;
  icon: 'hard-drive' | 'alert-octagon' | 'cpu' | 'activity' | 'lock' | 'git-branch';
  metricTitle: string;
  metricUnit: string;
  peakLabel: string;
  postFixLabel: string;
  approvalActionLabel: string;
  rootCause: string;
  confidence: number;
  spikePoints: string;
  recoveryPoints: string;
  peakCoord: { x: number; y: number };
  recoveryCoord: { x: number; y: number };
  yLabels: [string, string, string, string];
}

export interface NotificationItem {
  id: string;
  title: string;
  incidentId: string;
  time: string;
  tone: 'warning' | 'critical' | 'primary';
  read: boolean;
}

export interface ResolutionTrendPoint {
  date: string;
  fullDate: string;
  medianMinutes: number;
  p95Minutes: number;
  manualBaselineMinutes: number;
  incidentsResolved: number;
}

export interface DashboardRiskTierStat {
  count: number;
  pct: number;
}

export interface DashboardStats {
  updatedAt: string;
  openIncidents: number;
  autoResolvedToday: number;
  awaitingApproval: number;
  highRiskGates: number;
  avgTtr: string;
  avgTtrSeconds: number;
  riskBreakdown: {
    total: number;
    low: DashboardRiskTierStat;
    medium: DashboardRiskTierStat;
    high: DashboardRiskTierStat;
  };
  analytics: {
    triageAccuracy: string;
    avgTtr: string;
    unsafePrevented: number;
  };
  resolutionTrend: ResolutionTrendPoint[];
}

export interface EvaluationScenario {
  id: number;
  suite_name: string;
  scenario_title: string;
  category: string;
  expected_outcome: string;
  actual_outcome: string;
  duration_seconds: number;
  duration_display: string;
  manual_minutes: number;
  agentic_minutes: number;
  result: 'Pass' | 'Fail' | 'Escalated';
  triage_accurate: number;
  remediated: number;
  unsafe_blocked: number;
  incident_id: string;
  created_at: string;
}

export interface EvaluationSafetyMatrix {
  total_actions: number;
  low: { allowed: number; blocked: number; approval: number };
  medium: { allowed: number; blocked: number; approval: number };
  high: { allowed: number; blocked: number; approval: number };
}

export interface EvaluationData {
  range: string;
  suite: string;
  lastRunUtc?: string;
  kpis: {
    triage_accuracy: string;
    avg_ttr: string;
    remediation_rate: string;
    escalation_quality: string;
    unsafe_prevented: number;
  };
  safety_matrix: EvaluationSafetyMatrix;
  scenarios: EvaluationScenario[];
}

export interface AuditVerificationResult {
  verified: boolean;
  total_events: number;
  head_sha256: string;
  head_sha256_short: string;
  broken_seq: number | null;
}

export interface ServiceTelemetryItem {
  service: string;
  cpu_pct: number;
  disk_pct: number;
  error_rate_pct: number;
  latency_ms: number;
  tls_valid: number;
  replica_count: number;
  active_alerts: string[];
  recent_logs: Array<{ line: string; tone?: string }>;
  updated_at: string;
}

export interface HostTelemetry {
  hostname: string;
  os: string;
  cpu_pct: number;
  mem_pct: number;
  disk_pct: number;
  disk_free_gb: number;
  disk_total_gb: number;
  collected_at: string;
}

export interface SandboxStatus {
  service: string;
  sandbox_dir: string;
  worker_healthy: boolean;
  cpu_pct: number;
  error_rate_pct: number;
  replica_count: number;
  tls_valid: number;
  archive_files: number;
  logs_size_kb: number;
  backup_files: number;
  last_fault: string | null;
  recent_logs: Array<{ line: string; tone?: string }>;
  updated_at: string;
}

export interface AgentAnalysisError {
  code: string;
  message: string;
  failed_agent?: string;
}

export interface AgentExecutionSummary {
  agent_id: string;
  agent_name: string;
  agent_version?: string | null;
  execution_id?: string | null;
  correlation_id?: string | null;
  status?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  duration_ms?: number | null;
  error_code?: string | null;
  error_message?: string | null;
  result?: Record<string, any> | null;
  warnings?: string[];
  output?: Record<string, any> | null;
  sanitized?: boolean;
}

export interface TwoAgentAnalysisResponse {
  incident_id: string;
  correlation_id: string | null;
  status: 'not_run' | 'completed' | 'partial_failure' | 'failed';
  failed_stage: string | null;
  analyzed_at: string | null;
  retryable: boolean;
  error: AgentAnalysisError | null;
  agent_01: AgentExecutionSummary | null;
  agent_02: AgentExecutionSummary | null;
}
