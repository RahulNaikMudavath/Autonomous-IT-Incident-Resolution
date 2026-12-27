import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ClipboardList,
  Loader2,
  Play,
  RotateCcw,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { apiFetch } from '../services/apiClient';
import { AgentExecutionSummary, TwoAgentAnalysisResponse } from '../types/aegis';

interface IncidentAnalysisSectionProps {
  incidentId: string;
  onNotify?: (title: string, description?: string, tone?: 'primary' | 'warning' | 'critical') => void;
}

function statusPillClasses(status?: string | null): string {
  const norm = (status || '').toUpperCase();
  if (norm === 'SUCCEEDED' || norm === 'COMPLETED') {
    return 'bg-primary-container border-primary/30 text-primary';
  }
  if (norm === 'PARTIAL_FAILURE' || norm === 'RUNNING' || norm === 'PENDING') {
    return 'bg-warning-container border-warning/40 text-warning';
  }
  if (norm === 'FAILED' || norm === 'TIMED_OUT' || norm === 'CANCELLED') {
    return 'bg-critical-container border-critical/40 text-critical';
  }
  return 'bg-background border-border text-on-surface-muted';
}

function confidenceBadgeClasses(confidence?: string | null): string {
  const norm = (confidence || '').toLowerCase();
  if (norm === 'high') return 'bg-primary-container border-primary/30 text-primary';
  if (norm === 'medium') return 'bg-warning-container border-warning/40 text-warning';
  return 'bg-surface-elevated border-border text-on-surface-muted';
}

function formatOverallStatus(status?: TwoAgentAnalysisResponse['status']): string {
  switch (status) {
    case 'completed':
      return 'Completed';
    case 'partial_failure':
      return 'Partial Failure';
    case 'failed':
      return 'Failed';
    default:
      return 'Not Run';
  }
}

function formatDuration(ms?: number | null): string | null {
  if (typeof ms !== 'number' || Number.isNaN(ms)) return null;
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

function formatTimestamp(iso?: string | null): string | null {
  if (!iso) return null;
  return iso.replace('T', ' ').replace('Z', ' UTC').slice(0, 23);
}

function aiStatusDisplay(ai: Record<string, any>): { label: string; cls: string } {
  const status = String(ai.ai_status || '').toLowerCase();
  if (status === 'completed') {
    return {
      label: 'AI analysis completed',
      cls: 'bg-primary-container border-primary/30 text-primary',
    };
  }
  if (status === 'disabled') {
    return {
      label: 'AI disabled',
      cls: 'bg-surface-elevated border-border text-on-surface-muted',
    };
  }
  return {
    label: 'AI unavailable — rule-based analysis completed',
    cls: 'bg-warning-container border-warning/40 text-warning',
  };
}

const Agent01AISection: React.FC<{ ai: Record<string, any> }> = ({ ai }) => {
  const statusInfo = aiStatusDisplay(ai);
  const aiCls =
    ai.classification && typeof ai.classification === 'object'
      ? (ai.classification as Record<string, any>)
      : null;
  const aiSev =
    ai.severity_assessment && typeof ai.severity_assessment === 'object'
      ? (ai.severity_assessment as Record<string, any>)
      : null;
  const aiCorrs = Array.isArray(ai.correlated_incidents)
    ? (ai.correlated_incidents as Array<Record<string, any>>)
    : [];
  const actions = Array.isArray(ai.recommended_actions)
    ? (ai.recommended_actions as string[])
    : [];
  const missing = Array.isArray(ai.missing_information)
    ? (ai.missing_information as string[])
    : [];
  const hypotheses = Array.isArray(ai.unverified_hypotheses)
    ? (ai.unverified_hypotheses as string[])
    : [];
  const requiresReview = Boolean(ai.requires_human_review);
  const reviewReasons = Array.isArray(ai.review_reasons) ? (ai.review_reasons as string[]) : [];
  const hybrid =
    ai.hybrid_decision && typeof ai.hybrid_decision === 'object'
      ? (ai.hybrid_decision as Record<string, any>)
      : null;
  const protectedRules = Array.isArray(hybrid?.protected_rules_applied)
    ? (hybrid.protected_rules_applied as string[])
    : [];

  return (
    <div className="mt-1 pt-3 border-t border-border flex flex-col gap-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 font-label text-label-sm text-on-surface uppercase tracking-wider">
          <Sparkles className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
          AI-Assisted Triage
        </span>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className={`px-2 py-0.5 rounded-full border font-label text-label-sm ${statusInfo.cls}`}>
            {statusInfo.label}
          </span>
          {requiresReview && String(ai.ai_status || '').toLowerCase() !== 'disabled' && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-warning/40 bg-warning-container font-label text-label-sm text-warning">
              <ShieldAlert className="w-3 h-3" aria-hidden="true" />
              Human review recommended
            </span>
          )}
        </div>
      </div>

      {ai.fallback_reason && (
        <p className="font-body text-body-sm text-on-surface-muted break-words">
          {String(ai.fallback_reason)}
        </p>
      )}

      {ai.summary && (
        <div className="p-2.5 rounded bg-surface border border-border">
          <span className="font-label text-label-sm text-on-surface-muted">
            AI Incident Summary (advisory)
          </span>
          <p className="font-body text-body-sm text-on-surface mt-0.5 break-words">
            {String(ai.summary)}
          </p>
        </div>
      )}

      {(aiCls || aiSev) && (
        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-2">
          {aiCls && (
            <div className="p-2.5 rounded bg-surface border border-border">
              <dt className="font-label text-label-sm text-on-surface-muted">
                AI Classification (advisory)
              </dt>
              <dd className="font-body text-body-sm text-on-surface mt-0.5">
                {String(aiCls.category)}
                {aiCls.subcategory ? ` — ${String(aiCls.subcategory)}` : ''}
              </dd>
              {typeof aiCls.confidence === 'number' && (
                <p
                  className="font-mono text-mono-sm text-on-surface-muted mt-0.5"
                  title="Uncalibrated model estimate, not scientifically validated accuracy."
                >
                  Model estimate: {Math.round(aiCls.confidence * 100)}%
                </p>
              )}
              {aiCls.reason && (
                <p className="font-body text-body-sm text-on-surface-muted mt-0.5 break-words">
                  {String(aiCls.reason)}
                </p>
              )}
            </div>
          )}

          {aiSev && (
            <div className="p-2.5 rounded bg-surface border border-border">
              <dt className="font-label text-label-sm text-on-surface-muted">
                AI Severity Suggestion (advisory)
              </dt>
              <dd className="font-mono text-mono-sm text-on-surface mt-0.5">
                {String(aiSev.suggested_severity)}
              </dd>
              {typeof aiSev.confidence === 'number' && (
                <p
                  className="font-mono text-mono-sm text-on-surface-muted mt-0.5"
                  title="Uncalibrated model estimate, not scientifically validated accuracy."
                >
                  Model estimate: {Math.round(aiSev.confidence * 100)}%
                </p>
              )}
              {aiSev.reason && (
                <p className="font-body text-body-sm text-on-surface-muted mt-0.5 break-words">
                  {String(aiSev.reason)}
                </p>
              )}
            </div>
          )}
        </dl>
      )}

      {aiCorrs.length > 0 && (
        <div className="flex flex-col gap-1.5">
          <span className="font-label text-label-sm text-on-surface-muted">
            AI-Related Incidents ({aiCorrs.length})
          </span>
          {aiCorrs.map((corr, idx) => (
            <div
              key={`${String(corr.incident_id)}-${idx}`}
              className="p-2 rounded bg-surface border border-border flex flex-col gap-0.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-mono-sm text-primary">
                  {String(corr.incident_id)}
                </span>
                <span className="font-mono text-mono-sm text-on-surface-muted">
                  {String(corr.relationship)}
                  {typeof corr.confidence === 'number'
                    ? ` • ${Math.round(corr.confidence * 100)}% est.`
                    : ''}
                </span>
              </div>
              {corr.reason && (
                <p className="font-body text-body-sm text-on-surface-muted break-words">
                  {String(corr.reason)}
                </p>
              )}
            </div>
          ))}
        </div>
      )}

      {hypotheses.length > 0 && (
        <div className="flex flex-col gap-1">
          <span className="font-label text-label-sm text-on-surface-muted">
            Unverified AI Hypotheses (not confirmed root cause)
          </span>
          <ul className="list-disc pl-5 font-body text-body-sm text-on-surface-muted flex flex-col gap-0.5">
            {hypotheses.map((h, idx) => (
              <li key={`${idx}-${h.slice(0, 16)}`} className="break-words">
                {h}
              </li>
            ))}
          </ul>
        </div>
      )}

      {actions.length > 0 && (
        <div className="flex flex-col gap-1">
          <span className="font-label text-label-sm text-on-surface-muted">
            AI Investigation Suggestions
          </span>
          <ul className="list-disc pl-5 font-body text-body-sm text-on-surface flex flex-col gap-0.5">
            {actions.map((a, idx) => (
              <li key={`${idx}-${a.slice(0, 16)}`} className="break-words">
                {a}
              </li>
            ))}
          </ul>
        </div>
      )}

      {missing.length > 0 && (
        <p className="font-body text-body-sm text-on-surface-muted break-words">
          <span className="font-label text-label-sm">Missing info:</span> {missing.join(', ')}
        </p>
      )}

      {(protectedRules.length > 0 || reviewReasons.length > 0) && (
        <p className="font-mono text-mono-sm text-warning break-words">
          {[...protectedRules, ...reviewReasons].join(' • ')}
        </p>
      )}

      {ai.provider && (
        <p className="font-mono text-mono-sm text-on-surface-muted">
          Provider: {String(ai.provider)}
          {ai.model ? ` / ${String(ai.model)}` : ''}
          {typeof ai.latency_ms === 'number' ? ` • ${ai.latency_ms} ms` : ''}
        </p>
      )}
    </div>
  );
};

const Agent01Card: React.FC<{ summary: AgentExecutionSummary | null }> = ({ summary }) => {
  const res = summary?.result ?? null;
  const classification =
    res && typeof res.classification === 'object' && res.classification !== null
      ? (res.classification as Record<string, any>)
      : null;
  const normalized =
    res && typeof res.normalized_incident === 'object' && res.normalized_incident !== null
      ? (res.normalized_incident as Record<string, any>)
      : null;
  const correlation =
    res && typeof res.correlation === 'object' && res.correlation !== null
      ? (res.correlation as Record<string, any>)
      : null;
  const assessment =
    res && typeof res.severity_priority_assessment === 'object' && res.severity_priority_assessment !== null
      ? (res.severity_priority_assessment as Record<string, any>)
      : null;

  const correlatedIds = Array.isArray(res?.correlated_incident_ids)
    ? (res.correlated_incident_ids as string[])
    : Array.isArray(correlation?.related_incident_ids)
    ? (correlation.related_incident_ids as string[])
    : [];

  const duration = formatDuration(summary?.duration_ms);
  const categoryLabel = classification?.category_display_name || classification?.category || null;
  const subcategoryLabel =
    classification?.subcategory_display_name || classification?.subcategory || null;
  const priorityLabel = (res?.priority as string | undefined) || (assessment?.priority as string | undefined) || null;
  const severityLabel =
    (res?.severity as string | undefined) ||
    (normalized?.reported_severity as string | undefined) ||
    null;
  const serviceLabel = (normalized?.service as string | undefined) || null;
  const correlationDecision = (correlation?.decision as string | undefined) || null;
  const correlationExplanation = (correlation?.explanation as string | undefined) || null;
  const aiTriage =
    res && typeof res.ai_triage === 'object' && res.ai_triage !== null
      ? (res.ai_triage as Record<string, any>)
      : null;

  return (
    <div className="bg-background border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm min-w-0">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border pb-2.5">
        <div className="min-w-0">
          <span className="font-mono text-mono-sm text-on-surface-muted uppercase tracking-wider">
            Agent 01
          </span>
          <h3 className="font-headline text-title-md text-on-surface">
            {summary?.agent_name || 'Triage & Correlation Agent'}
          </h3>
        </div>
        <span
          className={`inline-flex items-center px-2 py-0.5 rounded-full border font-label text-label-sm whitespace-nowrap ${statusPillClasses(
            summary?.status
          )}`}
        >
          {summary?.status || 'Not executed'}
        </span>
      </div>

      {!summary ? (
        <p className="font-body text-body-sm text-on-surface-muted">
          No triage &amp; correlation execution recorded for this incident yet.
        </p>
      ) : summary.sanitized && !res ? (
        <p className="font-body text-body-sm text-on-surface-muted">
          Detailed triage payload is restricted for your role. Execution status: {summary.status}.
        </p>
      ) : (
        <div className="flex flex-col gap-3">
          {summary.sanitized && (
            <p className="font-label text-label-sm text-on-surface-muted">
              Read-only summary (raw execution payloads hidden for VIEWER role).
            </p>
          )}
          {summary.error_message && (
            <div className="p-2.5 rounded bg-critical-container border border-critical/40 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 text-critical shrink-0 mt-0.5" aria-hidden="true" />
              <div className="min-w-0">
                <p className="font-label text-label-md text-critical">
                  {summary.error_code || 'Execution Failed'}
                </p>
                <p className="font-body text-body-sm text-on-surface break-words">
                  {summary.error_message}
                </p>
              </div>
            </div>
          )}

          {res && (
            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {categoryLabel && (
                <div className="p-2.5 rounded bg-surface border border-border">
                  <dt className="font-label text-label-sm text-on-surface-muted">Classification</dt>
                  <dd className="font-body text-body-sm text-on-surface mt-0.5">
                    {categoryLabel}
                    {subcategoryLabel ? ` — ${subcategoryLabel}` : ''}
                  </dd>
                </div>
              )}

              {(severityLabel || priorityLabel) && (
                <div className="p-2.5 rounded bg-surface border border-border">
                  <dt className="font-label text-label-sm text-on-surface-muted">
                    Severity / Priority
                  </dt>
                  <dd className="font-mono text-mono-sm text-on-surface mt-0.5">
                    {[severityLabel, priorityLabel].filter(Boolean).join(' • ')}
                  </dd>
                </div>
              )}

              {serviceLabel && (
                <div className="p-2.5 rounded bg-surface border border-border">
                  <dt className="font-label text-label-sm text-on-surface-muted">
                    Affected Service
                  </dt>
                  <dd className="font-mono text-mono-sm text-on-surface mt-0.5 break-all">
                    {serviceLabel}
                  </dd>
                </div>
              )}

              {correlationDecision && (
                <div className="p-2.5 rounded bg-surface border border-border">
                  <dt className="font-label text-label-sm text-on-surface-muted">
                    Correlation Result
                  </dt>
                  <dd className="font-mono text-mono-sm text-on-surface mt-0.5">
                    {correlationDecision}
                  </dd>
                </div>
              )}
            </dl>
          )}

          {correlationExplanation && (
            <p className="font-body text-body-sm text-on-surface-muted">{correlationExplanation}</p>
          )}

          {correlatedIds.length > 0 && (
            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                Related Incidents ({correlatedIds.length})
              </span>
              <div className="flex flex-wrap gap-1.5">
                {correlatedIds.map((cid) => (
                  <span
                    key={cid}
                    className="px-2 py-0.5 rounded-sm bg-surface border border-border font-mono text-mono-sm text-primary"
                  >
                    {cid}
                  </span>
                ))}
              </div>
            </div>
          )}

          {aiTriage && <Agent01AISection ai={aiTriage} />}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-border font-mono text-mono-sm text-on-surface-muted">
            <span className="truncate" title={summary.execution_id || ''}>
              ID: {summary.execution_id ? `${summary.execution_id.slice(0, 13)}…` : '—'}
            </span>
            {duration && <span>Duration: {duration}</span>}
          </div>
        </div>
      )}
    </div>
  );
};

const Agent02Card: React.FC<{ summary: AgentExecutionSummary | null }> = ({ summary }) => {
  const res = summary?.result ?? null;
  const duration = formatDuration(summary?.duration_ms);
  const evidence = Array.isArray(res?.evidence) ? (res.evidence as string[]) : [];
  const actions = Array.isArray(res?.recommended_actions)
    ? (res.recommended_actions as string[])
    : [];
  const confidence = typeof res?.confidence === 'string' ? res.confidence : null;
  const category = typeof res?.category === 'string' ? res.category : null;
  const method = typeof res?.analysis_method === 'string' ? res.analysis_method : null;
  const probableRootCause =
    typeof res?.probable_root_cause === 'string' ? res.probable_root_cause : null;
  const requiresManual = res?.requires_manual_verification !== false;

  return (
    <div className="bg-background border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm min-w-0">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border pb-2.5">
        <div className="min-w-0">
          <span className="font-mono text-mono-sm text-on-surface-muted uppercase tracking-wider">
            Agent 02
          </span>
          <h3 className="font-headline text-title-md text-on-surface">
            {summary?.agent_name || 'Root Cause Analysis Agent'}
          </h3>
        </div>
        <span
          className={`inline-flex items-center px-2 py-0.5 rounded-full border font-label text-label-sm whitespace-nowrap ${statusPillClasses(
            summary?.status
          )}`}
        >
          {summary?.status || 'Not executed'}
        </span>
      </div>

      {!summary ? (
        <p className="font-body text-body-sm text-on-surface-muted">
          No root cause analysis execution recorded for this incident yet.
        </p>
      ) : summary.sanitized && !res ? (
        <p className="font-body text-body-sm text-on-surface-muted">
          Detailed diagnostic payload is restricted for your role. Execution status: {summary.status}.
        </p>
      ) : (
        <div className="flex flex-col gap-3">
          {summary.sanitized && (
            <p className="font-label text-label-sm text-on-surface-muted">
              Read-only summary (raw execution payloads hidden for VIEWER role).
            </p>
          )}
          {summary.error_message && (
            <div className="p-2.5 rounded bg-critical-container border border-critical/40 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 text-critical shrink-0 mt-0.5" aria-hidden="true" />
              <div className="min-w-0">
                <p className="font-label text-label-md text-critical">
                  {summary.error_code || 'Execution Failed'}
                </p>
                <p className="font-body text-body-sm text-on-surface break-words">
                  {summary.error_message}
                </p>
              </div>
            </div>
          )}

          {probableRootCause && (
            <div className="p-3 rounded bg-surface border border-border">
              <span className="font-label text-label-sm text-on-surface-muted uppercase tracking-wider">
                Probable Root Cause
              </span>
              <p className="font-body text-body-md text-on-surface font-medium mt-1">
                {probableRootCause}
              </p>
            </div>
          )}

          {res && (
            <div className="flex flex-wrap items-center gap-2">
              {category && (
                <span className="px-2 py-0.5 rounded-full border border-border bg-surface font-mono text-mono-sm text-on-surface">
                  Category: {category}
                </span>
              )}
              {confidence && (
                <span
                  className={`px-2 py-0.5 rounded-full border font-label text-label-sm ${confidenceBadgeClasses(
                    confidence
                  )}`}
                  title="Heuristic rule-based confidence label, not a calibrated statistical probability."
                >
                  Heuristic confidence: {confidence}
                </span>
              )}
              {method && (
                <span className="px-2 py-0.5 rounded-full border border-border bg-surface font-mono text-mono-sm text-on-surface-muted">
                  Method: {method}
                </span>
              )}
              {requiresManual && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-warning/40 bg-warning-container font-label text-label-sm text-warning">
                  <ShieldAlert className="w-3 h-3" aria-hidden="true" />
                  Manual verification required
                </span>
              )}
            </div>
          )}

          {evidence.length > 0 && (
            <div className="flex flex-col gap-1">
              <span className="font-label text-label-sm text-on-surface-muted">
                Supporting Evidence
              </span>
              <ul className="list-disc pl-5 flex flex-col gap-1 font-body text-body-sm text-on-surface">
                {evidence.map((item, idx) => (
                  <li key={`${idx}-${item.slice(0, 20)}`} className="break-words">
                    {item}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {actions.length > 0 && (
            <div className="flex flex-col gap-1">
              <span className="inline-flex items-center gap-1 font-label text-label-sm text-on-surface-muted">
                <ClipboardList className="w-3.5 h-3.5" aria-hidden="true" />
                Recommended Investigation Actions
              </span>
              <ol className="list-decimal pl-5 flex flex-col gap-1 font-body text-body-sm text-on-surface">
                {actions.map((action, idx) => (
                  <li key={`${idx}-${action.slice(0, 20)}`} className="break-words">
                    {action}
                  </li>
                ))}
              </ol>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-border font-mono text-mono-sm text-on-surface-muted">
            <span className="truncate" title={summary.execution_id || ''}>
              ID: {summary.execution_id ? `${summary.execution_id.slice(0, 13)}…` : '—'}
            </span>
            {duration && <span>Duration: {duration}</span>}
          </div>
        </div>
      )}
    </div>
  );
};

export const IncidentAnalysisSection: React.FC<IncidentAnalysisSectionProps> = ({
  incidentId,
  onNotify,
}) => {
  const { user } = useAuth();
  const canRunAnalysis = user?.role === 'ADMIN' || user?.role === 'OPERATOR';

  const [analysis, setAnalysis] = useState<TwoAgentAnalysisResponse | null>(null);
  const [loadingInitial, setLoadingInitial] = useState<boolean>(true);
  const [running, setRunning] = useState<boolean>(false);
  const [requestError, setRequestError] = useState<string | null>(null);

  const loadPersistedAnalysis = useCallback(async (targetId: string) => {
    setLoadingInitial(true);
    setRequestError(null);
    try {
      const res = await apiFetch(`/api/incidents/${encodeURIComponent(targetId)}/analysis`);
      if (!res.ok) {
        let msg = `Failed to load persisted analysis (HTTP ${res.status}).`;
        try {
          const errData = await res.json();
          if (typeof errData?.detail === 'string') msg = errData.detail;
        } catch {
          // keep fallback message
        }
        setRequestError(msg);
        setAnalysis(null);
        return;
      }
      const data = (await res.json()) as TwoAgentAnalysisResponse;
      setAnalysis(data);
    } catch {
      setRequestError('Unable to reach backend to retrieve persisted analysis.');
    } finally {
      setLoadingInitial(false);
    }
  }, []);

  useEffect(() => {
    void loadPersistedAnalysis(incidentId);
  }, [incidentId, loadPersistedAnalysis]);

  const handleRunAnalysis = async () => {
    if (!canRunAnalysis || running) return;
    setRunning(true);
    setRequestError(null);
    try {
      const res = await apiFetch(`/api/incidents/${encodeURIComponent(incidentId)}/analyze`, {
        method: 'POST',
        retryOn401: false,
      });

      let payload: any = null;
      try {
        payload = await res.json();
      } catch {
        payload = null;
      }

      if (payload && typeof payload === 'object' && 'agent_01' in payload && 'status' in payload) {
        const typed = payload as TwoAgentAnalysisResponse;
        setAnalysis(typed);
        if (typed.status === 'completed') {
          onNotify?.(
            'AI Analysis completed',
            `Agent 01 and Agent 02 finished analyzing ${incidentId}.`,
            'primary'
          );
        } else if (typed.status === 'partial_failure') {
          setRequestError(
            typed.error?.message ||
              'Agent 01 succeeded, but Agent 02 failed. You may retry analysis.'
          );
          onNotify?.(
            'Partial analysis failure',
            `Agent 01 completed for ${incidentId}, but Agent 02 failed.`,
            'warning'
          );
        } else {
          setRequestError(
            typed.error?.message || 'Agent 01 failed. Agent 02 was not executed.'
          );
          onNotify?.(
            'AI Analysis failed',
            typed.error?.message || `Agent 01 failed for ${incidentId}.`,
            'critical'
          );
        }
        return;
      }

      if (!res.ok) {
        const msg =
          typeof payload?.detail === 'string'
            ? payload.detail
            : `Analysis request failed (HTTP ${res.status}).`;
        setRequestError(msg);
        onNotify?.('AI Analysis unavailable', msg, 'critical');
      }
    } catch {
      const msg = 'Network error while running two-agent analysis. Please retry.';
      setRequestError(msg);
      onNotify?.('AI Analysis failed', msg, 'critical');
    } finally {
      setRunning(false);
    }
  };

  const buttonLabel = running
    ? 'Running Analysis…'
    : analysis?.status === 'failed' || analysis?.status === 'partial_failure'
    ? 'Retry AI Analysis'
    : 'Run AI Analysis';

  const lastAnalyzed = formatTimestamp(analysis?.analyzed_at);

  return (
    <section
      aria-labelledby="ai-analysis-heading"
      className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md"
    >
      <div className="flex flex-wrap items-center justify-between gap-gutter-md">
        <div className="flex flex-col gap-1 min-w-0">
          <div className="flex flex-wrap items-center gap-gutter-sm">
            <Sparkles className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
            <h2 id="ai-analysis-heading" className="font-headline text-headline-md text-on-surface">
              Two-Agent AI Analysis
            </h2>
            {!loadingInitial && analysis && (
              <span
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full border font-label text-label-sm ${statusPillClasses(
                  analysis.status
                )}`}
              >
                {analysis.status === 'completed' && (
                  <CheckCircle2 className="w-3 h-3" aria-hidden="true" />
                )}
                {formatOverallStatus(analysis.status)}
              </span>
            )}
          </div>
          <p className="font-body text-body-sm text-on-surface-muted">
            Executes Agent 01 (Triage &amp; Correlation) followed by Agent 02 (Rule-Based Root Cause
            Analysis). Analysis is diagnostic only and does not execute remediation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-sm shrink-0">
          {lastAnalyzed && (
            <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
              Last run: {lastAnalyzed}
            </span>
          )}
          <button
            type="button"
            disabled={!canRunAnalysis || running}
            onClick={() => void handleRunAnalysis()}
            title={
              canRunAnalysis
                ? 'Run sequential Agent 01 -> Agent 02 incident analysis'
                : 'Requires ADMIN or OPERATOR role'
            }
            className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-primary hover:bg-primary-hover text-on-primary disabled:opacity-50 disabled:cursor-not-allowed transition-colors duration-100 whitespace-nowrap font-label text-label-lg font-medium"
          >
            {running ? (
              <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
            ) : analysis?.status === 'failed' || analysis?.status === 'partial_failure' ? (
              <RotateCcw className="w-4 h-4" aria-hidden="true" />
            ) : (
              <Play className="w-4 h-4" aria-hidden="true" />
            )}
            <span>{buttonLabel}</span>
          </button>
        </div>
      </div>

      {!canRunAnalysis && (
        <div className="p-2.5 rounded bg-background border border-border font-body text-body-sm text-on-surface-muted">
          Read-only view: triggering AI analysis requires an ADMIN or OPERATOR role.
        </div>
      )}

      {running && (
        <div
          role="status"
          className="p-3 rounded bg-warning-container border border-warning/40 flex items-center gap-2 font-body text-body-sm text-on-surface"
        >
          <Loader2 className="w-4 h-4 text-warning animate-spin shrink-0" aria-hidden="true" />
          <span>Running sequential two-agent analysis on {incidentId}…</span>
        </div>
      )}

      {requestError && !running && (
        <div
          role="alert"
          className="p-3 rounded bg-critical-container border border-critical/40 flex items-start gap-2"
        >
          <AlertCircle className="w-4 h-4 text-critical shrink-0 mt-0.5" aria-hidden="true" />
          <p className="font-body text-body-sm text-on-surface break-words">{requestError}</p>
        </div>
      )}

      {loadingInitial ? (
        <div className="p-4 rounded bg-background border border-border font-body text-body-sm text-on-surface-muted flex items-center gap-2">
          <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
          <span>Loading persisted analysis results…</span>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-gutter-md">
          <Agent01Card summary={analysis?.agent_01 ?? null} />
          <Agent02Card summary={analysis?.agent_02 ?? null} />
        </div>
      )}
    </section>
  );
};
