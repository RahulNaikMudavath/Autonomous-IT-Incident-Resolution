import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  ArrowUpRight,
  CalendarClock,
  Check,
  ChevronRight,
  Copy,
  Database,
  Download,
  FileText,
  RotateCcw,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { RiskBadge, SeverityBadge, StatusBadge } from '../components/Badges';
import { ConsoleShell } from '../components/ConsoleShell';
import { IncidentAnalysisSection } from '../components/IncidentAnalysisSection';
import { SlaCountdown } from '../components/SlaCountdown';
import { useAegis } from '../context/AegisContext';

type EvidenceTab = 'logs' | 'metrics' | 'tickets' | 'runbooks';

function downloadTextFile(filename: string, content: string, mime = 'text/markdown;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export const IncidentDetailPage: React.FC = () => {
  const {
    incidents,
    selectedIncidentId,
    navigate,
    approveIncidentGate,
    rejectIncidentGate,
    requestMoreEvidence,
    escalateIncident,
    rollbackIncident,
    fetchIncidentSummary,
    pushToast,
  } = useAegis();

  const inc = incidents.find((i) => i.id === selectedIncidentId) || incidents[0];

  const [activeTab, setActiveTab] = useState<EvidenceTab>('logs');
  const [summaryModalOpen, setSummaryModalOpen] = useState(false);
  const [remoteSummary, setRemoteSummary] = useState<string | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(false);

  useEffect(() => {
    setActiveTab('logs');
    setSummaryModalOpen(false);
    setRemoteSummary(null);
  }, [inc?.id]);

  if (!inc) {
    return (
      <ConsoleShell activeNav="incident-detail">
        <div className="bg-surface border border-border rounded-md p-gutter-lg text-center">
          <p className="font-body text-body-md text-on-surface-muted">
            Loading live incident details…
          </p>
        </div>
      </ConsoleShell>
    );
  }

  const buildMarkdownReport = () => {
    const hypothesesText = inc.hypotheses
      .map((h) => `- ${h.label}: ${h.confidence}% confidence`)
      .join('\n');
    const planText = inc.remediationPlan
      .map(
        (s) =>
          `${s.title} [${s.risk} Risk] (${s.policyNote})\n   ${s.rollback}`
      )
      .join('\n');
    const validationText = inc.validation.pairs
      .map((p) => `- ${p.label}: ${p.before} -> ${p.after}`)
      .join('\n');

    return `# Incident Report: ${inc.id} — ${inc.title}

- **Severity:** ${inc.severity}
- **Status:** ${inc.status}
- **Affected Service:** ${inc.serviceDetail}
- **Opened:** ${inc.openedTimestamp}
- **Assigned Agent:** ${inc.assignedAgent} (${inc.agentShortId})

## Root-Cause Hypotheses
${hypothesesText}

## Proposed Remediation Plan
${planText}

## Validation Metrics
${validationText}

${inc.validation.note}
`;
  };

  const activeReportText = remoteSummary || buildMarkdownReport();

  const handleOpenSummary = async () => {
    setSummaryModalOpen(true);
    setSummaryLoading(true);
    const liveSummary = await fetchIncidentSummary(inc.id);
    if (liveSummary) {
      setRemoteSummary(liveSummary);
    }
    setSummaryLoading(false);
  };

  const handleExportReport = () => {
    downloadTextFile(`${inc.id}-incident-report.md`, activeReportText);
    pushToast(`Exported ${inc.id} report`, 'Downloaded Markdown incident report.', 'primary');
  };

  const handleCopySummary = async () => {
    try {
      await navigator.clipboard.writeText(activeReportText);
      pushToast('Summary copied', `${inc.id} executive summary copied to clipboard.`, 'primary');
    } catch {
      pushToast('Summary ready', 'Use Download Report to save locally.', 'primary');
    }
  };

  return (
    <ConsoleShell activeNav="incident-detail">
      {/* Incident Header */}
      <section
        aria-label="Incident Header"
        className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md"
      >
        <div className="flex flex-wrap items-center justify-between gap-gutter-md">
          <nav aria-label="Breadcrumb" className="flex items-center gap-gutter-sm text-on-surface-muted">
            <button
              type="button"
              onClick={() => navigate('incidents')}
              className="font-label text-label-md hover:text-on-surface transition-colors"
            >
              Incidents
            </button>
            <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
            <span className="font-mono text-mono-sm text-on-surface">{inc.id}</span>
          </nav>

          <div className="flex flex-wrap items-center gap-gutter-sm">
            <button
              type="button"
              disabled={inc.status === 'Escalated'}
              onClick={() => escalateIncident(inc.id)}
              className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-transparent border border-border hover:bg-surface-elevated text-on-surface disabled:opacity-50 disabled:cursor-not-allowed transition-colors duration-100 whitespace-nowrap"
            >
              <ArrowUpRight className="w-4 h-4 text-on-surface-muted" aria-hidden="true" />
              <span className="font-label text-label-lg">
                {inc.status === 'Escalated' ? 'Escalated' : 'Escalate'}
              </span>
            </button>

            <button
              type="button"
              disabled={inc.status === 'Rolled Back'}
              onClick={() => rollbackIncident(inc.id)}
              className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-transparent border border-critical hover:bg-critical-container text-critical disabled:opacity-50 disabled:cursor-not-allowed transition-colors duration-100 whitespace-nowrap"
            >
              <RotateCcw className="w-4 h-4" aria-hidden="true" />
              <span className="font-label text-label-lg">
                {inc.status === 'Rolled Back' ? 'Rolled Back' : 'Rollback'}
              </span>
            </button>

            <button
              type="button"
              onClick={handleExportReport}
              className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-transparent border border-border hover:bg-surface-elevated text-on-surface transition-colors duration-100 whitespace-nowrap"
            >
              <Download className="w-4 h-4 text-on-surface-muted" aria-hidden="true" />
              <span className="font-label text-label-lg">Export Report</span>
            </button>
          </div>
        </div>

        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-gutter-lg">
          <div className="flex flex-col gap-gutter-sm min-w-0">
            <div className="flex flex-wrap items-center gap-gutter-sm">
              <span className="font-mono text-mono-sm text-primary bg-primary-container px-2.5 py-0.5 rounded-sm border border-primary/30">
                {inc.id}
              </span>
              <SeverityBadge severity={inc.severity} />
              <StatusBadge status={inc.status} withClockIcon />
            </div>

            <h1 className="font-headline text-headline-lg text-on-surface text-balance">
              {inc.title}
            </h1>

            <div className="flex flex-wrap items-center gap-x-gutter-lg gap-y-gutter-xs text-on-surface-muted">
              <div className="flex items-center gap-1.5">
                <CalendarClock className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="font-label text-label-md">Opened:</span>
                <span className="font-mono text-mono-sm text-on-surface tabular-nums">
                  {inc.openedTimestamp}
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                <Database className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span className="font-label text-label-md">Affected Service:</span>
                <span className="font-mono text-mono-sm text-on-surface">{inc.serviceDetail}</span>
              </div>
            </div>
          </div>

          <div className="border-t border-border pt-gutter-md lg:border-t-0 lg:pt-0 lg:border-l lg:border-border lg:pl-gutter-lg shrink-0">
            <SlaCountdown incident={inc} />
          </div>
        </div>
      </section>

      {/* Agent Pipeline Strip (6-step horizontal stepper) */}
      <section
        aria-label="Agent Pipeline"
        className="bg-surface border border-border rounded-md p-gutter-md"
      >
        <ol className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-[1fr_0.9fr_1fr_1.45fr_0.9fr_1fr] gap-gutter-sm">
          {inc.pipeline.map((step, idx) => {
            if (step.status === 'Completed') {
              return (
                <li
                  key={step.id}
                  className="flex items-center gap-gutter-sm p-2.5 rounded bg-primary-container/50 border border-primary/30"
                >
                  <span className="w-6 h-6 rounded-full bg-primary text-on-primary flex items-center justify-center shrink-0">
                    <Check className="w-3.5 h-3.5" aria-hidden="true" />
                  </span>
                  <div className="flex flex-col min-w-0">
                    <span className="font-label text-label-md text-on-surface truncate">
                      {step.label}
                    </span>
                    <span className="font-label text-label-sm text-primary">Completed</span>
                  </div>
                </li>
              );
            }

            if (step.status === 'Awaiting Approval' || step.status === 'In Progress') {
              return (
                <li
                  key={step.id}
                  aria-current="step"
                  className="flex items-center gap-gutter-sm p-2.5 rounded bg-warning-container border border-warning/40"
                >
                  <span className="relative w-6 h-6 rounded-full bg-warning/20 border border-warning flex items-center justify-center shrink-0">
                    <span className="w-2.5 h-2.5 rounded-full bg-warning animate-pulse" aria-hidden="true" />
                  </span>
                  <div className="flex flex-col min-w-0">
                    <span className="font-label text-label-md text-on-surface truncate">
                      {step.label}
                    </span>
                    <span className="font-label text-label-sm text-warning">{step.status}</span>
                  </div>
                </li>
              );
            }

            if (step.status === 'Failed') {
              return (
                <li
                  key={step.id}
                  aria-current="step"
                  className="flex items-center gap-gutter-sm p-2.5 rounded bg-critical-container border border-critical/40"
                >
                  <span className="w-6 h-6 rounded-full bg-critical/20 border border-critical text-critical flex items-center justify-center shrink-0">
                    <AlertCircle className="w-3.5 h-3.5" aria-hidden="true" />
                  </span>
                  <div className="flex flex-col min-w-0">
                    <span className="font-label text-label-md text-on-surface truncate">
                      {step.label}
                    </span>
                    <span className="font-label text-label-sm text-critical">Halted</span>
                  </div>
                </li>
              );
            }

            return (
              <li
                key={step.id}
                className="flex items-center gap-gutter-sm p-2.5 rounded bg-background border border-border"
              >
                <span className="w-6 h-6 rounded-full bg-surface-elevated border border-border text-on-surface-muted flex items-center justify-center shrink-0 font-mono text-mono-sm">
                  {idx + 1}
                </span>
                <div className="flex flex-col min-w-0">
                  <span className="font-label text-label-md text-on-surface-muted truncate">
                    {step.label}
                  </span>
                  <span className="font-label text-label-sm text-on-surface-muted">Pending</span>
                </div>
              </li>
            );
          })}
        </ol>
      </section>

      {/* Two-Agent AI Analysis Section (Phase 1: Agent 01 -> Agent 02) */}
      <IncidentAnalysisSection incidentId={inc.id} onNotify={pushToast} />

      {/* Main Area: 2 Columns (7/12 Left / 5/12 Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-start">
        {/* Left Column */}
        <div className="lg:col-span-7 flex flex-col gap-gutter-lg min-w-0">
          {/* Agent Timeline */}
          <section
            aria-labelledby="timeline-heading"
            className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md"
          >
            <div className="flex items-center justify-between gap-gutter-md">
              <h2 id="timeline-heading" className="font-headline text-headline-md text-on-surface">
                Agent Timeline
              </h2>
              <span className="font-label text-label-md text-on-surface-muted tabular-nums">
                {inc.timeline.length} {inc.timeline.length === 1 ? 'event' : 'events'}
              </span>
            </div>

            <ol className="relative border-l border-border ml-2.5 pl-gutter-lg flex flex-col gap-gutter-lg">
              {inc.timeline.map((entry) => {
                const dotColor =
                  entry.status === 'critical'
                    ? 'bg-critical'
                    : entry.status === 'warning'
                    ? 'bg-warning animate-pulse'
                    : 'bg-primary';
                const toolTextColor =
                  entry.status === 'critical'
                    ? 'text-critical'
                    : entry.status === 'warning'
                    ? 'text-warning'
                    : 'text-primary hover:text-primary-hover';

                return (
                  <li key={entry.id} className="relative">
                    <span
                      className={`absolute -left-[29px] top-1 w-2.5 h-2.5 rounded-full border-2 border-surface ${dotColor}`}
                      aria-hidden="true"
                    />
                    <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
                      <span className="font-label text-label-lg text-on-surface font-medium">
                        {entry.agent}
                      </span>
                      <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                        {entry.timestamp}
                      </span>
                    </div>
                    <p className="font-body text-body-md text-on-surface-muted mt-1">
                      {entry.summary}
                    </p>
                    <details className="mt-2 group">
                      <summary
                        className={`inline-flex items-center gap-1.5 font-mono text-mono-sm cursor-pointer select-none ${toolTextColor}`}
                      >
                        <Terminal className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>tool call: {entry.toolName}</span>
                      </summary>
                      <pre className="mt-2 p-3 rounded bg-background border border-border font-mono text-mono-md text-on-surface overflow-x-auto whitespace-pre-wrap">
                        {entry.toolCall}
                      </pre>
                    </details>
                  </li>
                );
              })}
            </ol>
          </section>

          {/* Evidence Tabs */}
          <section
            aria-labelledby="evidence-heading"
            className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md"
          >
            <div className="flex flex-wrap items-center justify-between gap-gutter-md border-b border-border pb-3">
              <h2 id="evidence-heading" className="font-headline text-headline-md text-on-surface">
                Evidence
              </h2>
              <div role="tablist" aria-label="Evidence sources" className="flex flex-wrap items-center gap-gutter-xs">
                {(
                  [
                    { id: 'logs', label: 'Logs' },
                    { id: 'metrics', label: 'Metrics' },
                    { id: 'tickets', label: 'Related Tickets' },
                    { id: 'runbooks', label: 'Runbook Excerpts' },
                  ] as const
                ).map((tab) => {
                  const active = activeTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setActiveTab(tab.id)}
                      className={`px-3 py-1.5 rounded border font-label text-label-md transition-colors whitespace-nowrap ${
                        active
                          ? 'bg-primary-container border-primary/30 text-primary'
                          : 'border-transparent text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated'
                      }`}
                    >
                      {tab.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Logs Panel */}
            {activeTab === 'logs' && (
              <div
                role="tabpanel"
                className="bg-background border border-border rounded p-gutter-md font-mono text-mono-md overflow-x-auto flex flex-col gap-1"
              >
                {inc.logs.map((line, i) => {
                  const rowCls =
                    line.level === 'ERROR'
                      ? 'text-critical bg-critical-container/60 px-2 py-1 rounded-sm'
                      : line.level === 'WARN'
                      ? 'text-warning bg-warning-container/60 px-2 py-1 rounded-sm'
                      : 'text-on-surface-muted px-2 py-0.5';
                  return (
                    <div key={`${line.timestamp}-${i}`} className={rowCls}>
                      {line.timestamp} [{line.source}] {line.level.padEnd(5, ' ')} {line.message}
                    </div>
                  );
                })}
              </div>
            )}

            {/* Metrics Panel */}
            {activeTab === 'metrics' && (
              <div role="tabpanel" className="grid grid-cols-1 sm:grid-cols-3 gap-gutter-md">
                {inc.metrics.map((metric) => {
                  const valCls =
                    metric.tone === 'critical'
                      ? 'text-critical'
                      : metric.tone === 'warning'
                      ? 'text-warning'
                      : metric.tone === 'primary'
                      ? 'text-primary'
                      : 'text-on-surface';
                  return (
                    <div
                      key={metric.label}
                      className="p-gutter-md rounded bg-background border border-border"
                    >
                      <span className="font-label text-label-md text-on-surface-muted">
                        {metric.label}
                      </span>
                      <p className={`font-headline text-headline-md tabular-nums mt-1 ${valCls}`}>
                        {metric.value}
                      </p>
                      <span className="font-mono text-mono-sm text-on-surface-muted">
                        {metric.sublabel}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Related Tickets Panel */}
            {activeTab === 'tickets' && (
              <div role="tabpanel" className="flex flex-col gap-gutter-sm">
                {inc.relatedTickets.length === 0 ? (
                  <div className="p-gutter-md rounded bg-background border border-border font-body text-body-sm text-on-surface-muted">
                    No prior matching incidents found in the last 90 days.
                  </div>
                ) : (
                  inc.relatedTickets.map((ticket) => {
                    const existsInStore = incidents.some((i) => i.id === ticket.id);
                    return (
                      <div
                        key={ticket.id}
                        className="p-gutter-md rounded bg-background border border-border flex items-center justify-between gap-gutter-md"
                      >
                        <div>
                          {existsInStore ? (
                            <button
                              type="button"
                              onClick={() => navigate('incident-detail', ticket.id)}
                              className="font-mono text-mono-sm text-primary hover:underline"
                            >
                              {ticket.id}
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => navigate('knowledge-base')}
                              className="font-mono text-mono-sm text-primary hover:underline"
                            >
                              {ticket.id}
                            </button>
                          )}
                          <p className="font-body text-body-md text-on-surface">{ticket.title}</p>
                        </div>
                        <StatusBadge status={ticket.status} />
                      </div>
                    );
                  })
                )}
              </div>
            )}

            {/* Runbook Excerpts Panel */}
            {activeTab === 'runbooks' && (
              <div
                role="tabpanel"
                className="p-gutter-md rounded bg-background border border-border flex flex-col gap-gutter-sm"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => navigate('knowledge-base')}
                    className="font-mono text-mono-sm text-primary hover:underline text-left"
                  >
                    {inc.runbookExcerpt.title}
                  </button>
                  <span className="font-label text-label-md text-on-surface-muted">
                    {inc.runbookExcerpt.matchRate}
                  </span>
                </div>
                <p className="font-body text-body-sm text-on-surface-muted">
                  {inc.runbookExcerpt.summary}
                </p>
              </div>
            )}
          </section>
        </div>

        {/* Right Column */}
        <div className="lg:col-span-5 flex flex-col gap-gutter-lg min-w-0">
          {/* Root-Cause Hypotheses */}
          <section
            aria-labelledby="hypotheses-heading"
            className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md"
          >
            <h2 id="hypotheses-heading" className="font-headline text-headline-md text-on-surface">
              Root-Cause Hypotheses
            </h2>

            <ul className="flex flex-col gap-gutter-md">
              {inc.hypotheses.map((hyp) => {
                const textCls =
                  hyp.tone === 'primary'
                    ? 'text-primary'
                    : hyp.tone === 'warning'
                    ? 'text-warning'
                    : 'text-on-surface-muted';
                const barCls =
                  hyp.tone === 'primary'
                    ? 'bg-primary'
                    : hyp.tone === 'warning'
                    ? 'bg-warning'
                    : 'bg-on-surface-muted';

                return (
                  <li key={hyp.label} className="flex flex-col gap-1.5">
                    <div className="flex items-center justify-between gap-gutter-sm">
                      <span
                        className={`font-body text-body-md ${
                          hyp.tone === 'muted' ? 'text-on-surface-muted' : 'text-on-surface'
                        }`}
                      >
                        {hyp.label}
                      </span>
                      <span className={`font-mono text-mono-sm tabular-nums ${textCls}`}>
                        {hyp.confidence}%
                      </span>
                    </div>
                    <div className="w-full h-2 rounded-full bg-background border border-border overflow-hidden">
                      <div
                        className={`h-full rounded-full ${barCls}`}
                        style={{ width: `${hyp.confidence}%` }}
                      />
                    </div>
                  </li>
                );
              })}
            </ul>
          </section>

          {/* Proposed Remediation Plan */}
          <section
            aria-labelledby="plan-heading"
            className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md"
          >
            <h2 id="plan-heading" className="font-headline text-headline-md text-on-surface">
              Proposed Remediation Plan
            </h2>

            <ol className="flex flex-col gap-gutter-md">
              {inc.remediationPlan.map((step) => {
                const highNeedsReview =
                  step.risk === 'High' && step.requiresApproval && !step.executed;
                return (
                  <li
                    key={step.stepNumber}
                    className={`p-gutter-md rounded bg-background border flex flex-col gap-gutter-sm ${
                      highNeedsReview ? 'border-critical/40' : 'border-border'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
                      <span className="font-label text-label-lg text-on-surface font-medium">
                        {step.title}
                      </span>
                      <RiskBadge risk={step.risk} />
                    </div>
                    <div className="flex flex-wrap items-center gap-gutter-sm text-on-surface-muted">
                      <span className="font-mono text-mono-sm text-on-surface bg-surface px-2 py-0.5 rounded-sm border border-border">
                        {step.tool}
                      </span>
                      <span
                        className={`font-label text-label-md font-medium ${
                          highNeedsReview ? 'text-warning' : 'text-primary'
                        }`}
                      >
                        {step.policyNote}
                      </span>
                    </div>
                    <p className="font-body text-body-sm text-on-surface-muted text-pretty">
                      {step.rollback}
                    </p>
                  </li>
                );
              })}
            </ol>
          </section>

          {/* Sticky Approval Card */}
          {inc.status === 'Awaiting Approval' && inc.approvalGate && (
            <article
              aria-label="Human Approval Required"
              className="sticky bottom-6 z-20 bg-surface border border-warning/40 rounded-md p-gutter-lg flex flex-col gap-gutter-md shadow-xl"
            >
              <header className="flex items-start justify-between gap-gutter-md">
                <div className="flex flex-col gap-1">
                  <span className="font-label text-label-md text-warning uppercase tracking-wider">
                    Approval Gate • Step {inc.approvalGate.stepNumber}
                  </span>
                  <h3 className="font-headline text-title-md text-on-surface">
                    {inc.approvalGate.title}
                  </h3>
                </div>
                <RiskBadge risk={inc.approvalGate.risk} suffix="Risk" />
              </header>

              <p className="font-body text-body-sm text-on-surface-muted">
                {inc.approvalGate.description}
              </p>

              <footer className="flex flex-wrap items-center gap-gutter-sm pt-gutter-sm border-t border-border">
                <button
                  type="button"
                  onClick={() => approveIncidentGate(inc.id)}
                  className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-primary hover:bg-primary-hover text-on-primary transition-colors duration-100 whitespace-nowrap"
                >
                  <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                  <span className="font-label text-label-lg font-medium">Approve</span>
                </button>

                <button
                  type="button"
                  onClick={() => rejectIncidentGate(inc.id)}
                  className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-transparent border border-critical hover:bg-critical-container text-critical transition-colors duration-100 whitespace-nowrap"
                >
                  <span className="font-label text-label-lg font-medium">Reject</span>
                </button>

                <button
                  type="button"
                  onClick={() => requestMoreEvidence(inc.id)}
                  className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-transparent border border-border hover:bg-surface-elevated text-on-surface transition-colors duration-100 whitespace-nowrap"
                >
                  <span className="font-label text-label-lg font-medium">Request more evidence</span>
                </button>
              </footer>
            </article>
          )}
        </div>
      </div>

      {/* Footer Strip: Validation Panel */}
      <section
        aria-labelledby="validation-heading"
        className="bg-surface border border-border rounded-md p-gutter-lg flex flex-wrap items-center justify-between gap-gutter-lg"
      >
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-gutter-sm">
            <h2 id="validation-heading" className="font-headline text-headline-md text-on-surface">
              Validation
            </h2>
            <span
              className={`font-label text-label-md px-2 py-0.5 rounded-full border ${
                inc.validation.verified
                  ? 'bg-primary-container border-primary/30 text-primary'
                  : 'bg-background border-border text-on-surface-muted'
              }`}
            >
              {inc.validation.verified ? 'Verified Post-Execution' : 'Projected Post-Execution'}
            </span>
          </div>
          <p className="font-body text-body-sm text-on-surface-muted">{inc.validation.note}</p>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-lg">
          <div className="flex items-center gap-gutter-md px-gutter-md py-2 rounded bg-background border border-border">
            {inc.validation.pairs.map((pair, idx) => (
              <React.Fragment key={pair.label}>
                {idx > 0 && <div className="h-8 w-px bg-border" aria-hidden="true" />}
                <div className="flex flex-col">
                  <span className="font-label text-label-md text-on-surface-muted">
                    {pair.label}
                  </span>
                  <div className="flex items-center gap-gutter-sm font-mono text-mono-md tabular-nums">
                    <span className={pair.beforeTone === 'critical' ? 'text-critical' : 'text-warning'}>
                      {pair.before}
                    </span>
                    <ArrowRight className="w-3.5 h-3.5 text-on-surface-muted" aria-hidden="true" />
                    <span className="text-primary font-medium">{pair.after}</span>
                  </div>
                </div>
              </React.Fragment>
            ))}
          </div>

          <button
            type="button"
            onClick={() => void handleOpenSummary()}
            className="inline-flex items-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-transparent border border-border hover:bg-surface-elevated text-on-surface transition-colors duration-100 whitespace-nowrap"
          >
            <FileText className="w-4 h-4 text-primary" aria-hidden="true" />
            <span className="font-label text-label-lg font-medium">Generate Incident Summary</span>
          </button>
        </div>
      </section>

      {/* Executive Summary Modal */}
      {summaryModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="summary-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
        >
          <div className="w-full max-w-2xl rounded-md bg-surface border border-border shadow-2xl overflow-hidden flex flex-col max-h-[85vh]">
            <header className="px-gutter-lg py-gutter-md border-b border-border flex items-center justify-between gap-4">
              <div>
                <span className="font-mono text-mono-sm text-primary">{inc.id}</span>
                <h2 id="summary-modal-title" className="font-headline text-headline-md text-on-surface">
                  Executive Incident Summary
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setSummaryModalOpen(false)}
                aria-label="Close summary modal"
                className="p-1.5 rounded border border-border text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated"
              >
                <X className="w-4 h-4" />
              </button>
            </header>

            <div className="p-gutter-lg overflow-y-auto">
              <pre className="p-4 rounded bg-background border border-border font-mono text-mono-sm text-on-surface whitespace-pre-wrap leading-relaxed">
                {summaryLoading && !remoteSummary ? 'Generating executive summary…' : activeReportText}
              </pre>
            </div>

            <footer className="px-gutter-lg py-gutter-md border-t border-border flex flex-wrap items-center justify-end gap-gutter-sm">
              <button
                type="button"
                onClick={handleCopySummary}
                className="inline-flex items-center gap-1.5 px-gutter-md py-gutter-sm rounded border border-border hover:bg-surface-elevated font-label text-label-lg text-on-surface"
              >
                <Copy className="w-4 h-4 text-on-surface-muted" aria-hidden="true" />
                Copy Summary
              </button>
              <button
                type="button"
                onClick={handleExportReport}
                className="inline-flex items-center gap-1.5 px-gutter-md py-gutter-sm rounded bg-primary hover:bg-primary-hover font-label text-label-lg text-on-primary font-medium"
              >
                <Download className="w-4 h-4" aria-hidden="true" />
                Download Markdown
              </button>
            </footer>
          </div>
        </div>
      )}
    </ConsoleShell>
  );
};
