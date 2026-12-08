import React, { useMemo, useState } from 'react';
import {
  ArrowUpRight,
  Check,
  CheckCircle2,
  ChevronRight,
  Clock,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { RiskBadge } from '../components/Badges';
import { ConsoleShell } from '../components/ConsoleShell';
import { useAegis } from '../context/AegisContext';

type RiskFilter = 'all' | 'High' | 'Medium';

export const ApprovalQueuePage: React.FC = () => {
  const { approvals, pendingApprovalsCount, approveApproval, rejectApproval, navigate } =
    useAegis();
  const [filter, setFilter] = useState<RiskFilter>('all');
  const [notes, setNotes] = useState<Record<string, string>>({});

  const filteredApprovals = useMemo(() => {
    if (filter === 'all') return approvals;
    return approvals.filter((a) => a.risk === filter);
  }, [approvals, filter]);

  return (
    <ConsoleShell activeNav="approvals">
      {/* Top Header Row */}
      <section
        aria-label="Pending Approvals Header"
        className="flex flex-wrap items-center justify-between gap-gutter-md"
      >
        <div className="flex items-center gap-gutter-sm">
          <h1 className="font-headline text-headline-lg text-on-surface">Pending Approvals</h1>
          <span className="inline-flex items-center justify-center min-w-[28px] h-7 px-2.5 rounded-full bg-warning-container border border-warning/30 text-on-warning-container">
            <span className="font-mono text-mono-sm tabular-nums">{pendingApprovalsCount}</span>
          </span>
        </div>

        <div role="group" aria-label="Filter approvals by risk" className="flex items-center gap-gutter-xs">
          {(['all', 'High', 'Medium'] as const).map((tier) => {
            const active = filter === tier;
            return (
              <button
                key={tier}
                type="button"
                aria-pressed={active}
                onClick={() => setFilter(tier)}
                className={`px-3.5 py-1.5 rounded-full border font-label text-label-md transition-colors duration-100 whitespace-nowrap ${
                  active
                    ? 'bg-primary-container border-primary/30 text-primary'
                    : 'bg-surface border-border text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated'
                }`}
              >
                {tier === 'all' ? 'All' : tier}
              </button>
            );
          })}
        </div>
      </section>

      {/* Main 2-Column Area */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-start">
        {/* Left Column: Approval Cards */}
        <section aria-label="Approval Requests" className="lg:col-span-8 flex flex-col gap-gutter-md">
          {filteredApprovals.length === 0 ? (
            <div className="bg-surface border border-border rounded-md p-gutter-xl text-center flex flex-col items-center gap-gutter-md">
              <div className="w-12 h-12 rounded-full bg-primary-container border border-primary/30 text-primary flex items-center justify-center">
                <CheckCircle2 className="w-6 h-6" aria-hidden="true" />
              </div>
              <div className="flex flex-col gap-1 max-w-md">
                <h2 className="font-headline text-headline-md text-on-surface">
                  {filter === 'all'
                    ? 'All approval gates cleared'
                    : `No ${filter} risk approvals pending`}
                </h2>
                <p className="font-body text-body-sm text-on-surface-muted">
                  High-risk remediation actions appear here whenever an autonomous plan requires
                  human operator sign-off.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-gutter-sm">
                {filter !== 'all' && (
                  <button
                    type="button"
                    onClick={() => setFilter('all')}
                    className="px-gutter-md py-gutter-sm rounded border border-border hover:bg-surface-elevated font-label text-label-lg text-on-surface"
                  >
                    Show All Pending
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => navigate('simulator')}
                  className="px-gutter-md py-gutter-sm rounded bg-primary hover:bg-primary-hover font-label text-label-lg text-on-primary font-medium"
                >
                  Trigger Incident in Simulator
                </button>
              </div>
            </div>
          ) : (
            filteredApprovals.map((item) => {
              const isHigh = item.risk === 'High';
              return (
                <article
                  key={item.id}
                  className={`bg-surface rounded-md p-gutter-lg flex flex-col gap-gutter-md border ${
                    isHigh ? 'border-critical/40' : 'border-warning/40'
                  }`}
                >
                  <header className="flex flex-wrap items-start justify-between gap-gutter-md">
                    <div className="flex flex-col gap-1.5">
                      <div className="flex flex-wrap items-center gap-gutter-sm">
                        <RiskBadge risk={item.risk} suffix="Risk" />
                        <button
                          type="button"
                          onClick={() => navigate('incident-detail', item.incidentId)}
                          className="inline-flex items-center gap-1 font-mono text-mono-sm text-primary hover:text-primary-hover transition-colors"
                        >
                          <span>{item.incidentId}</span>
                          <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                        <span className="font-mono text-mono-sm text-on-surface-muted">
                          agent: {item.agentId}
                        </span>
                      </div>
                      <h2 className="font-headline text-title-md text-on-surface font-semibold">
                        {item.title}
                      </h2>
                    </div>

                    <span
                      className={`inline-flex items-center gap-1.5 font-mono text-mono-sm shrink-0 tabular-nums ${
                        isHigh ? 'text-warning' : 'text-on-surface-muted'
                      }`}
                    >
                      <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                      {item.requestedAgo}
                    </span>
                  </header>

                  <p className="font-body text-body-md text-on-surface-muted line-clamp-2">
                    {item.summary}
                  </p>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-md p-gutter-md rounded bg-background border border-border">
                    <div className="flex flex-col gap-1">
                      <span className="font-label text-label-md text-on-surface-muted">
                        Expected Impact
                      </span>
                      <span className="font-body text-body-sm text-on-surface">
                        {item.expectedImpact}
                      </span>
                    </div>
                    <div className="flex flex-col gap-1">
                      <span className="font-label text-label-md text-on-surface-muted">
                        Rollback Plan
                      </span>
                      <span className="font-body text-body-sm text-on-surface">
                        {item.rollbackPlan}{' '}
                        {item.rollbackCode && (
                          <span className="font-mono text-mono-sm text-on-surface-muted">
                            {item.rollbackCode}
                          </span>
                        )}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-col gap-2 pt-gutter-sm border-t border-border">
                    <input
                      type="text"
                      value={notes[item.id] ?? ''}
                      onChange={(e) => setNotes((prev) => ({ ...prev, [item.id]: e.target.value }))}
                      placeholder="Optional operator rationale recorded to SHA-256 audit log…"
                      aria-label={`Operator rationale for ${item.incidentId}`}
                      className="w-full px-3 py-1.5 rounded bg-background border border-border font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
                    />
                  </div>

                  <footer className="flex flex-wrap items-center justify-between gap-gutter-md">
                    <div className="flex flex-wrap items-center gap-gutter-sm">
                      <button
                        type="button"
                        onClick={() => approveApproval(item.id, notes[item.id] || '')}
                        className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-primary hover:bg-primary-hover text-on-primary transition-colors duration-100 whitespace-nowrap"
                      >
                        <ShieldCheck className="w-4 h-4" aria-hidden="true" />
                        <span className="font-label text-label-lg font-medium">Approve</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => rejectApproval(item.id, notes[item.id] || '')}
                        className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-transparent border border-critical hover:bg-critical-container text-critical transition-colors duration-100 whitespace-nowrap"
                      >
                        <span className="font-label text-label-lg font-medium">Reject</span>
                      </button>
                    </div>

                    <button
                      type="button"
                      onClick={() => navigate('incident-detail', item.incidentId)}
                      className="inline-flex items-center gap-1.5 font-label text-label-lg text-primary hover:text-primary-hover transition-colors whitespace-nowrap"
                    >
                      <span>View Evidence</span>
                      <ChevronRight className="w-4 h-4" aria-hidden="true" />
                    </button>
                  </footer>
                </article>
              );
            })
          )}
        </section>

        {/* Right Side Panel: Approval Policy Card */}
        <aside
          aria-labelledby="policy-heading"
          className="lg:col-span-4 bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md sticky top-24"
        >
          <header className="flex items-center gap-gutter-sm border-b border-border pb-gutter-md">
            <div className="p-2 rounded bg-primary-container border border-primary/30 text-primary shrink-0">
              <Shield className="w-4 h-4" aria-hidden="true" />
            </div>
            <div>
              <h2 id="policy-heading" className="font-headline text-headline-md text-on-surface">
                Approval Policy
              </h2>
              <p className="font-label text-label-md text-on-surface-muted">
                Active guardrails for autonomous execution
              </p>
            </div>
          </header>

          <ul className="flex flex-col gap-gutter-md">
            <li className="flex items-start gap-gutter-sm">
              <span className="mt-0.5 w-5 h-5 rounded-full bg-primary-container border border-primary/30 text-primary flex items-center justify-center shrink-0">
                <Check className="w-3 h-3" aria-hidden="true" />
              </span>
              <div className="flex flex-col gap-0.5">
                <span className="font-body text-body-md text-on-surface">
                  Read-only actions run automatically
                </span>
                <span className="font-body text-body-sm text-on-surface-muted">
                  Log tailing, metric queries, and host inspection execute without delay.
                </span>
              </div>
            </li>

            <li className="flex items-start gap-gutter-sm">
              <span className="mt-0.5 w-5 h-5 rounded-full bg-primary-container border border-primary/30 text-primary flex items-center justify-center shrink-0">
                <Check className="w-3 h-3" aria-hidden="true" />
              </span>
              <div className="flex flex-col gap-0.5">
                <span className="font-body text-body-md text-on-surface">
                  Low-risk actions run under policy
                </span>
                <span className="font-body text-body-sm text-on-surface-muted">
                  Pre-approved runbook steps with verified snapshots run autonomously.
                </span>
              </div>
            </li>

            <li className="flex items-start gap-gutter-sm">
              <span className="mt-0.5 w-5 h-5 rounded-full bg-primary-container border border-primary/30 text-primary flex items-center justify-center shrink-0">
                <Check className="w-3 h-3" aria-hidden="true" />
              </span>
              <div className="flex flex-col gap-0.5">
                <span className="font-body text-body-md text-on-surface">
                  High-impact actions always need a human
                </span>
                <span className="font-body text-body-sm text-on-surface-muted">
                  Service restarts, data purges, and production rollbacks pause for operator
                  sign-off.
                </span>
              </div>
            </li>
          </ul>

          <div className="p-3 rounded bg-background border border-border flex items-center justify-between gap-gutter-sm mt-gutter-xs">
            <span className="font-label text-label-md text-on-surface-muted">Policy Version</span>
            <span className="font-mono text-mono-sm text-primary">v2.4-strict</span>
          </div>
        </aside>
      </div>
    </ConsoleShell>
  );
};
