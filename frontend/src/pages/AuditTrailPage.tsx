import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  Lock,
  RefreshCw,
  Search,
} from 'lucide-react';
import { ConsoleShell } from '../components/ConsoleShell';
import { useAegis } from '../context/AegisContext';
import { apiFetch } from '../services/apiClient';
import { AuditEventType, AuditResult } from '../types/aegis';

export const AuditTrailPage: React.FC = () => {
  const {
    auditEvents,
    totalAuditCount,
    headHash,
    integrityVerified,
    verifyAuditChain,
    navigate,
    pushToast,
  } = useAegis();
  const [verifying, setVerifying] = useState(false);

  const [query, setQuery] = useState('');
  const [agentFilter, setAgentFilter] = useState('all');
  const [typeFilter, setTypeFilter] = useState('all');
  const [riskFilter, setRiskFilter] = useState('all');
  const [dateRange, setDateRange] = useState('30d');
  const [page, setPage] = useState(1);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({
    evt_98412: true,
  });

  const pageSize = 10;

  const filteredEvents = useMemo(() => {
    const q = query.trim().toLowerCase();
    return auditEvents.filter((ev) => {
      if (q) {
        const match =
          ev.id.toLowerCase().includes(q) ||
          ev.incidentId.toLowerCase().includes(q) ||
          ev.details.toLowerCase().includes(q) ||
          ev.actor.toLowerCase().includes(q);
        if (!match) return false;
      }
      if (agentFilter !== 'all' && ev.agentKey !== agentFilter) return false;
      if (typeFilter !== 'all') {
        const typeMap: Record<string, AuditEventType> = {
          evidence: 'Evidence',
          decision: 'Decision',
          'tool-call': 'Tool Call',
          approval: 'Approval',
          outcome: 'Outcome',
        };
        if (ev.eventType !== typeMap[typeFilter]) return false;
      }
      if (riskFilter !== 'all' && ev.risk.toLowerCase() !== riskFilter) return false;
      if (dateRange === '24h' && ev.dateBucket !== '24h') return false;
      if (dateRange === '7d' && ev.dateBucket === '30d') return false;
      return true;
    });
  }, [agentFilter, auditEvents, dateRange, query, riskFilter, typeFilter]);

  const isUnfiltered =
    !query.trim() &&
    agentFilter === 'all' &&
    typeFilter === 'all' &&
    riskFilter === 'all' &&
    dateRange === '30d';

  const totalPages = Math.max(1, Math.ceil(filteredEvents.length / pageSize));
  const currentPage = Math.min(page, totalPages);
  const visibleEvents = filteredEvents.slice(
    (currentPage - 1) * pageSize,
    currentPage * pageSize
  );

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleExportCsv = async () => {
    if (isUnfiltered) {
      try {
        const res = await apiFetch('/api/audit/export.csv');
        if (!res.ok) throw new Error('Export denied');
        const text = await res.text();
        const blob = new Blob([text], { type: 'text/csv;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'aegisops-audit-trail.csv';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        pushToast('CSV exported', `Downloaded ${totalAuditCount} hash-chained audit events.`, 'primary');
      } catch {
        pushToast('Export failed', 'Could not export authenticated CSV audit trail.', 'critical');
      }
      return;
    }
    const header = ['Event ID', 'Timestamp', 'Incident', 'Agent', 'Event Type', 'Risk', 'Details', 'Actor', 'Result'];
    const rows = filteredEvents.map((ev) => [
      ev.id,
      ev.timestamp,
      ev.incidentId,
      ev.agent,
      ev.eventType,
      ev.risk,
      `"${ev.details.replace(/"/g, '""')}"`,
      ev.actor,
      ev.result,
    ]);
    const csv = [header.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegisops-audit-trail.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    pushToast('CSV exported', `Downloaded ${filteredEvents.length} audit events.`, 'primary');
  };

  const eventTypeBadgeClass = (type: AuditEventType) => {
    switch (type) {
      case 'Approval':
        return 'bg-warning-container border-warning/30 text-on-warning-container';
      case 'Tool Call':
      case 'Outcome':
        return 'bg-primary-container border-primary/30 text-on-primary-container';
      default:
        return 'bg-surface-elevated border-border text-on-surface';
    }
  };

  const resultBadgeClass = (result: AuditResult) => {
    switch (result) {
      case 'Success':
        return 'bg-primary-container border-primary/30 text-on-primary-container';
      case 'Blocked':
        return 'bg-warning-container border-warning/30 text-on-warning-container';
      case 'Failed':
        return 'bg-critical-container border-critical/30 text-on-critical-container';
    }
  };

  const displayTotal = isUnfiltered ? totalAuditCount : filteredEvents.length;
  const rangeStart = filteredEvents.length === 0 ? 0 : (currentPage - 1) * pageSize + 1;
  const rangeEnd = Math.min(currentPage * pageSize, filteredEvents.length);

  return (
    <ConsoleShell activeNav="audit-trail">
      {/* Top Header & Filter Controls */}
      <section aria-label="Audit Trail Controls" className="flex flex-col gap-gutter-md">
        <div className="flex flex-wrap items-center justify-between gap-gutter-md">
          <h1 className="font-headline text-headline-lg text-on-surface">Audit Trail</h1>

          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-transparent border border-border hover:bg-surface-elevated text-on-surface transition-colors duration-100 whitespace-nowrap"
          >
            <Download className="w-4 h-4 text-on-surface-muted" aria-hidden="true" />
            <span className="font-label text-label-lg">Export CSV</span>
          </button>
        </div>

        <div className="bg-surface border border-border rounded-md p-gutter-md flex flex-wrap items-center gap-gutter-sm">
          <div className="relative flex-1 min-w-[220px]">
            <Search
              className="w-4 h-4 text-on-surface-muted absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setPage(1);
              }}
              placeholder="Search events, incident IDs, or actors..."
              aria-label="Search audit events"
              className="w-full pl-9 pr-3 py-1.5 rounded bg-background border border-border font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
            />
          </div>

          <select
            aria-label="Filter by Agent"
            value={agentFilter}
            onChange={(e) => {
              setAgentFilter(e.target.value);
              setPage(1);
            }}
            className="px-3 py-1.5 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
          >
            <option value="all">Agent: All</option>
            <option value="orchestrator">Orchestrator</option>
            <option value="triage">Triage</option>
            <option value="investigation">Investigation</option>
            <option value="planner">Planner</option>
            <option value="executor">Executor</option>
            <option value="validation">Validation</option>
          </select>

          <select
            aria-label="Filter by Event Type"
            value={typeFilter}
            onChange={(e) => {
              setTypeFilter(e.target.value);
              setPage(1);
            }}
            className="px-3 py-1.5 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
          >
            <option value="all">Event Type: All</option>
            <option value="evidence">Evidence</option>
            <option value="decision">Decision</option>
            <option value="tool-call">Tool Call</option>
            <option value="approval">Approval</option>
            <option value="outcome">Outcome</option>
          </select>

          <select
            aria-label="Filter by Risk"
            value={riskFilter}
            onChange={(e) => {
              setRiskFilter(e.target.value);
              setPage(1);
            }}
            className="px-3 py-1.5 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
          >
            <option value="all">Risk: All</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
          </select>

          <select
            aria-label="Date range"
            value={dateRange}
            onChange={(e) => {
              setDateRange(e.target.value);
              setPage(1);
            }}
            className="px-3 py-1.5 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
          >
            <option value="30d">Last 30 days</option>
            <option value="7d">Last 7 days</option>
            <option value="24h">Last 24 hours</option>
          </select>
        </div>
      </section>

      {/* Main Area: Audit Data Table + Right-Side Integrity Card */}
      <div className="grid grid-cols-1 xl:grid-cols-[1fr_260px] gap-gutter-lg items-start">
        <section
          aria-label="Audit Events Table"
          className="bg-surface border border-border rounded-md overflow-hidden min-w-0"
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 z-10 bg-surface border-b border-border">
                <tr>
                  <th scope="col" className="w-8 pl-gutter-md py-3" />
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Timestamp
                    </span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Incident
                    </span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">Agent</span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Event Type
                    </span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Details
                    </span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">Actor</span>
                  </th>
                  <th
                    scope="col"
                    className="px-gutter-md py-3 text-on-surface-muted text-right whitespace-nowrap"
                  >
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Result
                    </span>
                  </th>
                </tr>
              </thead>

              <tbody className="divide-y divide-border">
                {visibleEvents.length === 0 ? (
                  <tr>
                    <td
                      colSpan={8}
                      className="px-gutter-lg py-10 text-center font-body text-body-md text-on-surface-muted"
                    >
                      No audit events match the active filters.
                    </td>
                  </tr>
                ) : (
                  visibleEvents.map((ev) => {
                    const expanded = Boolean(expandedIds[ev.id]);
                    return (
                      <React.Fragment key={ev.id}>
                        <tr
                          onClick={() => toggleExpand(ev.id)}
                          className="hover:bg-surface-elevated transition-colors duration-100 cursor-pointer"
                        >
                          <td className="pl-gutter-md py-3">
                            {expanded ? (
                              <ChevronDown
                                className="w-4 h-4 text-primary"
                                aria-hidden="true"
                              />
                            ) : (
                              <ChevronRight
                                className="w-4 h-4 text-on-surface-muted"
                                aria-hidden="true"
                              />
                            )}
                          </td>
                          <td className="px-3 py-3 whitespace-nowrap">
                            <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                              {ev.timestamp}
                            </span>
                          </td>
                          <td className="px-3 py-3 whitespace-nowrap">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                navigate('incident-detail', ev.incidentId);
                              }}
                              className="font-mono text-mono-sm text-primary hover:underline"
                            >
                              {ev.incidentId}
                            </button>
                          </td>
                          <td className="px-3 py-3 whitespace-nowrap">
                            <span className="font-body text-body-sm text-on-surface">
                              {ev.agent}
                            </span>
                          </td>
                          <td className="px-3 py-3 whitespace-nowrap">
                            <span
                              className={`px-2 py-0.5 rounded-full border font-label text-label-sm whitespace-nowrap ${eventTypeBadgeClass(
                                ev.eventType
                              )}`}
                            >
                              {ev.eventType}
                            </span>
                          </td>
                          <td className="px-3 py-3">
                            <span className="font-body text-body-sm text-on-surface">
                              {ev.details}
                            </span>
                          </td>
                          <td className="px-3 py-3 whitespace-nowrap">
                            <span className="font-mono text-mono-sm text-on-surface-muted">
                              {ev.actor}
                            </span>
                          </td>
                          <td className="px-gutter-md py-3 whitespace-nowrap text-right">
                            <span
                              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full border font-label text-label-sm ${resultBadgeClass(
                                ev.result
                              )}`}
                            >
                              {ev.result}
                            </span>
                          </td>
                        </tr>

                        {expanded && (
                          <tr className="bg-background">
                            <td colSpan={8} className="px-gutter-lg py-3 border-t border-border">
                              <pre className="font-mono text-mono-sm text-on-surface overflow-x-auto">
                                {JSON.stringify(ev.payload, null, 2)}
                              </pre>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination Footer */}
          <footer className="px-gutter-lg py-3 border-t border-border flex flex-wrap items-center justify-between gap-gutter-md">
            <span className="font-label text-label-md text-on-surface-muted tabular-nums">
              Showing {rangeStart}–{rangeEnd} of {displayTotal.toLocaleString()} events
            </span>
            <nav aria-label="Pagination" className="flex items-center gap-1">
              <button
                type="button"
                disabled={currentPage <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-2.5 py-1 rounded border border-border text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated disabled:opacity-40 disabled:cursor-not-allowed font-label text-label-md"
              >
                Previous
              </button>
              {Array.from({ length: totalPages }, (_, idx) => idx + 1).map((pg) => (
                <button
                  key={pg}
                  type="button"
                  aria-current={pg === currentPage ? 'page' : undefined}
                  onClick={() => setPage(pg)}
                  className={`px-2.5 py-1 rounded border font-mono text-mono-sm ${
                    pg === currentPage
                      ? 'bg-primary-container border-primary/30 text-primary'
                      : 'border-border text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated'
                  }`}
                >
                  {pg}
                </button>
              ))}
              <button
                type="button"
                disabled={currentPage >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="px-2.5 py-1 rounded border border-border text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated disabled:opacity-40 disabled:cursor-not-allowed font-label text-label-md"
              >
                Next
              </button>
            </nav>
          </footer>
        </section>

        {/* Right Side: Integrity Card */}
        <aside
          aria-labelledby="integrity-heading"
          className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md sticky top-6"
        >
          <header className="flex items-center gap-gutter-sm">
            <div className="p-2 rounded bg-primary-container border border-primary/30 text-primary shrink-0">
              <Lock className="w-4 h-4" aria-hidden="true" />
            </div>
            <h2 id="integrity-heading" className="font-headline text-headline-md text-on-surface">
              Integrity
            </h2>
          </header>

          <p className="font-body text-body-md text-on-surface tabular-nums">
            Immutable log, {totalAuditCount.toLocaleString()} events
          </p>

          <div className="p-3 rounded bg-background border border-border flex flex-col gap-2">
            <div className="flex items-center justify-between">
              <span className="font-label text-label-md text-on-surface-muted">Hash Chain</span>
              {integrityVerified ? (
                <span className="inline-flex items-center gap-1 font-label text-label-md text-primary">
                  <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                  Verified
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 font-label text-label-md text-critical">
                  <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                  Mismatch
                </span>
              )}
            </div>
            <div className="flex items-center justify-between">
              <span className="font-label text-label-md text-on-surface-muted">Head SHA-256</span>
              <span className="font-mono text-mono-sm text-on-surface">{headHash}</span>
            </div>
          </div>

          <button
            type="button"
            disabled={verifying}
            onClick={async () => {
              setVerifying(true);
              await verifyAuditChain();
              setVerifying(false);
            }}
            className="w-full inline-flex items-center justify-center gap-gutter-sm px-3 py-2 rounded bg-transparent border border-border hover:bg-surface-elevated text-on-surface disabled:opacity-60 font-label text-label-md transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{verifying ? 'Verifying Chain…' : 'Verify Hash Chain'}</span>
          </button>
        </aside>
      </div>
    </ConsoleShell>
  );
};
