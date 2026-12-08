import React, { useMemo, useState } from 'react';
import { Columns3, MoreHorizontal, Plus, Search, Table2 } from 'lucide-react';
import { SeverityBadge, StatusBadge } from '../components/Badges';
import { ConsoleShell } from '../components/ConsoleShell';
import { useAegis } from '../context/AegisContext';
import { IncidentStatus } from '../types/aegis';

export const IncidentsPage: React.FC = () => {
  const { incidents, navigate, escalateIncident, approveIncidentGate } = useAegis();

  const [viewMode, setViewMode] = useState<'table' | 'board'>('table');
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [serviceFilter, setServiceFilter] = useState<string>('all');
  const [agentFilter, setAgentFilter] = useState<string>('all');
  const [dateFilter, setDateFilter] = useState<string>('30d');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [openMenuId, setOpenMenuId] = useState<string | null>(null);

  const filteredIncidents = useMemo(() => {
    return incidents.filter((inc) => {
      if (search.trim()) {
        const q = search.trim().toLowerCase();
        const hit =
          inc.id.toLowerCase().includes(q) ||
          inc.title.toLowerCase().includes(q) ||
          inc.service.toLowerCase().includes(q);
        if (!hit) return false;
      }
      if (statusFilter !== 'all' && inc.status !== statusFilter) return false;
      if (severityFilter !== 'all' && inc.severity !== severityFilter) return false;
      if (serviceFilter !== 'all' && inc.service !== serviceFilter) return false;
      if (agentFilter !== 'all' && inc.assignedAgentId !== agentFilter) return false;
      if (dateFilter === '24h' && inc.dateBucket !== '24h') return false;
      if (dateFilter === '7d' && inc.dateBucket === '30d') return false;
      return true;
    });
  }, [incidents, search, statusFilter, severityFilter, serviceFilter, agentFilter, dateFilter]);

  const counts = useMemo(() => {
    const investigatingDelta =
      incidents.filter((i) => i.status === 'Investigating').length - 2;
    const awaitingCount = incidents.filter((i) => i.status === 'Awaiting Approval').length;
    const resolvedDelta =
      incidents.filter((i) => i.status === 'Resolved').length - 4;
    const escalatedDelta =
      incidents.filter((i) => i.status === 'Escalated').length - 1;
    const rolledBackDelta =
      incidents.filter((i) => i.status === 'Rolled Back').length - 1;

    return {
      total: 128 + (incidents.length - 10),
      investigating: Math.max(0, 12 + investigatingDelta),
      awaiting: awaitingCount,
      resolved: Math.max(0, 104 + resolvedDelta),
      escalated: Math.max(0, 5 + escalatedDelta),
      rolledBack: Math.max(0, 4 + rolledBackDelta),
    };
  }, [incidents]);

  const clearFilters = () => {
    setSearch('');
    setStatusFilter('all');
    setSeverityFilter('all');
    setServiceFilter('all');
    setAgentFilter('all');
    setDateFilter('30d');
  };

  const toggleAllSelected = (checked: boolean) => {
    setSelectedIds(checked ? filteredIncidents.map((i) => i.id) : []);
  };

  const toggleRowSelected = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const servicesList = useMemo(
    () => Array.from(new Set(incidents.map((i) => i.service))),
    [incidents]
  );

  const boardColumns: Array<{
    status: IncidentStatus;
    title: string;
    dotColor: string;
    titleTone: string;
    badgeTone: string;
    count: number;
  }> = [
    {
      status: 'Investigating',
      title: 'Investigating',
      dotColor: 'bg-warning',
      titleTone: 'text-on-surface',
      badgeTone: 'bg-warning-container border-warning/30 text-on-warning-container',
      count: counts.investigating,
    },
    {
      status: 'Awaiting Approval',
      title: 'Awaiting Approval',
      dotColor: 'bg-warning animate-pulse',
      titleTone: 'text-warning',
      badgeTone: 'bg-warning-container border-warning/30 text-on-warning-container',
      count: counts.awaiting,
    },
    {
      status: 'Resolved',
      title: 'Resolved',
      dotColor: 'bg-primary',
      titleTone: 'text-primary',
      badgeTone: 'bg-primary-container border-primary/30 text-on-primary-container',
      count: counts.resolved,
    },
    {
      status: 'Escalated',
      title: 'Escalated',
      dotColor: 'bg-critical',
      titleTone: 'text-critical',
      badgeTone: 'bg-critical-container border-critical/30 text-on-critical-container',
      count: counts.escalated,
    },
  ];

  return (
    <ConsoleShell activeNav="incidents">
      {/* HEADER */}
      <section
        aria-label="Incidents Header"
        className="flex flex-wrap items-center justify-between gap-gutter-md"
      >
        <div className="flex items-center gap-gutter-sm">
          <h1 className="font-headline text-headline-lg text-on-surface">Incidents</h1>
          <span className="inline-flex items-center px-2.5 py-0.5 rounded-full bg-surface border border-border text-on-surface-muted">
            <span className="font-mono text-mono-sm tabular-nums">{counts.total} total</span>
          </span>
        </div>

        <button
          type="button"
          onClick={() => navigate('simulator')}
          className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-primary hover:bg-primary-hover text-on-primary transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary whitespace-nowrap"
        >
          <Plus className="w-4 h-4" aria-hidden="true" />
          <span className="font-label text-label-lg">Simulate Incident</span>
        </button>
      </section>

      {/* FILTER BAR */}
      <section
        aria-label="Incident Filters"
        className="bg-surface border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm"
      >
        <div className="flex flex-wrap items-center gap-gutter-sm">
          <div className="relative flex-1 min-w-[220px]">
            <Search
              className="w-4 h-4 text-on-surface-muted absolute left-3 top-1/2 -translate-y-1/2"
              aria-hidden="true"
            />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search by ID, title or service"
              aria-label="Search by ID, title or service"
              className="w-full pl-9 pr-3 py-1.5 rounded bg-background border border-border font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
            />
          </div>

          <select
            aria-label="Filter by Status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
          >
            <option value="all">Status: All</option>
            <option value="Investigating">Investigating</option>
            <option value="Awaiting Approval">Awaiting Approval</option>
            <option value="Resolved">Resolved</option>
            <option value="Rolled Back">Rolled Back</option>
            <option value="Escalated">Escalated</option>
          </select>

          <select
            aria-label="Filter by Severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
          >
            <option value="all">Severity: All</option>
            <option value="Low">Low</option>
            <option value="Medium">Medium</option>
            <option value="High">High</option>
            <option value="Critical">Critical</option>
          </select>

          {viewMode === 'table' && (
            <select
              aria-label="Filter by Service"
              value={serviceFilter}
              onChange={(e) => setServiceFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
            >
              <option value="all">Service: All</option>
              {servicesList.map((svc) => (
                <option key={svc} value={svc}>
                  {svc}
                </option>
              ))}
            </select>
          )}

          <select
            aria-label="Filter by Assigned Agent"
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
            className="px-2.5 py-1.5 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
          >
            <option value="all">Agent: All</option>
            <option value="orchestrator">Orchestrator</option>
            <option value="triage">Triage &amp; Correlation</option>
            <option value="investigation">Investigation &amp; RCA</option>
            <option value="planner">Remediation Planner</option>
            <option value="executor">Executor</option>
            <option value="validation">Validation &amp; Reporting</option>
          </select>

          {viewMode === 'table' && (
            <select
              aria-label="Filter by Date range"
              value={dateFilter}
              onChange={(e) => setDateFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
            >
              <option value="24h">Last 24 hours</option>
              <option value="7d">Last 7 days</option>
              <option value="30d">Last 30 days</option>
            </select>
          )}

          <button
            type="button"
            onClick={clearFilters}
            className="px-2.5 py-1.5 font-label text-label-md text-on-surface-muted hover:text-on-surface transition-colors whitespace-nowrap"
          >
            Clear filters
          </button>

          {/* Table / Board View Toggle */}
          <div
            role="group"
            aria-label="View mode"
            className="inline-flex items-center p-0.5 rounded bg-background border border-border ml-auto"
          >
            <button
              type="button"
              onClick={() => setViewMode('table')}
              aria-pressed={viewMode === 'table'}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-sm font-label text-label-md transition-colors whitespace-nowrap ${
                viewMode === 'table'
                  ? 'bg-primary-container text-primary'
                  : 'text-on-surface-muted hover:text-on-surface'
              }`}
            >
              <Table2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Table</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('board')}
              aria-pressed={viewMode === 'board'}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-sm font-label text-label-md transition-colors whitespace-nowrap ${
                viewMode === 'board'
                  ? 'bg-primary-container text-primary'
                  : 'text-on-surface-muted hover:text-on-surface'
              }`}
            >
              <Columns3 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Board</span>
            </button>
          </div>
        </div>
      </section>

      {/* SUMMARY CHIPS */}
      {viewMode === 'table' && (
        <section aria-label="Status Summary" className="flex flex-wrap items-center gap-gutter-sm">
          <button
            type="button"
            onClick={() => setStatusFilter('all')}
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full border font-label text-label-md transition-colors ${
              statusFilter === 'all'
                ? 'bg-surface-elevated border-primary/50 text-on-surface'
                : 'bg-surface border-border text-on-surface hover:bg-surface-elevated'
            }`}
          >
            <span>All</span>
            <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
              {counts.total}
            </span>
          </button>

          <button
            type="button"
            onClick={() =>
              setStatusFilter(statusFilter === 'Investigating' ? 'all' : 'Investigating')
            }
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full border font-label text-label-md transition-colors ${
              statusFilter === 'Investigating'
                ? 'bg-warning-container border-warning text-on-warning-container'
                : 'bg-warning-container border-warning/30 text-on-warning-container hover:border-warning/60'
            }`}
          >
            <span className="w-1.5 h-1.5 rounded-full bg-warning" aria-hidden="true" />
            <span>Investigating</span>
            <span className="font-mono text-mono-sm tabular-nums">{counts.investigating}</span>
          </button>

          <button
            type="button"
            onClick={() =>
              setStatusFilter(statusFilter === 'Awaiting Approval' ? 'all' : 'Awaiting Approval')
            }
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full border font-label text-label-md transition-colors ${
              statusFilter === 'Awaiting Approval'
                ? 'bg-warning-container border-warning text-warning'
                : 'bg-transparent border-warning text-warning hover:bg-warning-container/40'
            }`}
          >
            <span>Awaiting Approval</span>
            <span className="font-mono text-mono-sm tabular-nums">{counts.awaiting}</span>
          </button>

          <button
            type="button"
            onClick={() => setStatusFilter(statusFilter === 'Resolved' ? 'all' : 'Resolved')}
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full border font-label text-label-md transition-colors ${
              statusFilter === 'Resolved'
                ? 'bg-primary-container border-primary text-on-primary-container'
                : 'bg-primary-container border-primary/30 text-on-primary-container hover:border-primary/60'
            }`}
          >
            <span>Resolved</span>
            <span className="font-mono text-mono-sm tabular-nums">{counts.resolved}</span>
          </button>

          <button
            type="button"
            onClick={() => setStatusFilter(statusFilter === 'Escalated' ? 'all' : 'Escalated')}
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full border font-label text-label-md transition-colors ${
              statusFilter === 'Escalated'
                ? 'bg-critical-container border-critical text-on-critical-container'
                : 'bg-critical-container border-critical/30 text-on-critical-container hover:border-critical/60'
            }`}
          >
            <span>Escalated</span>
            <span className="font-mono text-mono-sm tabular-nums">{counts.escalated}</span>
          </button>

          <button
            type="button"
            onClick={() => setStatusFilter(statusFilter === 'Rolled Back' ? 'all' : 'Rolled Back')}
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full border font-label text-label-md transition-colors ${
              statusFilter === 'Rolled Back'
                ? 'bg-critical-container border-critical text-on-critical-container'
                : 'bg-critical-container border-critical/30 text-on-critical-container hover:border-critical/60'
            }`}
          >
            <span>Rolled Back</span>
            <span className="font-mono text-mono-sm tabular-nums">{counts.rolledBack}</span>
          </button>
        </section>
      )}

      {/* Bulk selection bar */}
      {selectedIds.length > 0 && viewMode === 'table' && (
        <div className="bg-surface border border-primary/40 rounded-md px-gutter-md py-2.5 flex flex-wrap items-center justify-between gap-gutter-sm">
          <span className="font-label text-label-md text-on-surface">
            {selectedIds.length} incident{selectedIds.length > 1 ? 's' : ''} selected
          </span>
          <div className="flex items-center gap-gutter-sm">
            <button
              type="button"
              onClick={() => {
                selectedIds.forEach((id) => escalateIncident(id));
                setSelectedIds([]);
              }}
              className="px-3 py-1 rounded border border-border hover:bg-surface-elevated font-label text-label-md text-on-surface"
            >
              Escalate Selected
            </button>
            <button
              type="button"
              onClick={() => setSelectedIds([])}
              className="px-3 py-1 font-label text-label-md text-on-surface-muted hover:text-on-surface"
            >
              Clear Selection
            </button>
          </div>
        </div>
      )}

      {/* MAIN AREA: TABLE VIEW */}
      {viewMode === 'table' ? (
        <section
          aria-label="Incidents Table"
          className="bg-surface border border-border rounded-md overflow-hidden"
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 z-10 bg-surface border-b border-border">
                <tr>
                  <th scope="col" className="w-10 pl-gutter-md py-3">
                    <input
                      type="checkbox"
                      aria-label="Select all incidents"
                      checked={
                        filteredIncidents.length > 0 &&
                        selectedIds.length === filteredIncidents.length
                      }
                      onChange={(e) => toggleAllSelected(e.target.checked)}
                      className="rounded border-border bg-background text-primary focus:ring-primary focus:ring-offset-surface"
                    />
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">ID</span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted">
                    <span className="font-label text-label-md uppercase tracking-wider">Title</span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Service
                    </span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Severity
                    </span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Status
                    </span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Assigned Agent
                    </span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">TTR</span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Opened
                    </span>
                  </th>
                  <th scope="col" className="w-10 pr-gutter-md py-3" />
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {filteredIncidents.length === 0 ? (
                  <tr>
                    <td colSpan={10} className="px-gutter-lg py-12 text-center">
                      <p className="font-body text-body-md text-on-surface-muted">
                        No incidents match the active filters.
                      </p>
                      <button
                        type="button"
                        onClick={clearFilters}
                        className="mt-3 px-4 py-1.5 rounded bg-primary-container border border-primary/30 text-primary font-label text-label-md"
                      >
                        Reset Filters
                      </button>
                    </td>
                  </tr>
                ) : (
                  filteredIncidents.map((inc) => (
                    <tr
                      key={inc.id}
                      onClick={() => navigate('incident-detail', inc.id)}
                      className="hover:bg-surface-elevated transition-colors duration-100 cursor-pointer"
                    >
                      <td className="pl-gutter-md py-3" onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          aria-label={`Select ${inc.id}`}
                          checked={selectedIds.includes(inc.id)}
                          onChange={() => toggleRowSelected(inc.id)}
                          className="rounded border-border bg-background text-primary focus:ring-primary focus:ring-offset-surface"
                        />
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <span className="font-mono text-mono-sm text-primary">{inc.id}</span>
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-body text-body-sm text-on-surface">{inc.title}</span>
                          {inc.status === 'Awaiting Approval' && (
                            <span className="px-1.5 py-0.5 rounded-sm bg-warning-container border border-warning/30 text-warning font-label text-label-sm whitespace-nowrap">
                              Needs approval
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <span className="font-mono text-mono-sm text-on-surface-muted">
                          {inc.service}
                        </span>
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <SeverityBadge severity={inc.severity} />
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <StatusBadge status={inc.status} />
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <span className="font-body text-body-sm text-on-surface">
                          {inc.assignedAgent}
                        </span>
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <span
                          className={`font-mono text-mono-sm tabular-nums ${
                            inc.status === 'Resolved' ? 'text-primary' : 'text-on-surface-muted'
                          }`}
                        >
                          {inc.ttr}
                        </span>
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap">
                        <span className="font-mono text-mono-sm text-on-surface-muted">
                          {inc.openedRelative}
                        </span>
                      </td>
                      <td
                        className="pr-gutter-md py-3 text-right relative"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          aria-label={`Actions for ${inc.id}`}
                          onClick={() =>
                            setOpenMenuId(openMenuId === inc.id ? null : inc.id)
                          }
                          className="p-1 rounded hover:bg-background text-on-surface-muted hover:text-on-surface"
                        >
                          <MoreHorizontal className="w-4 h-4" aria-hidden="true" />
                        </button>

                        {openMenuId === inc.id && (
                          <div className="absolute right-4 top-10 w-44 rounded-md bg-surface border border-border shadow-xl z-20 p-1 flex flex-col text-left">
                            <button
                              type="button"
                              onClick={() => {
                                setOpenMenuId(null);
                                navigate('incident-detail', inc.id);
                              }}
                              className="px-3 py-1.5 rounded hover:bg-surface-elevated font-body text-body-sm text-on-surface"
                            >
                              Open Incident Detail
                            </button>
                            {inc.status === 'Awaiting Approval' && (
                              <button
                                type="button"
                                onClick={() => {
                                  setOpenMenuId(null);
                                  approveIncidentGate(inc.id);
                                }}
                                className="px-3 py-1.5 rounded hover:bg-surface-elevated font-body text-body-sm text-primary"
                              >
                                Approve Gate
                              </button>
                            )}
                            {inc.status !== 'Escalated' && inc.status !== 'Resolved' && (
                              <button
                                type="button"
                                onClick={() => {
                                  setOpenMenuId(null);
                                  escalateIncident(inc.id);
                                }}
                                className="px-3 py-1.5 rounded hover:bg-surface-elevated font-body text-body-sm text-warning"
                              >
                                Escalate to SRE
                              </button>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        /* KANBAN BOARD VIEW */
        <section
          aria-label="Incidents Kanban Board"
          className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-gutter-md items-start"
        >
          {boardColumns.map((col) => {
            const colItems = filteredIncidents.filter((i) => i.status === col.status);
            return (
              <div
                key={col.status}
                className="bg-surface border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm"
              >
                <header className="flex items-center justify-between pb-2 border-b border-border">
                  <span
                    className={`inline-flex items-center gap-1.5 font-label text-label-lg ${col.titleTone}`}
                  >
                    <span className={`w-2 h-2 rounded-full ${col.dotColor}`} aria-hidden="true" />
                    {col.title}
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded-full border font-mono text-mono-sm tabular-nums ${col.badgeTone}`}
                  >
                    {col.count}
                  </span>
                </header>

                {colItems.length === 0 ? (
                  <div className="p-4 rounded bg-background border border-border text-center font-body text-body-sm text-on-surface-muted">
                    No matching items
                  </div>
                ) : (
                  colItems.map((inc) => (
                    <button
                      key={inc.id}
                      type="button"
                      onClick={() => navigate('incident-detail', inc.id)}
                      className={`text-left bg-background border rounded p-3 flex flex-col gap-2 transition-colors ${
                        col.status === 'Awaiting Approval'
                          ? 'border-warning/40 hover:border-warning'
                          : col.status === 'Escalated'
                          ? 'border-critical/40 hover:border-critical'
                          : 'border-border hover:border-on-surface-muted/40'
                      }`}
                    >
                      <div className="flex items-center justify-between w-full gap-2">
                        <span className="font-mono text-mono-sm text-primary">{inc.id}</span>
                        <SeverityBadge severity={inc.severity} compact />
                      </div>
                      <p className="font-body text-body-sm text-on-surface">{inc.title}</p>
                      {col.status === 'Awaiting Approval' && (
                        <span className="self-start px-1.5 py-0.5 rounded-sm bg-warning-container border border-warning/30 text-warning font-label text-label-sm">
                          Needs approval
                        </span>
                      )}
                      <div className="flex items-center justify-between w-full text-on-surface-muted font-mono text-mono-sm">
                        <span className={col.status === 'Resolved' ? 'text-primary' : ''}>
                          {col.status === 'Resolved' ? `TTR ${inc.ttr}` : inc.assignedAgent}
                        </span>
                        <span>{inc.openedRelative}</span>
                      </div>
                    </button>
                  ))
                )}
              </div>
            );
          })}
        </section>
      )}
    </ConsoleShell>
  );
};
