import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Calendar,
  ChevronLeft,
  ChevronRight,
  Columns3,
  MoreHorizontal,
  Plus,
  RotateCcw,
  Search,
  Table2,
  Terminal,
  X,
} from 'lucide-react';
import { SeverityBadge, StatusBadge } from '../components/Badges';
import { ConsoleShell } from '../components/ConsoleShell';
import { useAegis } from '../context/AegisContext';
import { Incident, IncidentStatus, Severity } from '../types/aegis';

type SortField = 'date' | 'severity' | 'status';
type SortDirection = 'asc' | 'desc';
type DateRangePreset = 'all' | '24h' | '7d' | '30d' | 'custom';

const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low'];

const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

const STATUS_RANK: Record<IncidentStatus, number> = {
  'Awaiting Approval': 5,
  Investigating: 4,
  Escalated: 3,
  'Rolled Back': 2,
  Resolved: 1,
};

function parseIncidentTimestampMs(ts: string): number {
  const iso = ts.replace(' ', 'T').replace(' UTC', 'Z');
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? 0 : ms;
}

function formatShortDate(ts: string): string {
  const datePart = ts.slice(0, 10);
  const parsed = new Date(`${datePart}T00:00:00Z`);
  if (Number.isNaN(parsed.getTime())) return datePart;
  return parsed.toLocaleDateString('en-US', {
    month: 'short',
    day: '2-digit',
    timeZone: 'UTC',
  });
}

function getSortDirectionLabel(field: SortField, dir: SortDirection): string {
  if (field === 'date') return dir === 'desc' ? 'Newest first' : 'Oldest first';
  if (field === 'severity') return dir === 'desc' ? 'Critical → Low' : 'Low → Critical';
  return dir === 'desc' ? 'Urgent first' : 'Resolved first';
}

export const IncidentsPage: React.FC = () => {
  const { incidents, navigate, escalateIncident, approveIncidentGate, ingestIncident } = useAegis();

  const [viewMode, setViewMode] = useState<'table' | 'board'>('table');
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingestTitle, setIngestTitle] = useState('');
  const [ingestService, setIngestService] = useState('prod-db-02');
  const [ingestSeverity, setIngestSeverity] = useState<Severity>('High');
  const [ingestAlerts, setIngestAlerts] = useState('');
  const [ingestLogs, setIngestLogs] = useState('');
  const [ingestRequireApproval, setIngestRequireApproval] = useState(true);
  const [ingestFailVal, setIngestFailVal] = useState(false);
  const [ingesting, setIngesting] = useState(false);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [selectedSeverities, setSelectedSeverities] = useState<Severity[]>([]);
  const [serviceFilter, setServiceFilter] = useState<string>('all');
  const [agentFilter, setAgentFilter] = useState<string>('all');
  const [dateRange, setDateRange] = useState<DateRangePreset>('all');
  const [customFromDate, setCustomFromDate] = useState<string>('2026-11-12');
  const [customToDate, setCustomToDate] = useState<string>('2026-12-08');
  const [sortField, setSortField] = useState<SortField>('date');
  const [sortDir, setSortDir] = useState<SortDirection>('desc');
  const [pageSize, setPageSize] = useState<number>(10);
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [openMenuId, setOpenMenuId] = useState<string | null>(null);

  const toggleSeverity = (sev: Severity) => {
    setSelectedSeverities((prev) =>
      prev.includes(sev) ? prev.filter((item) => item !== sev) : [...prev, sev]
    );
  };

  const handleSortFieldChange = (nextField: SortField) => {
    setSortField(nextField);
    setSortDir('desc');
  };

  const handleColumnSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((prev) => (prev === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortField(field);
      setSortDir('desc');
    }
  };

  const filteredAndSortedIncidents = useMemo(() => {
    const filtered = incidents.filter((inc) => {
      if (search.trim()) {
        const q = search.trim().toLowerCase();
        const hit =
          inc.id.toLowerCase().includes(q) ||
          inc.title.toLowerCase().includes(q) ||
          inc.service.toLowerCase().includes(q) ||
          inc.assignedAgent.toLowerCase().includes(q);
        if (!hit) return false;
      }

      if (statusFilter !== 'all' && inc.status !== statusFilter) return false;

      if (selectedSeverities.length > 0 && !selectedSeverities.includes(inc.severity)) {
        return false;
      }

      if (serviceFilter !== 'all' && inc.service !== serviceFilter) return false;
      if (agentFilter !== 'all' && inc.assignedAgentId !== agentFilter) return false;

      if (dateRange === '24h' && inc.dateBucket !== '24h') return false;
      if (dateRange === '7d' && inc.dateBucket === '30d') return false;
      if (dateRange === 'custom') {
        const incDate = inc.openedTimestamp.slice(0, 10);
        if (customFromDate && incDate < customFromDate) return false;
        if (customToDate && incDate > customToDate) return false;
      }

      return true;
    });

    const sorted = [...filtered].sort((a: Incident, b: Incident) => {
      const dirMultiplier = sortDir === 'desc' ? -1 : 1;

      if (sortField === 'severity') {
        const diff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
        if (diff !== 0) return diff * dirMultiplier;
        return parseIncidentTimestampMs(b.openedTimestamp) - parseIncidentTimestampMs(a.openedTimestamp);
      }

      if (sortField === 'status') {
        const diff = STATUS_RANK[a.status] - STATUS_RANK[b.status];
        if (diff !== 0) return diff * dirMultiplier;
        const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
        if (sevDiff !== 0) return sevDiff;
        return parseIncidentTimestampMs(b.openedTimestamp) - parseIncidentTimestampMs(a.openedTimestamp);
      }

      const timeDiff =
        parseIncidentTimestampMs(a.openedTimestamp) - parseIncidentTimestampMs(b.openedTimestamp);
      return timeDiff * dirMultiplier;
    });

    return sorted;
  }, [
    incidents,
    search,
    statusFilter,
    selectedSeverities,
    serviceFilter,
    agentFilter,
    dateRange,
    customFromDate,
    customToDate,
    sortField,
    sortDir,
  ]);

  useEffect(() => {
    setCurrentPage(1);
  }, [
    search,
    statusFilter,
    selectedSeverities,
    serviceFilter,
    agentFilter,
    dateRange,
    customFromDate,
    customToDate,
    sortField,
    sortDir,
    pageSize,
  ]);

  const totalPages = Math.max(1, Math.ceil(filteredAndSortedIncidents.length / pageSize));
  const safePage = Math.min(currentPage, totalPages);
  const paginatedIncidents = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredAndSortedIncidents.slice(start, start + pageSize);
  }, [filteredAndSortedIncidents, safePage, pageSize]);

  const activeFilterCount = useMemo(() => {
    let count = 0;
    if (search.trim()) count += 1;
    if (statusFilter !== 'all') count += 1;
    if (selectedSeverities.length > 0) count += 1;
    if (serviceFilter !== 'all') count += 1;
    if (agentFilter !== 'all') count += 1;
    if (dateRange !== 'all') count += 1;
    return count;
  }, [search, statusFilter, selectedSeverities, serviceFilter, agentFilter, dateRange]);

  const counts = useMemo(() => {
    const investigatingCount = incidents.filter((i) => i.status === 'Investigating').length;
    const awaitingCount = incidents.filter((i) => i.status === 'Awaiting Approval').length;
    const resolvedCount = incidents.filter((i) => i.status === 'Resolved').length;
    const escalatedCount = incidents.filter((i) => i.status === 'Escalated').length;
    const rolledBackCount = incidents.filter((i) => i.status === 'Rolled Back').length;

    return {
      total: incidents.length,
      investigating: investigatingCount,
      awaiting: awaitingCount,
      resolved: resolvedCount,
      escalated: escalatedCount,
      rolledBack: rolledBackCount,
    };
  }, [incidents]);

  const clearFilters = () => {
    setSearch('');
    setStatusFilter('all');
    setSelectedSeverities([]);
    setServiceFilter('all');
    setAgentFilter('all');
    setDateRange('all');
    setCustomFromDate('2026-11-12');
    setCustomToDate('2026-12-08');
    setSortField('date');
    setSortDir('desc');
  };

  const toggleAllSelected = (checked: boolean) => {
    setSelectedIds(checked ? paginatedIncidents.map((i) => i.id) : []);
  };

  const toggleRowSelected = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const servicesList = useMemo(
    () => Array.from(new Set(incidents.map((i) => i.service))).sort(),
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
      dotColor: 'bg-warning',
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

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) {
      return <ArrowUpDown className="w-3.5 h-3.5 text-on-surface-muted/60" aria-hidden="true" />;
    }
    return sortDir === 'desc' ? (
      <ArrowDown className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
    ) : (
      <ArrowUp className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
    );
  };

  return (
    <ConsoleShell activeNav="incidents">
      {/* HEADER */}
      <section
        aria-label="Incidents Header"
        className="flex flex-wrap items-center justify-between gap-gutter-md"
      >
        <div className="flex items-baseline gap-gutter-sm">
          <h1 className="font-headline text-headline-lg text-on-surface">Incidents</h1>
          <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
            · {counts.total} total
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-sm">
          <button
            type="button"
            onClick={() => setIngestOpen(true)}
            className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-transparent border border-border hover:bg-surface-elevated text-on-surface transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary whitespace-nowrap shrink-0"
          >
            <Terminal className="w-4 h-4 text-primary" aria-hidden="true" />
            <span className="font-label text-label-lg">Ingest Alert</span>
          </button>

          <button
            type="button"
            onClick={() => navigate('simulator')}
            className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-primary hover:bg-primary-hover text-on-primary transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            <span className="font-label text-label-lg">Simulate Incident</span>
          </button>
        </div>
      </section>

      {/* FILTER & SORT TOOLBAR */}
      <section
        aria-label="Incident Filters and Sorting"
        className="bg-surface border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm"
      >
        {/* Row 1: Search, Primary Dropdowns, Sort Controls & View Switch */}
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
              placeholder="Search by ID, title, service, or agent"
              aria-label="Search by ID, title, service, or agent"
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

          {/* Sort Field & Direction */}
          <div className="inline-flex items-center rounded bg-background border border-border overflow-hidden shrink-0">
            <select
              aria-label="Sort incidents by"
              value={sortField}
              onChange={(e) => handleSortFieldChange(e.target.value as SortField)}
              className="pl-2.5 pr-1.5 py-1.5 bg-transparent font-label text-label-md text-on-surface focus:outline-none"
            >
              <option value="date">Sort: Date</option>
              <option value="severity">Sort: Severity</option>
              <option value="status">Sort: Status</option>
            </select>
            <button
              type="button"
              onClick={() => setSortDir((prev) => (prev === 'desc' ? 'asc' : 'desc'))}
              aria-label={`Toggle sort order (${getSortDirectionLabel(sortField, sortDir)})`}
              title={getSortDirectionLabel(sortField, sortDir)}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 border-l border-border text-primary hover:bg-surface-elevated transition-colors font-mono text-mono-sm whitespace-nowrap shrink-0"
            >
              {sortDir === 'desc' ? (
                <ArrowDown className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <ArrowUp className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>{getSortDirectionLabel(sortField, sortDir)}</span>
            </button>
          </div>

          {/* Table / Board View Toggle */}
          <div
            role="group"
            aria-label="View mode"
            className="inline-flex items-center p-0.5 rounded bg-background border border-border ml-auto shrink-0"
          >
            <button
              type="button"
              onClick={() => setViewMode('table')}
              aria-pressed={viewMode === 'table'}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-sm font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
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
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-sm font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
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

        {/* Row 2: Multi-Select Severity, Date Range Presets / Custom Range & Match Summary */}
        <div className="flex flex-wrap items-center justify-between gap-gutter-sm pt-gutter-sm border-t border-border">
          <div className="flex flex-wrap items-center gap-gutter-md">
            {/* Multi-select Severity Filter */}
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-label text-label-sm text-on-surface-muted mr-1">
                Severity:
              </span>
              <button
                type="button"
                aria-pressed={selectedSeverities.length === 0}
                onClick={() => setSelectedSeverities([])}
                className={`px-2.5 py-1 rounded border font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
                  selectedSeverities.length === 0
                    ? 'bg-surface-elevated border-primary/50 text-on-surface'
                    : 'bg-background border-border text-on-surface-muted hover:text-on-surface'
                }`}
              >
                All
              </button>
              {SEVERITIES.map((sev) => {
                const active = selectedSeverities.includes(sev);
                const activeTone =
                  sev === 'Critical'
                    ? 'bg-critical-container border-critical text-critical'
                    : sev === 'High'
                    ? 'bg-warning-container border-warning text-warning'
                    : sev === 'Medium'
                    ? 'bg-surface-elevated border-on-surface-muted text-on-surface'
                    : 'bg-primary-container border-primary text-primary';

                return (
                  <button
                    key={sev}
                    type="button"
                    aria-pressed={active}
                    onClick={() => toggleSeverity(sev)}
                    className={`px-2.5 py-1 rounded border font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
                      active
                        ? activeTone
                        : 'bg-background border-border text-on-surface-muted hover:text-on-surface'
                    }`}
                  >
                    {sev}
                  </button>
                );
              })}
            </div>

            {/* Date Range Presets + Custom Picker */}
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="inline-flex items-center gap-1 font-label text-label-sm text-on-surface-muted mr-1">
                <Calendar className="w-3.5 h-3.5" aria-hidden="true" />
                Date:
              </span>
              <div
                role="group"
                aria-label="Date range presets"
                className="inline-flex items-center p-0.5 rounded bg-background border border-border"
              >
                {(
                  [
                    { id: 'all', label: 'All' },
                    { id: '24h', label: '24h' },
                    { id: '7d', label: '7d' },
                    { id: '30d', label: '30d' },
                    { id: 'custom', label: 'Custom' },
                  ] as const
                ).map((preset) => {
                  const active = dateRange === preset.id;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      aria-pressed={active}
                      onClick={() => setDateRange(preset.id)}
                      className={`px-2.5 py-1 rounded-sm font-mono text-mono-sm transition-colors whitespace-nowrap shrink-0 ${
                        active
                          ? 'bg-primary-container text-primary'
                          : 'text-on-surface-muted hover:text-on-surface'
                      }`}
                    >
                      {preset.label}
                    </button>
                  );
                })}
              </div>

              {dateRange === 'custom' && (
                <div className="flex flex-wrap items-center gap-1.5 ml-1">
                  <input
                    type="date"
                    aria-label="Start date"
                    value={customFromDate}
                    max={customToDate || undefined}
                    onChange={(e) => setCustomFromDate(e.target.value)}
                    className="px-2 py-1 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                  />
                  <span className="font-mono text-mono-sm text-on-surface-muted">to</span>
                  <input
                    type="date"
                    aria-label="End date"
                    value={customToDate}
                    min={customFromDate || undefined}
                    onChange={(e) => setCustomToDate(e.target.value)}
                    className="px-2 py-1 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                  />
                </div>
              )}
            </div>
          </div>

          <div className="flex items-center gap-gutter-sm ml-auto">
            <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums whitespace-nowrap">
              {filteredAndSortedIncidents.length} of {incidents.length} matched
            </span>
            {activeFilterCount > 0 && (
              <button
                type="button"
                onClick={clearFilters}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-border hover:bg-surface-elevated font-label text-label-md text-on-surface transition-colors whitespace-nowrap shrink-0"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Reset ({activeFilterCount})</span>
              </button>
            )}
          </div>
        </div>
      </section>

      {/* STATUS FILTER BAR */}
      <section aria-label="Status Summary" className="flex flex-wrap items-center gap-gutter-sm">
        <button
          type="button"
          onClick={() => setStatusFilter('all')}
          className={`inline-flex items-center gap-1.5 px-3 py-1 rounded border font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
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
          className={`inline-flex items-center gap-1.5 px-3 py-1 rounded border font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
            statusFilter === 'Investigating'
              ? 'bg-warning-container border-warning text-on-warning-container'
              : 'bg-warning-container border-warning/30 text-on-warning-container hover:border-warning/60'
          }`}
        >
          <span>Investigating</span>
          <span className="font-mono text-mono-sm tabular-nums">{counts.investigating}</span>
        </button>

        <button
          type="button"
          onClick={() =>
            setStatusFilter(statusFilter === 'Awaiting Approval' ? 'all' : 'Awaiting Approval')
          }
          className={`inline-flex items-center gap-1.5 px-3 py-1 rounded border font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
            statusFilter === 'Awaiting Approval'
              ? 'bg-warning-container border-warning text-warning'
              : 'bg-transparent border-warning/60 text-warning hover:bg-warning-container/40'
          }`}
        >
          <span>Awaiting Approval</span>
          <span className="font-mono text-mono-sm tabular-nums">{counts.awaiting}</span>
        </button>

        <button
          type="button"
          onClick={() => setStatusFilter(statusFilter === 'Resolved' ? 'all' : 'Resolved')}
          className={`inline-flex items-center gap-1.5 px-3 py-1 rounded border font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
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
          className={`inline-flex items-center gap-1.5 px-3 py-1 rounded border font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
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
          className={`inline-flex items-center gap-1.5 px-3 py-1 rounded border font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
            statusFilter === 'Rolled Back'
              ? 'bg-critical-container border-critical text-on-critical-container'
              : 'bg-critical-container border-critical/30 text-on-critical-container hover:border-critical/60'
          }`}
        >
          <span>Rolled Back</span>
          <span className="font-mono text-mono-sm tabular-nums">{counts.rolledBack}</span>
        </button>
      </section>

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
              className="px-3 py-1 rounded border border-border hover:bg-surface-elevated font-label text-label-md text-on-surface whitespace-nowrap shrink-0"
            >
              Escalate Selected
            </button>
            <button
              type="button"
              onClick={() => setSelectedIds([])}
              className="px-3 py-1 font-label text-label-md text-on-surface-muted hover:text-on-surface whitespace-nowrap shrink-0"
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
                      aria-label="Select all incidents on page"
                      checked={
                        paginatedIncidents.length > 0 &&
                        paginatedIncidents.every((inc) => selectedIds.includes(inc.id))
                      }
                      onChange={(e) => toggleAllSelected(e.target.checked)}
                      className="rounded border-border bg-background text-primary focus:ring-primary focus:ring-offset-surface"
                    />
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md">ID</span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted">
                    <span className="font-label text-label-md">Title</span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md">Service</span>
                  </th>
                  <th
                    scope="col"
                    aria-sort={
                      sortField === 'severity'
                        ? sortDir === 'desc'
                          ? 'descending'
                          : 'ascending'
                        : 'none'
                    }
                    className="px-3 py-3 text-on-surface-muted whitespace-nowrap"
                  >
                    <button
                      type="button"
                      onClick={() => handleColumnSort('severity')}
                      className="inline-flex items-center gap-1 font-label text-label-md hover:text-on-surface transition-colors whitespace-nowrap"
                    >
                      <span>Severity</span>
                      {renderSortIcon('severity')}
                    </button>
                  </th>
                  <th
                    scope="col"
                    aria-sort={
                      sortField === 'status'
                        ? sortDir === 'desc'
                          ? 'descending'
                          : 'ascending'
                        : 'none'
                    }
                    className="px-3 py-3 text-on-surface-muted whitespace-nowrap"
                  >
                    <button
                      type="button"
                      onClick={() => handleColumnSort('status')}
                      className="inline-flex items-center gap-1 font-label text-label-md hover:text-on-surface transition-colors whitespace-nowrap"
                    >
                      <span>Status</span>
                      {renderSortIcon('status')}
                    </button>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md">Assigned Agent</span>
                  </th>
                  <th scope="col" className="px-3 py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md">TTR</span>
                  </th>
                  <th
                    scope="col"
                    aria-sort={
                      sortField === 'date'
                        ? sortDir === 'desc'
                          ? 'descending'
                          : 'ascending'
                        : 'none'
                    }
                    className="px-3 py-3 text-on-surface-muted whitespace-nowrap"
                  >
                    <button
                      type="button"
                      onClick={() => handleColumnSort('date')}
                      className="inline-flex items-center gap-1 font-label text-label-md hover:text-on-surface transition-colors whitespace-nowrap"
                    >
                      <span>Opened</span>
                      {renderSortIcon('date')}
                    </button>
                  </th>
                  <th scope="col" className="w-10 pr-gutter-md py-3" />
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {paginatedIncidents.length === 0 ? (
                  <tr>
                    <td colSpan={10} className="px-gutter-lg py-12 text-center">
                      <p className="font-body text-body-md text-on-surface-muted">
                        No incidents match the active filters.
                      </p>
                      <button
                        type="button"
                        onClick={clearFilters}
                        className="mt-3 px-4 py-1.5 rounded bg-primary-container border border-primary/30 text-primary font-label text-label-md whitespace-nowrap"
                      >
                        Reset Filters
                      </button>
                    </td>
                  </tr>
                ) : (
                  paginatedIncidents.map((inc) => (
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
                      <td
                        className="px-3 py-3 whitespace-nowrap"
                        title={inc.openedTimestamp}
                      >
                        <div className="flex items-center gap-1.5 font-mono text-mono-sm tabular-nums">
                          <span className="text-on-surface">{inc.openedRelative}</span>
                          <span className="text-on-surface-muted">·</span>
                          <span className="text-on-surface-muted">
                            {formatShortDate(inc.openedTimestamp)}
                          </span>
                        </div>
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

          {/* Pagination Footer */}
          {filteredAndSortedIncidents.length > 0 && (
            <div className="px-gutter-md py-3 border-t border-border flex flex-wrap items-center justify-between gap-gutter-sm">
              <div className="flex items-center gap-gutter-sm">
                <span className="font-label text-label-md text-on-surface-muted">
                  Rows per page:
                </span>
                <select
                  aria-label="Rows per page"
                  value={pageSize}
                  onChange={(e) => setPageSize(Number(e.target.value))}
                  className="px-2 py-1 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                >
                  <option value={10}>10</option>
                  <option value={25}>25</option>
                  <option value={50}>50</option>
                </select>
              </div>

              <div className="flex items-center gap-gutter-sm">
                <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                  Page {safePage} of {totalPages} ({(safePage - 1) * pageSize + 1}–
                  {Math.min(safePage * pageSize, filteredAndSortedIncidents.length)} of{' '}
                  {filteredAndSortedIncidents.length})
                </span>
                <div className="inline-flex items-center gap-1">
                  <button
                    type="button"
                    aria-label="Previous page"
                    disabled={safePage <= 1}
                    onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                    className="p-1.5 rounded border border-border bg-background text-on-surface hover:bg-surface-elevated disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                  >
                    <ChevronLeft className="w-4 h-4" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    aria-label="Next page"
                    disabled={safePage >= totalPages}
                    onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                    className="p-1.5 rounded border border-border bg-background text-on-surface hover:bg-surface-elevated disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                  >
                    <ChevronRight className="w-4 h-4" aria-hidden="true" />
                  </button>
                </div>
              </div>
            </div>
          )}
        </section>
      ) : (
        /* KANBAN BOARD VIEW */
        <section
          aria-label="Incidents Kanban Board"
          className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-gutter-md items-start"
        >
          {boardColumns.map((col) => {
            const colItems = filteredAndSortedIncidents.filter((i) => i.status === col.status);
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
                    className={`px-2 py-0.5 rounded border font-mono text-mono-sm tabular-nums ${col.badgeTone}`}
                  >
                    {colItems.length}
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
                      <div className="flex items-center justify-between w-full text-on-surface-muted font-mono text-mono-sm tabular-nums">
                        <span className={col.status === 'Resolved' ? 'text-primary' : ''}>
                          {col.status === 'Resolved' ? `TTR ${inc.ttr}` : inc.assignedAgent}
                        </span>
                        <span>
                          {inc.openedRelative} · {formatShortDate(inc.openedTimestamp)}
                        </span>
                      </div>
                    </button>
                  ))
                )}
              </div>
            );
          })}
        </section>
      )}
      {/* Live Alert / Ticket Ingestion Modal */}
      {ingestOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="ingest-alert-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
        >
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!ingestTitle.trim()) return;
              setIngesting(true);
              const res = await ingestIncident({
                title: ingestTitle.trim(),
                service: ingestService.trim() || 'prod-db-02',
                severity: ingestSeverity,
                rawAlerts: ingestAlerts.split('\n').map((s) => s.trim()).filter(Boolean),
                rawLogs: ingestLogs.split('\n').map((s) => s.trim()).filter(Boolean),
                requireHumanApproval: ingestRequireApproval,
                simulateValidationFailure: ingestFailVal,
              });
              setIngesting(false);
              if (res) {
                setIngestTitle('');
                setIngestAlerts('');
                setIngestLogs('');
                setIngestOpen(false);
                navigate('incident-detail', res.incidentId);
              }
            }}
            className="w-full max-w-xl rounded-md bg-surface border border-border shadow-2xl overflow-hidden flex flex-col"
          >
            <header className="px-gutter-lg py-gutter-md border-b border-border flex items-center justify-between gap-4">
              <div>
                <h2 id="ingest-alert-title" className="font-headline text-headline-md text-on-surface">
                  Ingest Live Alert / Incident Ticket
                </h2>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Dispatch Orchestrator, Triage, RCA (Gemini + RAG), PolicyEngine, Executor &amp; Validation.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setIngestOpen(false)}
                aria-label="Close modal"
                className="p-1.5 rounded border border-border text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated"
              >
                <X className="w-4 h-4" />
              </button>
            </header>

            <div className="p-gutter-lg flex flex-col gap-gutter-md max-h-[75vh] overflow-y-auto">
              <div className="flex flex-col gap-1">
                <label className="font-label text-label-md text-on-surface-muted">Incident / Alert Title</label>
                <input
                  type="text"
                  required
                  value={ingestTitle}
                  onChange={(e) => setIngestTitle(e.target.value)}
                  placeholder="e.g. High CPU spike and 502 errors on web-03 worker pool"
                  className="px-3 py-2 rounded bg-background border border-border font-body text-body-sm text-on-surface focus:outline-none focus:border-primary"
                />
              </div>

              <div className="grid grid-cols-2 gap-gutter-sm">
                <div className="flex flex-col gap-1">
                  <label className="font-label text-label-md text-on-surface-muted">Target Service</label>
                  <input
                    type="text"
                    required
                    value={ingestService}
                    onChange={(e) => setIngestService(e.target.value)}
                    placeholder="web-03"
                    className="px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <label className="font-label text-label-md text-on-surface-muted">Severity</label>
                  <select
                    value={ingestSeverity}
                    onChange={(e) => setIngestSeverity(e.target.value as Severity)}
                    className="px-3 py-2 rounded bg-background border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary"
                  >
                    <option value="Critical">Critical</option>
                    <option value="High">High</option>
                    <option value="Medium">Medium</option>
                    <option value="Low">Low</option>
                  </select>
                </div>
              </div>

              <div className="flex flex-col gap-1">
                <label className="font-label text-label-md text-on-surface-muted">Correlated Monitoring Alerts (one per line)</label>
                <textarea
                  rows={2}
                  value={ingestAlerts}
                  onChange={(e) => setIngestAlerts(e.target.value)}
                  placeholder="cpu_utilization > 95% for 5m&#10;http_502_rate > 4.2%"
                  className="px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                />
              </div>

              <div className="flex flex-col gap-1">
                <label className="font-label text-label-md text-on-surface-muted">Log Stream Sample (one per line)</label>
                <textarea
                  rows={2}
                  value={ingestLogs}
                  onChange={(e) => setIngestLogs(e.target.value)}
                  placeholder="ERROR upstream worker timeout after 5000ms"
                  className="px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                />
              </div>

              <div className="flex flex-col gap-2 p-3 rounded bg-background border border-border">
                <label className="flex items-center gap-2 font-body text-body-sm text-on-surface cursor-pointer">
                  <input
                    type="checkbox"
                    checked={ingestRequireApproval}
                    onChange={(e) => setIngestRequireApproval(e.target.checked)}
                    className="rounded border-border text-primary focus:ring-primary"
                  />
                  Require human approval for high-risk remediation tools
                </label>
                <label className="flex items-center gap-2 font-body text-body-sm text-on-surface cursor-pointer">
                  <input
                    type="checkbox"
                    checked={ingestFailVal}
                    onChange={(e) => setIngestFailVal(e.target.checked)}
                    className="rounded border-border text-critical focus:ring-critical"
                  />
                  Simulate post-action validation failure (test auto-rollback)
                </label>
              </div>
            </div>

            <footer className="px-gutter-lg py-gutter-md border-t border-border flex items-center justify-end gap-gutter-sm">
              <button
                type="button"
                onClick={() => setIngestOpen(false)}
                className="px-gutter-md py-2 rounded border border-border font-label text-label-md text-on-surface hover:bg-surface-elevated"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={ingesting}
                className="px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-md font-medium disabled:opacity-60"
              >
                {ingesting ? 'Running Agents…' : 'Dispatch Multi-Agent Pipeline'}
              </button>
            </footer>
          </form>
        </div>
      )}
    </ConsoleShell>
  );
};
