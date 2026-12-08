import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  Clock,
  Cpu,
  Flame,
  FolderCog,
  HardDrive,
  RefreshCw,
  ShieldBan,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import { AgentEfficiencyChart } from '../components/AgentEfficiencyChart';
import { SeverityBadge, StatusBadge } from '../components/Badges';
import { ConsoleShell } from '../components/ConsoleShell';
import { ResolutionTrendChart } from '../components/ResolutionTrendChart';
import { useAegis } from '../context/AegisContext';

export const DashboardPage: React.FC = () => {
  const {
    incidents,
    telemetry,
    hostTelemetry,
    sandboxStatus,
    refreshHostMetrics,
    triggerSandboxFault,
    resetSandboxTarget,
    navigate,
    openIncidentsCount,
    autoResolvedTodayCount,
    pendingApprovalsCount,
    dashboardStats,
  } = useAegis();

  const [hoveredTier, setHoveredTier] = useState<'low' | 'medium' | 'high' | null>(null);
  const [triggeringSandbox, setTriggeringSandbox] = useState(false);

  useEffect(() => {
    const id = window.setInterval(() => {
      void refreshHostMetrics();
    }, 10000);
    return () => window.clearInterval(id);
  }, [refreshHostMetrics]);

  const feedIncidents = incidents.slice(0, 8);
  const rb = dashboardStats?.riskBreakdown;
  const totalRiskActions = rb?.total ?? 0;
  const lowRisk = rb?.low ?? { count: 0, pct: 0 };
  const medRisk = rb?.medium ?? { count: 0, pct: 0 };
  const highRisk = rb?.high ?? { count: 0, pct: 0 };
  const circumference = 289.03;
  const lowArc = totalRiskActions > 0 ? (lowRisk.count / totalRiskActions) * circumference : 0;
  const medArc = totalRiskActions > 0 ? (medRisk.count / totalRiskActions) * circumference : 0;
  const highArc = totalRiskActions > 0 ? (highRisk.count / totalRiskActions) * circumference : 0;

  return (
    <ConsoleShell activeNav="dashboard">
      {/* Page Title */}
      <div className="flex flex-wrap items-end justify-between gap-gutter-md">
        <div>
          <h1 className="font-headline text-headline-lg text-on-surface">Dashboard</h1>
          <p className="font-body text-body-md text-on-surface-muted mt-1">
            Autonomous incident detection, multi-agent triage, and human-approved remediation across
            production clusters.
          </p>
        </div>
        <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
          {dashboardStats?.updatedAt ? `Updated ${dashboardStats.updatedAt}` : 'Syncing live state…'}
        </span>
      </div>

      {/* TOP ROW: 4 Stat Cards */}
      <section
        aria-label="Key Operational Metrics"
        className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-gutter-md items-stretch"
      >
        {/* Card 1: Open Incidents */}
        <article
          onClick={() => navigate('incidents')}
          className="h-full bg-surface border border-border hover:border-on-surface-muted/40 rounded-md p-gutter-md flex flex-col justify-between gap-gutter-sm cursor-pointer transition-colors"
        >
          <h2 className="font-label text-label-md text-on-surface-muted">Open Incidents</h2>
          <div className="flex items-center justify-between gap-gutter-sm">
            <p className="font-headline text-headline-lg text-on-surface tabular-nums">
              {openIncidentsCount}
            </p>
            <div className="p-2 rounded bg-critical-container border border-critical/30 text-critical shrink-0">
              <Flame className="w-4 h-4" aria-hidden="true" />
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <TrendingUp className="w-3.5 h-3.5 text-critical shrink-0" aria-hidden="true" />
            <span className="font-label text-label-md text-critical tabular-nums">
              +2 vs yesterday
            </span>
          </div>
        </article>

        {/* Card 2: Auto-Resolved Today */}
        <article
          onClick={() => navigate('incidents')}
          className="h-full bg-surface border border-border hover:border-on-surface-muted/40 rounded-md p-gutter-md flex flex-col justify-between gap-gutter-sm cursor-pointer transition-colors"
        >
          <h2 className="font-label text-label-md text-on-surface-muted">Auto-Resolved Today</h2>
          <div className="flex items-center justify-between gap-gutter-sm">
            <p className="font-headline text-headline-lg text-on-surface tabular-nums">
              {autoResolvedTodayCount}
            </p>
            <div className="p-2 rounded bg-primary-container border border-primary/30 text-primary shrink-0">
              <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <TrendingUp className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
            <span className="font-label text-label-md text-primary tabular-nums">
              +14% vs 7d avg
            </span>
          </div>
        </article>

        {/* Card 3: Awaiting Approval */}
        <article
          onClick={() => navigate('approvals')}
          className="h-full bg-surface border border-border hover:border-warning/50 rounded-md p-gutter-md flex flex-col justify-between gap-gutter-sm cursor-pointer transition-colors"
        >
          <h2 className="font-label text-label-md text-on-surface-muted">Awaiting Approval</h2>
          <div className="flex items-center justify-between gap-gutter-sm">
            <p className="font-headline text-headline-lg text-on-surface tabular-nums">
              {pendingApprovalsCount}
            </p>
            <div className="p-2 rounded bg-warning-container border border-warning/30 text-warning shrink-0">
              <Clock className="w-4 h-4" aria-hidden="true" />
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <AlertCircle className="w-3.5 h-3.5 text-critical shrink-0" aria-hidden="true" />
            <span className="font-label text-label-md text-critical tabular-nums">
              {pendingApprovalsCount > 0
                ? `${dashboardStats?.highRiskGates ?? pendingApprovalsCount} high-risk gate${(dashboardStats?.highRiskGates ?? pendingApprovalsCount) === 1 ? '' : 's'}`
                : 'Queue clear'}
            </span>
          </div>
        </article>

        {/* Card 4: Avg Time to Resolution */}
        <article
          onClick={() => navigate('evaluation')}
          className="h-full bg-surface border border-border hover:border-on-surface-muted/40 rounded-md p-gutter-md flex flex-col justify-between gap-gutter-sm cursor-pointer transition-colors"
        >
          <h2 className="font-label text-label-md text-on-surface-muted">
            Avg Time to Resolution
          </h2>
          <div className="flex items-center justify-between gap-gutter-sm">
            <p className="font-headline text-headline-lg text-on-surface tabular-nums">
              {dashboardStats?.avgTtr ?? '—'}
            </p>
            <div className="p-2 rounded bg-primary-container border border-primary/30 text-primary shrink-0">
              <Activity className="w-4 h-4" aria-hidden="true" />
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <TrendingDown className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
            <span className="font-label text-label-md text-primary tabular-nums">
              -18% vs last week
            </span>
          </div>
        </article>
      </section>

      {/* MIDDLE ROW: Live Incident Feed (8 cols) + Risk Breakdown (4 cols) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-stretch">
        {/* Live Incident Feed Table */}
        <section
          aria-labelledby="feed-heading"
          className="lg:col-span-8 bg-surface border border-border rounded-md overflow-hidden flex flex-col"
        >
          <div className="px-gutter-lg py-gutter-md border-b border-border flex items-center justify-between gap-gutter-md">
            <div className="flex items-center gap-gutter-sm">
              <h2 id="feed-heading" className="font-headline text-headline-md text-on-surface">
                Live Incident Feed
              </h2>
              <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-primary-container border border-primary/30 text-on-primary-container">
                <span className="w-2 h-2 rounded-full bg-primary animate-pulse" aria-hidden="true" />
                <span className="font-label text-label-md">Live</span>
              </span>
            </div>
            <span className="font-label text-label-md text-on-surface-muted">
              Showing {feedIncidents.length} active events
            </span>
          </div>

          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 z-10 bg-surface border-b border-border">
                <tr>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">ID</span>
                  </th>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted">
                    <span className="font-label text-label-md uppercase tracking-wider">Title</span>
                  </th>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Service
                    </span>
                  </th>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Severity
                    </span>
                  </th>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Status
                    </span>
                  </th>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Assigned Agent
                    </span>
                  </th>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted text-right whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Opened
                    </span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {feedIncidents.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => navigate('incident-detail', inc.id)}
                    className="hover:bg-surface-elevated transition-colors duration-100 cursor-pointer"
                  >
                    <td className="px-gutter-md py-3 whitespace-nowrap">
                      <span className="font-mono text-mono-sm text-primary">{inc.id}</span>
                    </td>
                    <td className="px-gutter-md py-3">
                      <span className="font-body text-body-sm text-on-surface">{inc.title}</span>
                    </td>
                    <td className="px-gutter-md py-3 whitespace-nowrap">
                      <span className="font-mono text-mono-sm text-on-surface-muted">
                        {inc.service}
                      </span>
                    </td>
                    <td className="px-gutter-md py-3 whitespace-nowrap">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td className="px-gutter-md py-3 whitespace-nowrap">
                      <StatusBadge status={inc.status} />
                    </td>
                    <td className="px-gutter-md py-3 whitespace-nowrap">
                      <span className="font-mono text-mono-sm text-on-surface">
                        {inc.agentShortId}
                      </span>
                    </td>
                    <td className="px-gutter-md py-3 whitespace-nowrap text-right">
                      <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                        {inc.openedUtc}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Risk Breakdown Donut Chart */}
        <section
          aria-labelledby="risk-heading"
          className="lg:col-span-4 bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-lg"
        >
          <div>
            <h2 id="risk-heading" className="font-headline text-headline-md text-on-surface">
              Risk Breakdown
            </h2>
            <p className="font-body text-body-sm text-on-surface-muted mt-1">
              Distribution of {totalRiskActions} proposed and executed actions by policy risk tier.
            </p>
          </div>

          <div className="flex items-center justify-center py-gutter-sm">
            <div className="relative w-44 h-44 flex items-center justify-center">
              <svg
                viewBox="0 0 120 120"
                className="w-full h-full -rotate-90"
                role="img"
                aria-label={`Risk Breakdown Donut Chart: ${lowRisk.pct}% Low, ${medRisk.pct}% Medium, ${highRisk.pct}% High`}
              >
                <circle cx="60" cy="60" r="46" fill="none" stroke="#262B35" strokeWidth="14" />
                <circle
                  cx="60"
                  cy="60"
                  r="46"
                  fill="none"
                  stroke="#2DD4A7"
                  strokeWidth={hoveredTier === 'low' ? 17 : 14}
                  strokeDasharray={`${lowArc.toFixed(2)} ${circumference}`}
                  strokeDashoffset="0"
                  className="transition-all cursor-pointer"
                  onMouseEnter={() => setHoveredTier('low')}
                  onMouseLeave={() => setHoveredTier(null)}
                />
                <circle
                  cx="60"
                  cy="60"
                  r="46"
                  fill="none"
                  stroke="#F59E0B"
                  strokeWidth={hoveredTier === 'medium' ? 17 : 14}
                  strokeDasharray={`${medArc.toFixed(2)} ${circumference}`}
                  strokeDashoffset={`-${lowArc.toFixed(2)}`}
                  className="transition-all cursor-pointer"
                  onMouseEnter={() => setHoveredTier('medium')}
                  onMouseLeave={() => setHoveredTier(null)}
                />
                <circle
                  cx="60"
                  cy="60"
                  r="46"
                  fill="none"
                  stroke="#F43F5E"
                  strokeWidth={hoveredTier === 'high' ? 17 : 14}
                  strokeDasharray={`${highArc.toFixed(2)} ${circumference}`}
                  strokeDashoffset={`-${(lowArc + medArc).toFixed(2)}`}
                  className="transition-all cursor-pointer"
                  onMouseEnter={() => setHoveredTier('high')}
                  onMouseLeave={() => setHoveredTier(null)}
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center text-center pointer-events-none">
                <span className="font-headline text-headline-lg text-on-surface tabular-nums">
                  {hoveredTier === 'low'
                    ? lowRisk.count
                    : hoveredTier === 'medium'
                    ? medRisk.count
                    : hoveredTier === 'high'
                    ? highRisk.count
                    : totalRiskActions}
                </span>
                <span className="font-label text-label-md text-on-surface-muted">
                  {hoveredTier === 'low'
                    ? 'Low Risk'
                    : hoveredTier === 'medium'
                    ? 'Medium Risk'
                    : hoveredTier === 'high'
                    ? 'High Risk'
                    : 'Total Actions'}
                </span>
              </div>
            </div>
          </div>

          <ul className="flex flex-col gap-gutter-sm border-t border-border pt-gutter-md">
            <li
              onMouseEnter={() => setHoveredTier('low')}
              onMouseLeave={() => setHoveredTier(null)}
              className="flex items-center justify-between cursor-pointer rounded px-1 py-0.5 hover:bg-surface-elevated transition-colors"
            >
              <span className="flex items-center gap-gutter-sm">
                <span className="w-2.5 h-2.5 rounded-full bg-primary" aria-hidden="true" />
                <span className="font-body text-body-sm text-on-surface">
                  Low Risk (Auto-approved)
                </span>
              </span>
              <span className="font-mono text-mono-sm text-primary tabular-nums">
                {lowRisk.pct}% ({lowRisk.count})
              </span>
            </li>
            <li
              onMouseEnter={() => setHoveredTier('medium')}
              onMouseLeave={() => setHoveredTier(null)}
              className="flex items-center justify-between cursor-pointer rounded px-1 py-0.5 hover:bg-surface-elevated transition-colors"
            >
              <span className="flex items-center gap-gutter-sm">
                <span className="w-2.5 h-2.5 rounded-full bg-warning" aria-hidden="true" />
                <span className="font-body text-body-sm text-on-surface">Medium Risk</span>
              </span>
              <span className="font-mono text-mono-sm text-warning tabular-nums">
                {medRisk.pct}% ({medRisk.count})
              </span>
            </li>
            <li
              onMouseEnter={() => setHoveredTier('high')}
              onMouseLeave={() => setHoveredTier(null)}
              className="flex items-center justify-between cursor-pointer rounded px-1 py-0.5 hover:bg-surface-elevated transition-colors"
            >
              <span className="flex items-center gap-gutter-sm">
                <span className="w-2.5 h-2.5 rounded-full bg-critical" aria-hidden="true" />
                <span className="font-body text-body-sm text-on-surface">
                  High Risk (Human gate)
                </span>
              </span>
              <span className="font-mono text-mono-sm text-critical tabular-nums">
                {highRisk.pct}% ({highRisk.count})
              </span>
            </li>
          </ul>
        </section>
      </div>

      {/* 30-DAY RESOLUTION TIME TRENDS */}
      <ResolutionTrendChart />

      {/* AGENT EFFICIENCY BAR CHART */}
      <AgentEfficiencyChart />

      {/* BOTTOM ROW: 3 Chart Cards */}
      <section
        aria-label="Performance & Safety Analytics"
        className="grid grid-cols-1 md:grid-cols-3 gap-gutter-lg items-stretch"
      >
        {/* Chart 1: Triage Accuracy Line Chart */}
        <article className="h-full bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <header className="flex items-start justify-between gap-gutter-sm">
            <div>
              <h2 className="font-headline text-title-md text-on-surface">Triage Accuracy</h2>
              <p className="font-label text-label-md text-on-surface-muted mt-0.5">
                Root-cause match rate (7d)
              </p>
            </div>
            <span className="font-mono text-mono-sm text-primary tabular-nums">
              {dashboardStats?.analytics.triageAccuracy ?? '—'}
            </span>
          </header>

          <div className="w-full pt-gutter-sm">
            <svg
              viewBox="0 0 280 96"
              className="w-full h-24 overflow-visible"
              role="img"
              aria-label="Triage accuracy line chart trending up from 91% to 96.4%"
            >
              <line
                x1="0"
                y1="20"
                x2="280"
                y2="20"
                stroke="#262B35"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
              <line
                x1="0"
                y1="50"
                x2="280"
                y2="50"
                stroke="#262B35"
                strokeWidth="1"
                strokeDasharray="3 3"
              />
              <line x1="0" y1="80" x2="280" y2="80" stroke="#262B35" strokeWidth="1" />
              <polyline
                fill="none"
                stroke="#2DD4A7"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeLinejoin="round"
                points="8,66 54,58 100,48 146,52 192,34 238,24 272,18"
              />
              <circle cx="272" cy="18" r="4" fill="#2DD4A7" />
            </svg>
            <div className="flex items-center justify-between font-mono text-mono-sm text-on-surface-muted mt-1">
              <span>Mon</span>
              <span>Wed</span>
              <span>Fri</span>
              <span>Sun</span>
            </div>
          </div>
        </article>

        {/* Chart 2: Time to Resolution Bar Chart */}
        <article className="h-full bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <header className="flex items-start justify-between gap-gutter-sm">
            <div>
              <h2 className="font-headline text-title-md text-on-surface">Time to Resolution</h2>
              <p className="font-label text-label-md text-on-surface-muted mt-0.5">
                Weekly median MTTR
              </p>
            </div>
            <span className="font-mono text-mono-sm text-primary tabular-nums">
              {dashboardStats?.avgTtr ?? '—'}
            </span>
          </header>

          <div className="w-full pt-gutter-sm">
            <div className="h-24 flex items-end justify-between gap-gutter-sm border-b border-border pb-1">
              <div className="flex-1 flex flex-col items-center gap-1 h-full justify-end">
                <div className="w-full rounded-t bg-warning/70" style={{ height: '82%' }} />
              </div>
              <div className="flex-1 flex flex-col items-center gap-1 h-full justify-end">
                <div className="w-full rounded-t bg-warning/70" style={{ height: '70%' }} />
              </div>
              <div className="flex-1 flex flex-col items-center gap-1 h-full justify-end">
                <div className="w-full rounded-t bg-on-surface-muted/60" style={{ height: '58%' }} />
              </div>
              <div className="flex-1 flex flex-col items-center gap-1 h-full justify-end">
                <div className="w-full rounded-t bg-primary/70" style={{ height: '46%' }} />
              </div>
              <div className="flex-1 flex flex-col items-center gap-1 h-full justify-end">
                <div className="w-full rounded-t bg-primary/85" style={{ height: '38%' }} />
              </div>
              <div className="flex-1 flex flex-col items-center gap-1 h-full justify-end">
                <div className="w-full rounded-t bg-primary" style={{ height: '30%' }} />
              </div>
            </div>
            <div className="flex items-center justify-between font-mono text-mono-sm text-on-surface-muted mt-1">
              <span>W1</span>
              <span>W2</span>
              <span>W3</span>
              <span>W4</span>
              <span>W5</span>
              <span className="text-primary">W6</span>
            </div>
          </div>
        </article>

        {/* Chart 3: Unsafe Actions Prevented */}
        <article className="h-full bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <header className="flex items-start justify-between gap-gutter-sm">
            <div>
              <h2 className="font-headline text-title-md text-on-surface">
                Unsafe Actions Prevented
              </h2>
              <p className="font-label text-label-md text-on-surface-muted mt-0.5">
                Blocked by policy gates
              </p>
            </div>
            <div className="p-2 rounded bg-critical-container border border-critical/30 text-critical shrink-0">
              <ShieldBan className="w-4 h-4" aria-hidden="true" />
            </div>
          </header>

          <div className="flex items-end justify-between gap-gutter-md pt-gutter-sm">
            <div className="flex flex-col">
              <span className="font-headline text-headline-lg text-on-surface tabular-nums">
                {dashboardStats?.analytics.unsafePrevented ?? 0}
              </span>
              <span className="font-label text-label-md text-on-surface-muted">Last 30 days</span>
            </div>
            <svg
              viewBox="0 0 140 48"
              className="w-36 h-12 overflow-visible"
              role="img"
              aria-label="Sparkline of unsafe actions prevented over 30 days"
            >
              <polyline
                fill="none"
                stroke="#F43F5E"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
                points="4,36 26,28 48,32 70,18 92,24 114,12 136,16"
              />
              <circle cx="136" cy="16" r="3" fill="#F43F5E" />
            </svg>
          </div>
        </article>
      </section>

      {/* REAL LOCAL WORKSTATION + SANDBOX TARGET */}
      <section
        aria-label="Real Host Telemetry and Sandbox Target"
        className="grid grid-cols-1 lg:grid-cols-2 gap-gutter-lg items-stretch"
      >
        <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <header className="flex flex-wrap items-center justify-between gap-gutter-sm">
            <div className="flex items-center gap-gutter-sm">
              <HardDrive className="w-4 h-4 text-primary" aria-hidden="true" />
              <div>
                <h2 className="font-headline text-headline-md text-on-surface">
                  Real Local Host Telemetry
                </h2>
                <p className="font-mono text-mono-sm text-on-surface-muted">
                  {hostTelemetry
                    ? `${hostTelemetry.hostname} · ${hostTelemetry.os}`
                    : 'Reading local OS probes…'}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void refreshHostMetrics()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-border hover:bg-surface-elevated font-label text-label-sm text-on-surface transition-colors"
            >
              <RefreshCw className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
              Poll Host
            </button>
          </header>

          <div className="grid grid-cols-3 gap-gutter-sm">
            <div className="p-3 rounded bg-background border border-border">
              <span className="font-label text-label-sm text-on-surface-muted block">Host CPU</span>
              <span className="font-headline text-headline-lg text-primary tabular-nums">
                {hostTelemetry ? `${hostTelemetry.cpu_pct}%` : '—'}
              </span>
            </div>
            <div className="p-3 rounded bg-background border border-border">
              <span className="font-label text-label-sm text-on-surface-muted block">Host RAM</span>
              <span className="font-headline text-headline-lg text-on-surface tabular-nums">
                {hostTelemetry ? `${hostTelemetry.mem_pct}%` : '—'}
              </span>
            </div>
            <div className="p-3 rounded bg-background border border-border">
              <span className="font-label text-label-sm text-on-surface-muted block">
                Host Disk ({hostTelemetry ? `${hostTelemetry.disk_free_gb} GB free` : '—'})
              </span>
              <span className="font-headline text-headline-lg text-on-surface tabular-nums">
                {hostTelemetry ? `${hostTelemetry.disk_pct}%` : '—'}
              </span>
            </div>
          </div>

          <div className="flex items-center justify-between font-mono text-mono-sm text-on-surface-muted pt-1 border-t border-border">
            <span>Read-only local Win32/OS probe</span>
            <span>{hostTelemetry?.collected_at ?? '—'}</span>
          </div>
        </article>

        <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <header className="flex flex-wrap items-center justify-between gap-gutter-sm">
            <div className="flex items-center gap-gutter-sm">
              <FolderCog className="w-4 h-4 text-warning" aria-hidden="true" />
              <div>
                <h2 className="font-headline text-headline-md text-on-surface">
                  Sandboxed Disk &amp; Service Target
                </h2>
                <p className="font-mono text-mono-sm text-on-surface-muted truncate max-w-[320px]">
                  backend/sandbox_target/logs
                </p>
              </div>
            </div>
            <div className="flex items-center gap-gutter-xs">
              <button
                type="button"
                disabled={triggeringSandbox}
                onClick={async () => {
                  setTriggeringSandbox(true);
                  const incId = await triggerSandboxFault('disk-full', true);
                  setTriggeringSandbox(false);
                  if (incId) navigate('incident-detail', incId);
                }}
                className="px-2.5 py-1 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-sm font-medium disabled:opacity-60 transition-colors"
              >
                {triggeringSandbox ? 'Dispatching…' : 'Create Real Disk Fault'}
              </button>
              <button
                type="button"
                onClick={() => void resetSandboxTarget()}
                className="px-2.5 py-1 rounded border border-border hover:bg-surface-elevated font-label text-label-sm text-on-surface transition-colors"
              >
                Reset
              </button>
            </div>
          </header>

          <div className="grid grid-cols-3 gap-gutter-sm">
            <div className="p-3 rounded bg-background border border-border">
              <span className="font-label text-label-sm text-on-surface-muted block">Log Archives</span>
              <span
                className={`font-headline text-headline-lg tabular-nums ${
                  (sandboxStatus?.archive_files ?? 0) > 0 ? 'text-critical' : 'text-primary'
                }`}
              >
                {sandboxStatus?.archive_files ?? 0}
              </span>
            </div>
            <div className="p-3 rounded bg-background border border-border">
              <span className="font-label text-label-sm text-on-surface-muted block">Disk Used</span>
              <span className="font-headline text-headline-lg text-on-surface tabular-nums">
                {sandboxStatus ? `${sandboxStatus.logs_size_kb} KB` : '—'}
              </span>
            </div>
            <div className="p-3 rounded bg-background border border-border">
              <span className="font-label text-label-sm text-on-surface-muted block">Backups</span>
              <span className="font-headline text-headline-lg text-on-surface tabular-nums">
                {sandboxStatus?.backup_files ?? 0}
              </span>
            </div>
          </div>

          <div className="p-2 rounded bg-background border border-border font-mono text-[11px] text-on-surface-muted truncate">
            {sandboxStatus?.recent_logs?.[sandboxStatus.recent_logs.length - 1]?.line ??
              'Sandbox idle cleanly.'}
          </div>
        </article>
      </section>

      {/* LIVE SERVICE TELEMETRY & CONNECTORS MATRIX */}
      {telemetry.length > 0 && (
        <section
          aria-labelledby="telemetry-heading"
          className="bg-surface border border-border rounded-md overflow-hidden"
        >
          <header className="px-gutter-lg py-gutter-md border-b border-border flex flex-wrap items-center justify-between gap-gutter-sm">
            <div className="flex items-center gap-gutter-sm">
              <Cpu className="w-4 h-4 text-primary" aria-hidden="true" />
              <h2 id="telemetry-heading" className="font-headline text-headline-md text-on-surface">
                Live Infrastructure Telemetry
              </h2>
            </div>
            <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
              {telemetry.length} monitored services
            </span>
          </header>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-gutter-md p-gutter-lg">
            {telemetry.map((svc) => {
              const degraded =
                svc.disk_pct >= 85 ||
                svc.cpu_pct >= 85 ||
                svc.error_rate_pct >= 2.0 ||
                svc.tls_valid === 0;
              return (
                <button
                  key={svc.service}
                  type="button"
                  onClick={() => navigate('incidents')}
                  className={`text-left p-gutter-md rounded bg-background border transition-colors hover:bg-surface-elevated flex flex-col gap-2 ${
                    degraded ? 'border-warning/40' : 'border-border'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 w-full">
                    <span className="font-mono text-mono-sm text-on-surface font-medium">
                      {svc.service}
                    </span>
                    <span
                      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full border font-label text-label-sm ${
                        degraded
                          ? 'bg-warning-container border-warning/30 text-on-warning-container'
                          : 'bg-primary-container border-primary/30 text-on-primary-container'
                      }`}
                    >
                      {degraded ? 'Alerting' : 'Healthy'}
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 font-mono text-mono-sm tabular-nums">
                    <div>
                      <span className="text-on-surface-muted block text-[11px]">CPU</span>
                      <span className={svc.cpu_pct >= 85 ? 'text-critical' : 'text-on-surface'}>
                        {svc.cpu_pct}%
                      </span>
                    </div>
                    <div>
                      <span className="text-on-surface-muted block text-[11px]">Disk</span>
                      <span className={svc.disk_pct >= 85 ? 'text-critical' : 'text-on-surface'}>
                        {svc.disk_pct}%
                      </span>
                    </div>
                    <div>
                      <span className="text-on-surface-muted block text-[11px]">5xx</span>
                      <span className={svc.error_rate_pct >= 2 ? 'text-critical' : 'text-primary'}>
                        {svc.error_rate_pct}%
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center justify-between text-on-surface-muted font-mono text-[11px] pt-1 border-t border-border">
                    <span>{svc.replica_count} replicas · {svc.latency_ms}ms</span>
                    <span>{svc.tls_valid ? 'TLS OK' : 'TLS Expired'}</span>
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}
    </ConsoleShell>
  );
};
