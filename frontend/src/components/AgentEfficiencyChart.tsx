import React, { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowUpRight } from 'lucide-react';
import { useAegis } from '../context/AegisContext';
import { AgentInfo } from '../types/aegis';

type SortOrder = 'pipeline' | 'fastest';

interface AgentChartDatum {
  id: string;
  shortName: string;
  fullName: string;
  latencyMs: number;
  latencyLabel: string;
  tasks: number;
  successRate: string;
  status: AgentInfo['status'];
  permissionScope: AgentInfo['permissionScope'];
}

const SHORT_LABELS: Record<string, string> = {
  orchestrator: 'Orchestrator',
  triage: 'Triage',
  investigation: 'Investigation',
  planner: 'Planner',
  executor: 'Executor',
  validation: 'Validation',
};

const LATENCY_THRESHOLD_MS = 1500;

function parseLatencyToMs(raw: string): number {
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.endsWith('ms')) {
    const val = parseFloat(trimmed.replace('ms', ''));
    return Number.isNaN(val) ? 0 : Math.round(val);
  }
  if (trimmed.endsWith('s')) {
    const val = parseFloat(trimmed.replace('s', ''));
    return Number.isNaN(val) ? 0 : Math.round(val * 1000);
  }
  const val = parseFloat(trimmed);
  return Number.isNaN(val) ? 0 : Math.round(val);
}

function formatMs(ms: number): string {
  if (ms >= 1000) {
    return `${(ms / 1000).toFixed(ms % 1000 === 0 ? 1 : 2).replace(/\.00$/, '.0')}s`;
  }
  return `${ms}ms`;
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{
    payload?: AgentChartDatum;
  }>;
}

const AgentEfficiencyTooltip: React.FC<CustomTooltipProps> = ({ active, payload }) => {
  if (!active || !payload || payload.length === 0) return null;
  const item = payload[0]?.payload;
  if (!item) return null;

  const isElevated = item.latencyMs > LATENCY_THRESHOLD_MS;

  return (
    <div className="rounded-md bg-surface-elevated border border-border p-3 shadow-xl min-w-[220px]">
      <div className="flex items-center justify-between gap-4 pb-2 mb-2 border-b border-border">
        <span className="font-label text-label-lg text-on-surface">{item.fullName}</span>
        <span
          className={`font-mono text-mono-sm ${
            item.status === 'Working'
              ? 'text-warning'
              : item.status === 'Healthy'
              ? 'text-primary'
              : 'text-on-surface-muted'
          }`}
        >
          {item.status}
        </span>
      </div>

      <div className="flex flex-col gap-1.5">
        <div className="flex items-center justify-between gap-4">
          <span className="font-body text-body-sm text-on-surface-muted">Avg Response Time</span>
          <span
            className={`font-mono text-mono-sm tabular-nums ${
              isElevated ? 'text-warning' : 'text-primary'
            }`}
          >
            {item.latencyLabel} ({item.latencyMs.toLocaleString()} ms)
          </span>
        </div>

        <div className="flex items-center justify-between gap-4">
          <span className="font-body text-body-sm text-on-surface-muted">Tasks Completed</span>
          <span className="font-mono text-mono-sm text-on-surface tabular-nums">
            {item.tasks.toLocaleString()}
          </span>
        </div>

        <div className="flex items-center justify-between gap-4">
          <span className="font-body text-body-sm text-on-surface-muted">Success Rate</span>
          <span className="font-mono text-mono-sm text-primary tabular-nums">
            {item.successRate}
          </span>
        </div>

        <div className="flex items-center justify-between gap-4 pt-1 border-t border-border/60">
          <span className="font-body text-body-sm text-on-surface-muted">Scope</span>
          <span className="font-mono text-mono-sm text-on-surface-muted">
            {item.permissionScope}
          </span>
        </div>
      </div>
    </div>
  );
};

export const AgentEfficiencyChart: React.FC = () => {
  const { agents, navigate } = useAegis();
  const [sortOrder, setSortOrder] = useState<SortOrder>('pipeline');

  const baseData: AgentChartDatum[] = useMemo(() => {
    return agents.map((ag) => {
      const ms = parseLatencyToMs(ag.latency);
      return {
        id: ag.id,
        shortName: SHORT_LABELS[ag.id] || ag.name,
        fullName: ag.name,
        latencyMs: ms,
        latencyLabel: ag.latency,
        tasks: ag.tasks,
        successRate: ag.successRate,
        status: ag.status,
        permissionScope: ag.permissionScope,
      };
    });
  }, [agents]);

  const chartData = useMemo(() => {
    if (sortOrder === 'fastest') {
      return [...baseData].sort((a, b) => a.latencyMs - b.latencyMs);
    }
    return baseData;
  }, [baseData, sortOrder]);

  const summary = useMemo(() => {
    if (baseData.length === 0) {
      return {
        avgMs: 0,
        fastest: null as AgentChartDatum | null,
        slowest: null as AgentChartDatum | null,
        totalTasks: 0,
      };
    }

    const totalMs = baseData.reduce((acc, d) => acc + d.latencyMs, 0);
    const totalTasks = baseData.reduce((acc, d) => acc + d.tasks, 0);
    const sorted = [...baseData].sort((a, b) => a.latencyMs - b.latencyMs);

    return {
      avgMs: Math.round(totalMs / baseData.length),
      fastest: sorted[0],
      slowest: sorted[sorted.length - 1],
      totalTasks,
    };
  }, [baseData]);

  return (
    <section
      aria-labelledby="agent-efficiency-heading"
      className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md"
    >
      {/* Header Row */}
      <div className="flex flex-wrap items-start justify-between gap-gutter-md">
        <div className="flex flex-col gap-1">
          <h2
            id="agent-efficiency-heading"
            className="font-headline text-headline-md text-on-surface"
          >
            Agent Efficiency
          </h2>
          <p className="font-body text-body-sm text-on-surface-muted">
            Average response time per specialized agent across detection, diagnosis, and remediation pipelines
          </p>
        </div>

        {/* Interactive Controls */}
        <div className="flex flex-wrap items-center gap-gutter-sm">
          <div
            role="group"
            aria-label="Agent ordering"
            className="inline-flex items-center p-1 rounded bg-background border border-border"
          >
            <button
              type="button"
              aria-pressed={sortOrder === 'pipeline'}
              onClick={() => setSortOrder('pipeline')}
              className={`px-2.5 py-1 rounded-sm font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
                sortOrder === 'pipeline'
                  ? 'bg-primary-container border border-primary/30 text-primary'
                  : 'border border-transparent text-on-surface-muted hover:text-on-surface'
              }`}
            >
              Pipeline Order
            </button>
            <button
              type="button"
              aria-pressed={sortOrder === 'fastest'}
              onClick={() => setSortOrder('fastest')}
              className={`px-2.5 py-1 rounded-sm font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
                sortOrder === 'fastest'
                  ? 'bg-primary-container border border-primary/30 text-primary'
                  : 'border border-transparent text-on-surface-muted hover:text-on-surface'
              }`}
            >
              Fastest First
            </button>
          </div>

          <button
            type="button"
            onClick={() => navigate('agents')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-background border border-border hover:bg-surface-elevated font-label text-label-md text-on-surface transition-colors whitespace-nowrap shrink-0"
          >
            <span>Inspect Agents</span>
            <ArrowUpRight className="w-3.5 h-3.5 text-on-surface-muted" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Summary Strip + Legend */}
      <div className="flex flex-wrap items-center justify-between gap-gutter-md py-3 border-y border-border">
        <div className="flex flex-wrap items-center gap-x-gutter-xl gap-y-gutter-sm">
          <div className="flex flex-col">
            <span className="font-label text-label-sm text-on-surface-muted">Fleet Avg Latency</span>
            <span className="font-mono text-title-md text-on-surface tabular-nums">
              {formatMs(summary.avgMs)}
            </span>
          </div>

          {summary.fastest && (
            <div className="flex flex-col">
              <span className="font-label text-label-sm text-on-surface-muted">Fastest Stage</span>
              <span className="font-mono text-title-md text-primary tabular-nums">
                {summary.fastest.shortName} · {summary.fastest.latencyLabel}
              </span>
            </div>
          )}

          {summary.slowest && (
            <div className="flex flex-col">
              <span className="font-label text-label-sm text-on-surface-muted">Slowest Stage</span>
              <span className="font-mono text-title-md text-warning tabular-nums">
                {summary.slowest.shortName} · {summary.slowest.latencyLabel}
              </span>
            </div>
          )}

          <div className="flex flex-col">
            <span className="font-label text-label-sm text-on-surface-muted">Total Tasks</span>
            <span className="font-mono text-title-md text-on-surface tabular-nums">
              {summary.totalTasks.toLocaleString()}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-md">
          <span className="inline-flex items-center gap-1.5 font-label text-label-md text-on-surface-muted">
            <span className="w-2.5 h-2.5 rounded-sm bg-primary" aria-hidden="true" />
            Under 1.5s budget
          </span>
          <span className="inline-flex items-center gap-1.5 font-label text-label-md text-on-surface-muted">
            <span className="w-2.5 h-2.5 rounded-sm bg-warning" aria-hidden="true" />
            Over 1.5s budget
          </span>
          <span className="inline-flex items-center gap-1.5 font-label text-label-md text-on-surface-muted">
            <span className="w-3 border-t border-dashed border-primary/70" aria-hidden="true" />
            1.5s Stage Target
          </span>
        </div>
      </div>

      {/* Recharts Bar Chart */}
      <div className="w-full h-60 min-w-0">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={chartData}
            margin={{ top: 12, right: 12, left: 4, bottom: 4 }}
            barCategoryGap="24%"
          >
            <CartesianGrid stroke="#262B35" strokeDasharray="3 3" vertical={false} />

            <XAxis
              dataKey="shortName"
              tick={{ fill: '#9AA3AF', fontSize: 12, fontFamily: 'JetBrains Mono, monospace' }}
              axisLine={{ stroke: '#262B35' }}
              tickLine={false}
            />

            <YAxis
              domain={[0, 3000]}
              ticks={[0, 750, 1500, 2250, 3000]}
              tickFormatter={(v: number) => formatMs(v)}
              tick={{ fill: '#9AA3AF', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
              axisLine={false}
              tickLine={false}
              width={48}
            />

            <Tooltip
              cursor={{ fill: 'rgba(38, 43, 53, 0.45)' }}
              content={<AgentEfficiencyTooltip />}
            />

            <ReferenceLine
              y={LATENCY_THRESHOLD_MS}
              stroke="#2DD4A7"
              strokeOpacity={0.5}
              strokeDasharray="4 4"
            />

            <Bar
              dataKey="latencyMs"
              name="Avg Response Time"
              radius={[4, 4, 0, 0]}
              maxBarSize={56}
              isAnimationActive={false}
              onClick={() => navigate('agents')}
              className="cursor-pointer"
            >
              {chartData.map((entry) => (
                <Cell
                  key={entry.id}
                  fill={entry.latencyMs > LATENCY_THRESHOLD_MS ? '#F59E0B' : '#2DD4A7'}
                  fillOpacity={0.88}
                />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
};
