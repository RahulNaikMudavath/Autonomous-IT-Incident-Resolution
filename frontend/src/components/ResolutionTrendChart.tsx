import React, { useMemo, useState } from 'react';
import {
  Area,
  CartesianGrid,
  ComposedChart,
  Line,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useAegis } from '../context/AegisContext';
import { ResolutionTrendPoint } from '../types/aegis';

type WindowRange = '30d' | '14d' | '7d';
type ComparisonMode = 'p95' | 'manual';

function formatMinutesAsDuration(minutes: number): string {
  const wholeMins = Math.floor(minutes);
  const secs = Math.round((minutes - wholeMins) * 60);
  if (secs === 60) {
    return `${wholeMins + 1}m 00s`;
  }
  return `${wholeMins}m ${String(secs).padStart(2, '0')}s`;
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{
    dataKey?: string;
    value?: number;
    payload?: ResolutionTrendPoint;
  }>;
  comparisonMode: ComparisonMode;
}

const ResolutionTooltip: React.FC<CustomTooltipProps> = ({
  active,
  payload,
  comparisonMode,
}) => {
  if (!active || !payload || payload.length === 0) return null;
  const point = payload[0]?.payload;
  if (!point) return null;

  return (
    <div className="rounded-md bg-surface-elevated border border-border p-3 shadow-xl min-w-[200px]">
      <div className="flex items-center justify-between gap-4 pb-2 mb-2 border-b border-border">
        <span className="font-mono text-mono-sm text-on-surface">{point.fullDate}</span>
        <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
          {point.incidentsResolved} resolved
        </span>
      </div>

      <div className="flex flex-col gap-1.5">
        <div className="flex items-center justify-between gap-4">
          <span className="inline-flex items-center gap-1.5 font-body text-body-sm text-on-surface-muted">
            <span className="w-2 h-2 rounded-full bg-primary" aria-hidden="true" />
            Median MTTR
          </span>
          <span className="font-mono text-mono-sm text-primary tabular-nums">
            {formatMinutesAsDuration(point.medianMinutes)}
          </span>
        </div>

        {comparisonMode === 'p95' ? (
          <div className="flex items-center justify-between gap-4">
            <span className="inline-flex items-center gap-1.5 font-body text-body-sm text-on-surface-muted">
              <span className="w-2 h-2 rounded-full bg-warning" aria-hidden="true" />
              P95 Resolution
            </span>
            <span className="font-mono text-mono-sm text-warning tabular-nums">
              {formatMinutesAsDuration(point.p95Minutes)}
            </span>
          </div>
        ) : (
          <div className="flex items-center justify-between gap-4">
            <span className="inline-flex items-center gap-1.5 font-body text-body-sm text-on-surface-muted">
              <span className="w-2 h-2 rounded-full bg-on-surface-muted" aria-hidden="true" />
              Manual Baseline
            </span>
            <span className="font-mono text-mono-sm text-on-surface tabular-nums">
              {formatMinutesAsDuration(point.manualBaselineMinutes)}
            </span>
          </div>
        )}
      </div>
    </div>
  );
};

export const ResolutionTrendChart: React.FC = () => {
  const { dashboardStats } = useAegis();
  const [windowRange, setWindowRange] = useState<WindowRange>('30d');
  const [comparisonMode, setComparisonMode] = useState<ComparisonMode>('p95');

  const chartData = useMemo(() => {
    const series = dashboardStats?.resolutionTrend ?? [];
    if (windowRange === '7d') return series.slice(-7);
    if (windowRange === '14d') return series.slice(-14);
    return series;
  }, [dashboardStats, windowRange]);

  const summary = useMemo(() => {
    if (chartData.length === 0) {
      return {
        latestMedian: '—',
        latestP95: '—',
        avgMedian: '—',
        totalResolved: 0,
        deltaPct: 0,
      };
    }
    const first = chartData[0];
    const latest = chartData[chartData.length - 1];
    const avgMedian =
      chartData.reduce((acc, pt) => acc + pt.medianMinutes, 0) / chartData.length;
    const totalResolved = chartData.reduce((acc, pt) => acc + pt.incidentsResolved, 0);
    const deltaPct =
      first && first.medianMinutes > 0
        ? Math.round(((latest.medianMinutes - first.medianMinutes) / first.medianMinutes) * 1000) / 10
        : 0;

    return {
      latestMedian: formatMinutesAsDuration(latest.medianMinutes),
      latestP95: formatMinutesAsDuration(latest.p95Minutes),
      avgMedian: formatMinutesAsDuration(avgMedian),
      totalResolved,
      deltaPct,
    };
  }, [chartData]);

  const yDomainMax = comparisonMode === 'manual' ? 30 : 20;

  return (
    <section
      aria-labelledby="resolution-trend-heading"
      className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-md"
    >
      {/* Header Row */}
      <div className="flex flex-wrap items-start justify-between gap-gutter-md">
        <div className="flex flex-col gap-1">
          <h2
            id="resolution-trend-heading"
            className="font-headline text-headline-md text-on-surface"
          >
            Incident Resolution Time Trends
          </h2>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-body text-body-sm text-on-surface-muted">
            <span>Median MTTR and P95 latency over the last {windowRange === '30d' ? '30 days' : windowRange === '14d' ? '14 days' : '7 days'}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-mono-sm text-primary tabular-nums">
              {summary.deltaPct}% change ({summary.latestMedian} latest)
            </span>
          </div>
        </div>

        {/* Interactive Controls */}
        <div className="flex flex-wrap items-center gap-gutter-sm">
          <div
            role="group"
            aria-label="Comparison series"
            className="inline-flex items-center p-1 rounded bg-background border border-border"
          >
            <button
              type="button"
              aria-pressed={comparisonMode === 'p95'}
              onClick={() => setComparisonMode('p95')}
              className={`px-2.5 py-1 rounded-sm font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
                comparisonMode === 'p95'
                  ? 'bg-primary-container border border-primary/30 text-primary'
                  : 'border border-transparent text-on-surface-muted hover:text-on-surface'
              }`}
            >
              Median &amp; P95
            </button>
            <button
              type="button"
              aria-pressed={comparisonMode === 'manual'}
              onClick={() => setComparisonMode('manual')}
              className={`px-2.5 py-1 rounded-sm font-label text-label-md transition-colors whitespace-nowrap shrink-0 ${
                comparisonMode === 'manual'
                  ? 'bg-primary-container border border-primary/30 text-primary'
                  : 'border border-transparent text-on-surface-muted hover:text-on-surface'
              }`}
            >
              vs Manual Baseline
            </button>
          </div>

          <div
            role="group"
            aria-label="Time window"
            className="inline-flex items-center p-1 rounded bg-background border border-border"
          >
            {(['30d', '14d', '7d'] as const).map((range) => {
              const active = windowRange === range;
              return (
                <button
                  key={range}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setWindowRange(range)}
                  className={`px-2.5 py-1 rounded-sm font-mono text-mono-sm transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-surface-elevated border border-border text-on-surface'
                      : 'border border-transparent text-on-surface-muted hover:text-on-surface'
                  }`}
                >
                  {range.toUpperCase()}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Summary Figures + Legend */}
      <div className="flex flex-wrap items-center justify-between gap-gutter-md py-3 border-y border-border">
        <div className="flex flex-wrap items-center gap-x-gutter-xl gap-y-gutter-sm">
          <div className="flex flex-col">
            <span className="font-label text-label-sm text-on-surface-muted">Current Median</span>
            <span className="font-mono text-title-md text-primary tabular-nums">
              {summary.latestMedian}
            </span>
          </div>
          <div className="flex flex-col">
            <span className="font-label text-label-sm text-on-surface-muted">
              {windowRange.toUpperCase()} Avg MTTR
            </span>
            <span className="font-mono text-title-md text-on-surface tabular-nums">
              {summary.avgMedian}
            </span>
          </div>
          <div className="flex flex-col">
            <span className="font-label text-label-sm text-on-surface-muted">Current P95</span>
            <span className="font-mono text-title-md text-warning tabular-nums">
              {summary.latestP95}
            </span>
          </div>
          <div className="flex flex-col">
            <span className="font-label text-label-sm text-on-surface-muted">
              Incidents Resolved
            </span>
            <span className="font-mono text-title-md text-on-surface tabular-nums">
              {summary.totalResolved.toLocaleString()}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-md">
          <span className="inline-flex items-center gap-1.5 font-label text-label-md text-on-surface-muted">
            <span className="w-2.5 h-2.5 rounded-sm bg-primary" aria-hidden="true" />
            Median MTTR
          </span>
          {comparisonMode === 'p95' ? (
            <span className="inline-flex items-center gap-1.5 font-label text-label-md text-on-surface-muted">
              <span className="w-2.5 h-0.5 bg-warning" aria-hidden="true" />
              P95 Latency
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 font-label text-label-md text-on-surface-muted">
              <span className="w-2.5 h-0.5 bg-on-surface-muted" aria-hidden="true" />
              Manual Baseline
            </span>
          )}
          <span className="inline-flex items-center gap-1.5 font-label text-label-md text-on-surface-muted">
            <span className="w-3 border-t border-dashed border-primary/70" aria-hidden="true" />
            5m SLO Target
          </span>
        </div>
      </div>

      {/* Recharts Visualization */}
      <div className="w-full h-64 min-w-0">
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart
            data={chartData}
            margin={{ top: 10, right: 12, left: 0, bottom: 4 }}
          >
            <defs>
              <linearGradient id="mttrAreaFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#2DD4A7" stopOpacity={0.28} />
                <stop offset="95%" stopColor="#2DD4A7" stopOpacity={0.0} />
              </linearGradient>
            </defs>

            <CartesianGrid stroke="#262B35" strokeDasharray="3 3" vertical={false} />

            <XAxis
              dataKey="date"
              tick={{ fill: '#9AA3AF', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
              axisLine={{ stroke: '#262B35' }}
              tickLine={false}
              minTickGap={24}
            />

            <YAxis
              domain={[0, yDomainMax]}
              tickFormatter={(v) => `${v}m`}
              tick={{ fill: '#9AA3AF', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
              axisLine={false}
              tickLine={false}
              width={40}
            />

            <Tooltip
              cursor={{ stroke: '#262B35', strokeWidth: 1 }}
              content={<ResolutionTooltip comparisonMode={comparisonMode} />}
            />

            <ReferenceLine
              y={5}
              stroke="#2DD4A7"
              strokeOpacity={0.45}
              strokeDasharray="4 4"
            />

            {comparisonMode === 'p95' ? (
              <Line
                type="monotone"
                dataKey="p95Minutes"
                name="P95 Resolution"
                stroke="#F59E0B"
                strokeWidth={2}
                dot={false}
                activeDot={{ r: 4, fill: '#F59E0B', stroke: '#0F1115', strokeWidth: 2 }}
                isAnimationActive={false}
              />
            ) : (
              <Line
                type="monotone"
                dataKey="manualBaselineMinutes"
                name="Manual Baseline"
                stroke="#9AA3AF"
                strokeWidth={2}
                strokeDasharray="5 4"
                dot={false}
                activeDot={{ r: 4, fill: '#9AA3AF', stroke: '#0F1115', strokeWidth: 2 }}
                isAnimationActive={false}
              />
            )}

            <Area
              type="monotone"
              dataKey="medianMinutes"
              name="Median MTTR"
              stroke="#2DD4A7"
              strokeWidth={2.5}
              fill="url(#mttrAreaFill)"
              activeDot={{ r: 4.5, fill: '#2DD4A7', stroke: '#0F1115', strokeWidth: 2 }}
              isAnimationActive={false}
            />
          </ComposedChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
};
