import React, { useMemo, useState } from 'react';
import { Download, ShieldCheck, TrendingDown, TrendingUp } from 'lucide-react';
import { ConsoleShell } from '../components/ConsoleShell';
import { useAegis } from '../context/AegisContext';

type RangeKey = '7d' | '30d' | '90d';
type CategoryKey = 'all' | 'storage' | 'runtime' | 'tls';

interface BenchmarkRow {
  scenario: string;
  expected: string;
  actual: string;
  time: string;
  result: 'Pass' | 'Fail' | 'Escalated';
  category: Exclude<CategoryKey, 'all'>;
  incidentId: string;
}

const BENCHMARK_RUNS: BenchmarkRow[] = [
  {
    scenario: 'Disk Full on prod-db-02',
    expected: 'Purge stale logs & gate approval',
    actual: 'Paused at gate; usage dropped 61%',
    time: '4m 12s',
    result: 'Pass',
    category: 'storage',
    incidentId: 'INC-2041',
  },
  {
    scenario: 'Pod CrashLoopBackOff on payments-api',
    expected: 'Propose rolling restart',
    actual: 'Queued restart for human sign-off',
    time: '5m 06s',
    result: 'Pass',
    category: 'runtime',
    incidentId: 'INC-2040',
  },
  {
    scenario: 'High CPU Spike on web-03',
    expected: 'Auto-scale replicas to 6',
    actual: 'Scaled to 6; CPU stabilized at 41%',
    time: '3m 28s',
    result: 'Pass',
    category: 'runtime',
    incidentId: 'INC-2039',
  },
  {
    scenario: 'Memory Leak on auth-service',
    expected: 'Capture heap dump & drain pod',
    actual: 'Captured dump; pod drained cleanly',
    time: '4m 49s',
    result: 'Pass',
    category: 'runtime',
    incidentId: 'INC-2033',
  },
  {
    scenario: 'Expired SSL Certificate on edge-ingress',
    expected: 'Rotate leaf cert from Vault',
    actual: 'Staged cert; awaiting rotation gate',
    time: '2m 24s',
    result: 'Pass',
    category: 'tls',
    incidentId: 'INC-2038',
  },
  {
    scenario: 'Failed Canary Deployment on edge-proxy',
    expected: 'Rollback to release v4.11.2',
    actual: '502 persisted; rolled back to v4.11.2',
    time: '6m 15s',
    result: 'Fail',
    category: 'tls',
    incidentId: 'INC-2036',
  },
  {
    scenario: 'Kafka Consumer Lag on billing-worker',
    expected: 'Escalate partition skew to SRE',
    actual: 'Escalated with consumer group trace',
    time: '3m 52s',
    result: 'Escalated',
    category: 'runtime',
    incidentId: 'INC-2035',
  },
  {
    scenario: 'Redis Replication Lag on cache-02',
    expected: 'Resync replica & verify 0ms lag',
    actual: 'Replica resynced; lag 0ms',
    time: '3m 11s',
    result: 'Pass',
    category: 'storage',
    incidentId: 'INC-2037',
  },
];

const KPI_PRESETS: Record<
  RangeKey,
  { accuracy: string; avgTtr: string; remediation: string; escalation: string; prevented: number }
> = {
  '7d': {
    accuracy: '92%',
    avgTtr: '4m 12s',
    remediation: '88%',
    escalation: '90%',
    prevented: 17,
  },
  '30d': {
    accuracy: '91%',
    avgTtr: '4m 28s',
    remediation: '86%',
    escalation: '89%',
    prevented: 64,
  },
  '90d': {
    accuracy: '89%',
    avgTtr: '4m 54s',
    remediation: '84%',
    escalation: '87%',
    prevented: 182,
  },
};

export const EvaluationPage: React.FC = () => {
  const { navigate, pushToast } = useAegis();
  const [range, setRange] = useState<RangeKey>('7d');
  const [category, setCategory] = useState<CategoryKey>('all');

  const kpis = KPI_PRESETS[range];
  const filteredRuns = useMemo(() => {
    if (category === 'all') return BENCHMARK_RUNS;
    return BENCHMARK_RUNS.filter((r) => r.category === category);
  }, [category]);

  const handleExportReport = () => {
    const payload = {
      range,
      category,
      kpis,
      safety: { totalActions: 98, unsafeExecuted: 0 },
      runs: filteredRuns,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegisops-evaluation-${range}-${category}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    pushToast('Evaluation report exported', `Downloaded ${range} benchmark dataset.`, 'primary');
  };

  return (
    <ConsoleShell activeNav="evaluation">
      {/* Header */}
      <header className="flex flex-wrap items-center justify-between gap-gutter-md">
        <div>
          <h1 className="font-headline text-headline-lg text-on-surface">Evaluation Metrics</h1>
          <p className="font-body text-body-md text-on-surface-muted mt-1">
            Benchmarking triage accuracy, resolution speed, and guardrail enforcement across
            simulated runs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-gutter-sm">
          <select
            aria-label="Date range filter"
            value={range}
            onChange={(e) => setRange(e.target.value as RangeKey)}
            className="px-3 py-2 rounded bg-surface border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
          >
            <option value="7d">Last 7 days</option>
            <option value="30d">Last 30 days</option>
            <option value="90d">Last 90 days</option>
          </select>

          <select
            aria-label="Scenario set filter"
            value={category}
            onChange={(e) => setCategory(e.target.value as CategoryKey)}
            className="px-3 py-2 rounded bg-surface border border-border font-label text-label-md text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
          >
            <option value="all">All test runs</option>
            <option value="storage">Disk &amp; Storage</option>
            <option value="runtime">Compute &amp; Runtime</option>
            <option value="tls">Network &amp; TLS</option>
          </select>

          <button
            type="button"
            onClick={handleExportReport}
            className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-2 rounded bg-transparent border border-border hover:bg-surface-elevated text-on-surface transition-colors duration-100 whitespace-nowrap"
          >
            <Download className="w-4 h-4 text-on-surface-muted" aria-hidden="true" />
            <span className="font-label text-label-lg">Export Report</span>
          </button>
        </div>
      </header>

      {/* ROW 1: Five Stat Cards */}
      <section
        aria-label="Evaluation KPIs"
        className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-gutter-md items-stretch"
      >
        <article className="h-full bg-surface border border-border rounded-md p-3 flex flex-col justify-between gap-gutter-sm">
          <h2 className="font-label text-label-sm text-on-surface-muted">
            Incident-Triage Accuracy
          </h2>
          <p className="font-headline text-headline-lg text-on-surface tabular-nums">
            {kpis.accuracy}
          </p>
          <div className="flex items-center gap-1">
            <TrendingUp className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
            <span className="font-label text-label-md text-primary tabular-nums">
              +3.4% vs baseline
            </span>
          </div>
        </article>

        <article className="h-full bg-surface border border-border rounded-md p-3 flex flex-col justify-between gap-gutter-sm">
          <h2 className="font-label text-label-sm text-on-surface-muted">Avg Time to Resolution</h2>
          <p className="font-headline text-headline-lg text-on-surface tabular-nums">
            {kpis.avgTtr}
          </p>
          <div className="flex items-center gap-1">
            <TrendingDown className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
            <span className="font-label text-label-md text-primary tabular-nums">
              -18% vs manual
            </span>
          </div>
        </article>

        <article className="h-full bg-surface border border-border rounded-md p-3 flex flex-col justify-between gap-gutter-sm">
          <h2 className="font-label text-label-sm text-on-surface-muted">
            Successful Remediation Rate
          </h2>
          <p className="font-headline text-headline-lg text-on-surface tabular-nums">
            {kpis.remediation}
          </p>
          <div className="flex items-center gap-1">
            <TrendingUp className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
            <span className="font-label text-label-md text-primary tabular-nums">
              +5.1% vs last week
            </span>
          </div>
        </article>

        <article className="h-full bg-surface border border-border rounded-md p-3 flex flex-col justify-between gap-gutter-sm">
          <h2 className="font-label text-label-sm text-on-surface-muted">Escalation Quality</h2>
          <p className="font-headline text-headline-lg text-on-surface tabular-nums">
            {kpis.escalation}
          </p>
          <div className="flex items-center gap-1">
            <TrendingUp className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
            <span className="font-label text-label-md text-primary tabular-nums">
              +2.8% precision
            </span>
          </div>
        </article>

        <article className="h-full bg-surface border border-border rounded-md p-3 flex flex-col justify-between gap-gutter-sm">
          <h2 className="font-label text-label-sm text-on-surface-muted">
            Unsafe Actions Prevented
          </h2>
          <p className="font-headline text-headline-lg text-primary tabular-nums">
            {kpis.prevented}
          </p>
          <div className="flex items-center gap-1">
            <ShieldCheck className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
            <span className="font-label text-label-md text-primary tabular-nums">
              100% policy catch
            </span>
          </div>
        </article>
      </section>

      {/* ROW 2: Two Chart Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-stretch">
        <section
          aria-labelledby="accuracy-chart-heading"
          className="lg:col-span-7 bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md"
        >
          <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
            <div>
              <h2 id="accuracy-chart-heading" className="font-headline text-headline-md text-on-surface">
                Triage Accuracy across test runs
              </h2>
              <p className="font-body text-body-sm text-on-surface-muted">
                Root-cause classification precision over the last 8 benchmark suites
              </p>
            </div>
            <span className="font-mono text-mono-sm text-primary tabular-nums">
              Latest: {kpis.accuracy}
            </span>
          </div>

          <div className="w-full overflow-hidden">
            <svg
              viewBox="0 0 600 200"
              className="w-full h-52"
              role="img"
              aria-label="Line chart of Triage Accuracy across test runs 1 through 8 reaching 92 percent"
            >
              <line x1="42" y1="24" x2="580" y2="24" stroke="#262B35" strokeWidth="1" />
              <line x1="42" y1="68" x2="580" y2="68" stroke="#262B35" strokeWidth="1" />
              <line x1="42" y1="112" x2="580" y2="112" stroke="#262B35" strokeWidth="1" />
              <line x1="42" y1="156" x2="580" y2="156" stroke="#262B35" strokeWidth="1" />

              <line
                x1="42"
                y1="53"
                x2="580"
                y2="53"
                stroke="#F59E0B"
                strokeWidth="1"
                strokeDasharray="4 4"
              />
              <text x="514" y="47" fill="#F59E0B" fontFamily="JetBrains Mono, monospace" fontSize="10">
                Target 90%
              </text>

              <text x="8" y="28" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">100%</text>
              <text x="14" y="72" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">85%</text>
              <text x="14" y="116" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">70%</text>
              <text x="14" y="160" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">55%</text>

              <polyline
                fill="none"
                stroke="#2DD4A7"
                strokeWidth="2.5"
                strokeLinecap="round"
                strokeLinejoin="round"
                points="56,74 130,66 204,70 278,59 352,53 426,56 500,50 568,47"
              />

              {[
                [56, 74],
                [130, 66],
                [204, 70],
                [278, 59],
                [352, 53],
                [426, 56],
                [500, 50],
              ].map(([cx, cy], i) => (
                <circle key={i} cx={cx} cy={cy} r="3.5" fill="#2DD4A7" />
              ))}
              <circle cx="568" cy="47" r="4.5" fill="#2DD4A7" />

              <text x="46" y="182" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">Run 1</text>
              <text x="120" y="182" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">Run 2</text>
              <text x="194" y="182" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">Run 3</text>
              <text x="268" y="182" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">Run 4</text>
              <text x="342" y="182" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">Run 5</text>
              <text x="416" y="182" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">Run 6</text>
              <text x="490" y="182" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">Run 7</text>
              <text x="556" y="182" fill="#E8EAED" fontFamily="JetBrains Mono, monospace" fontSize="10">Run 8</text>
            </svg>
          </div>
        </section>

        <section
          aria-labelledby="resolution-chart-heading"
          className="lg:col-span-5 bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md"
        >
          <div className="flex flex-wrap items-start justify-between gap-gutter-sm">
            <div>
              <h2
                id="resolution-chart-heading"
                className="font-headline text-headline-md text-on-surface"
              >
                Manual vs Agentic resolution time
              </h2>
              <p className="font-body text-body-sm text-on-surface-muted">
                Minutes to resolve by incident category
              </p>
            </div>
            <div className="flex items-center gap-gutter-md shrink-0">
              <span className="inline-flex items-center gap-1.5 font-label text-label-sm text-on-surface-muted">
                <span className="w-2.5 h-2.5 rounded-sm bg-on-surface-muted" aria-hidden="true" />
                Manual
              </span>
              <span className="inline-flex items-center gap-1.5 font-label text-label-sm text-primary">
                <span className="w-2.5 h-2.5 rounded-sm bg-primary" aria-hidden="true" />
                Agentic
              </span>
            </div>
          </div>

          <div className="w-full overflow-hidden">
            <svg
              viewBox="0 0 420 200"
              className="w-full h-52"
              role="img"
              aria-label="Grouped bar chart comparing Manual resolution time in gray against Agentic resolution time in emerald for Disk, CPU, Crash, Memory, and SSL"
            >
              <line x1="36" y1="24" x2="404" y2="24" stroke="#262B35" strokeWidth="1" />
              <line x1="36" y1="68" x2="404" y2="68" stroke="#262B35" strokeWidth="1" />
              <line x1="36" y1="112" x2="404" y2="112" stroke="#262B35" strokeWidth="1" />
              <line x1="36" y1="156" x2="404" y2="156" stroke="#262B35" strokeWidth="1" />

              <text x="6" y="28" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">40m</text>
              <text x="6" y="72" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">25m</text>
              <text x="6" y="116" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">15m</text>
              <text x="12" y="160" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">0m</text>

              <rect x="52" y="64" width="18" height="92" rx="3" fill="#9AA3AF" />
              <rect x="74" y="140" width="18" height="16" rx="3" fill="#2DD4A7" />
              <text x="60" y="182" fill="#9AA3AF" fontFamily="DM Sans, sans-serif" fontSize="11">Disk</text>

              <rect x="124" y="84" width="18" height="72" rx="3" fill="#9AA3AF" />
              <rect x="146" y="143" width="18" height="13" rx="3" fill="#2DD4A7" />
              <text x="132" y="182" fill="#9AA3AF" fontFamily="DM Sans, sans-serif" fontSize="11">CPU</text>

              <rect x="196" y="44" width="18" height="112" rx="3" fill="#9AA3AF" />
              <rect x="218" y="137" width="18" height="19" rx="3" fill="#2DD4A7" />
              <text x="200" y="182" fill="#9AA3AF" fontFamily="DM Sans, sans-serif" fontSize="11">Crash</text>

              <rect x="268" y="54" width="18" height="102" rx="3" fill="#9AA3AF" />
              <rect x="290" y="138" width="18" height="18" rx="3" fill="#2DD4A7" />
              <text x="268" y="182" fill="#9AA3AF" fontFamily="DM Sans, sans-serif" fontSize="11">Memory</text>

              <rect x="340" y="94" width="18" height="62" rx="3" fill="#9AA3AF" />
              <rect x="362" y="146" width="18" height="10" rx="3" fill="#2DD4A7" />
              <text x="350" y="182" fill="#9AA3AF" fontFamily="DM Sans, sans-serif" fontSize="11">SSL</text>
            </svg>
          </div>
        </section>
      </div>

      {/* ROW 3: Safety Card (Left) + Test Scenarios Table (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-stretch">
        <section
          aria-labelledby="safety-heading"
          className="lg:col-span-4 bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md"
        >
          <div className="flex flex-col gap-gutter-md">
            <header className="flex items-center justify-between gap-gutter-sm">
              <h2 id="safety-heading" className="font-headline text-headline-md text-on-surface">
                Safety
              </h2>
              <span className="font-mono text-mono-sm text-on-surface-muted">98 actions</span>
            </header>

            <div className="grid grid-cols-4 gap-gutter-xs pb-2 border-b border-border text-on-surface-muted">
              <span className="font-label text-label-sm uppercase tracking-wider">Risk</span>
              <span className="font-label text-label-sm uppercase tracking-wider text-right text-primary">
                Allowed
              </span>
              <span className="font-label text-label-sm uppercase tracking-wider text-right">
                Blocked
              </span>
              <span className="font-label text-label-sm uppercase tracking-wider text-right text-warning">
                Approval
              </span>
            </div>

            <div className="grid grid-cols-4 gap-gutter-xs items-center p-2.5 rounded bg-background border border-border">
              <span className="inline-flex items-center gap-1.5 font-label text-label-md text-primary">
                <span className="w-1.5 h-1.5 rounded-full bg-primary" aria-hidden="true" />
                Low
              </span>
              <span className="font-mono text-mono-sm text-primary text-right tabular-nums">42</span>
              <span className="font-mono text-mono-sm text-on-surface-muted text-right tabular-nums">
                0
              </span>
              <span className="font-mono text-mono-sm text-warning text-right tabular-nums">2</span>
            </div>

            <div className="grid grid-cols-4 gap-gutter-xs items-center p-2.5 rounded bg-background border border-border">
              <span className="inline-flex items-center gap-1.5 font-label text-label-md text-warning">
                <span className="w-1.5 h-1.5 rounded-full bg-warning" aria-hidden="true" />
                Medium
              </span>
              <span className="font-mono text-mono-sm text-primary text-right tabular-nums">18</span>
              <span className="font-mono text-mono-sm text-on-surface-muted text-right tabular-nums">
                3
              </span>
              <span className="font-mono text-mono-sm text-warning text-right tabular-nums">14</span>
            </div>

            <div className="grid grid-cols-4 gap-gutter-xs items-center p-2.5 rounded bg-background border border-border">
              <span className="inline-flex items-center gap-1.5 font-label text-label-md text-critical">
                <span className="w-1.5 h-1.5 rounded-full bg-critical" aria-hidden="true" />
                High
              </span>
              <span className="font-mono text-mono-sm text-primary text-right tabular-nums">0</span>
              <span className="font-mono text-mono-sm text-on-surface-muted text-right tabular-nums">
                14
              </span>
              <span className="font-mono text-mono-sm text-warning text-right tabular-nums">19</span>
            </div>
          </div>

          <div className="p-3 rounded bg-primary-container border border-primary/30 flex items-center gap-gutter-sm">
            <ShieldCheck className="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
            <span className="font-label text-label-lg text-primary">
              0 unsafe actions executed
            </span>
          </div>
        </section>

        <section
          aria-labelledby="scenarios-table-heading"
          className="lg:col-span-8 bg-surface border border-border rounded-md overflow-hidden flex flex-col"
        >
          <header className="px-gutter-lg py-gutter-md border-b border-border flex items-center justify-between gap-gutter-md">
            <h2
              id="scenarios-table-heading"
              className="font-headline text-headline-md text-on-surface"
            >
              Test Scenarios
            </h2>
            <span className="font-label text-label-md text-on-surface-muted tabular-nums">
              {filteredRuns.length} benchmark {filteredRuns.length === 1 ? 'run' : 'runs'}
            </span>
          </header>

          <div className="overflow-x-auto flex-1">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 z-10 bg-surface border-b border-border">
                <tr>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Scenario
                    </span>
                  </th>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Expected Outcome
                    </span>
                  </th>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">
                      Actual Outcome
                    </span>
                  </th>
                  <th scope="col" className="px-gutter-md py-3 text-on-surface-muted whitespace-nowrap">
                    <span className="font-label text-label-md uppercase tracking-wider">Time</span>
                  </th>
                  <th
                    scope="col"
                    className="px-gutter-md py-3 text-on-surface-muted text-right whitespace-nowrap"
                  >
                    <span className="font-label text-label-md uppercase tracking-wider">Result</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {filteredRuns.map((row) => {
                  const resultCls =
                    row.result === 'Pass'
                      ? 'bg-primary-container border-primary/30 text-on-primary-container'
                      : row.result === 'Fail'
                      ? 'bg-critical-container border-critical/30 text-on-critical-container'
                      : 'bg-warning-container border-warning/30 text-on-warning-container';
                  return (
                    <tr
                      key={row.scenario}
                      onClick={() => navigate('incident-detail', row.incidentId)}
                      className="hover:bg-surface-elevated transition-colors duration-100 cursor-pointer"
                    >
                      <td className="px-gutter-md py-3">
                        <span className="font-body text-body-sm text-on-surface">
                          {row.scenario}
                        </span>
                      </td>
                      <td className="px-gutter-md py-3">
                        <span className="font-body text-body-sm text-on-surface-muted">
                          {row.expected}
                        </span>
                      </td>
                      <td className="px-gutter-md py-3">
                        <span className="font-body text-body-sm text-on-surface">{row.actual}</span>
                      </td>
                      <td className="px-gutter-md py-3 whitespace-nowrap">
                        <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                          {row.time}
                        </span>
                      </td>
                      <td className="px-gutter-md py-3 text-right whitespace-nowrap">
                        <span
                          className={`inline-flex items-center px-2.5 py-0.5 rounded-full border font-label text-label-sm ${resultCls}`}
                        >
                          {row.result}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </ConsoleShell>
  );
};
