import React from 'react';
import {
  CheckCircle2,
  ClipboardList,
  Cpu,
  GitMerge,
  Layers,
  Play,
  Radar,
  RotateCcw,
  Search,
  ShieldAlert,
  Terminal,
  UserCheck,
} from 'lucide-react';
import { useAegis } from '../context/AegisContext';

export const LandingPage: React.FC = () => {
  const { navigate } = useAegis();

  const scrollToSection = (id: string) => {
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: 'smooth' });
  };

  return (
    <div className="min-h-screen flex flex-col bg-background text-on-background">
      {/* Top Site Navigation */}
      <header className="h-topbar-height border-b border-border bg-surface sticky top-0 z-30">
        <div className="max-w-6xl mx-auto h-full px-gutter-lg flex items-center justify-between gap-gutter-md">
          <button
            type="button"
            onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
            className="flex items-center gap-gutter-sm shrink-0"
          >
            <div className="w-8 h-8 rounded bg-primary-container border border-primary/30 flex items-center justify-center text-primary shrink-0">
              <ShieldAlert className="w-4 h-4" aria-hidden="true" />
            </div>
            <span className="font-title text-title-md text-on-surface whitespace-nowrap">
              AegisOps
            </span>
          </button>

          <nav aria-label="Landing Navigation" className="hidden md:flex items-center gap-gutter-lg">
            <button
              type="button"
              onClick={() => scrollToSection('how-it-works')}
              className="font-label text-label-lg text-on-surface-muted hover:text-on-surface transition-colors whitespace-nowrap shrink-0"
            >
              How It Works
            </button>
            <button
              type="button"
              onClick={() => scrollToSection('agents')}
              className="font-label text-label-lg text-on-surface-muted hover:text-on-surface transition-colors whitespace-nowrap shrink-0"
            >
              Agents
            </button>
            <button
              type="button"
              onClick={() => scrollToSection('safety')}
              className="font-label text-label-lg text-on-surface-muted hover:text-on-surface transition-colors whitespace-nowrap shrink-0"
            >
              Safety
            </button>
          </nav>

          <button
            type="button"
            onClick={() => navigate('dashboard')}
            className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-primary hover:bg-primary-hover text-on-primary transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary whitespace-nowrap shrink-0"
          >
            <span className="font-label text-label-lg">View Live Demo</span>
          </button>
        </div>
      </header>

      <main id="top" className="flex-1">
        {/* HERO SECTION */}
        <section
          aria-label="Hero"
          className="max-w-6xl mx-auto px-gutter-lg py-16 grid grid-cols-1 lg:grid-cols-12 gap-gutter-xl items-center"
        >
          <div className="lg:col-span-6 flex flex-col gap-gutter-lg">
            <div className="inline-flex items-center gap-2 self-start px-3 py-1 rounded-full bg-primary-container border border-primary/30 text-primary">
              <span className="w-2 h-2 rounded-full bg-primary animate-pulse" aria-hidden="true" />
              <span className="font-label text-label-md">Multi-Agent Operations Console</span>
            </div>

            <h1 className="font-headline text-[32px] sm:text-[36px] leading-[1.2] tracking-[-0.02em] font-semibold text-on-surface text-balance">
              Resolve incidents autonomously. Approve what matters.
            </h1>

            <p className="font-body text-body-md text-on-surface-muted text-pretty">
              Six coordinated AI agents investigate alerts, draft verified remediation plans, and
              enforce immutable auditability with human sign-off on high-impact actions.
            </p>

            <div className="flex flex-wrap items-center gap-gutter-md">
              <button
                type="button"
                onClick={() => navigate('dashboard')}
                className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-primary hover:bg-primary-hover text-on-primary transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary whitespace-nowrap"
              >
                <Play className="w-4 h-4" aria-hidden="true" />
                <span className="font-label text-label-lg">View Live Demo</span>
              </button>

              <button
                type="button"
                onClick={() => scrollToSection('how-it-works')}
                className="inline-flex items-center justify-center gap-gutter-sm px-gutter-md py-gutter-sm rounded bg-transparent border border-border hover:bg-surface-elevated text-on-surface transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary whitespace-nowrap"
              >
                <span className="font-label text-label-lg">How It Works</span>
              </button>
            </div>
          </div>

          {/* Right: Product Mockup of Incident Detail Screen with soft emerald glow */}
          <div className="lg:col-span-6">
            <div
              className="bg-surface border border-primary/40 rounded-md overflow-hidden flex flex-col cursor-pointer hover:border-primary/70 transition-colors"
              style={{ boxShadow: '0 0 64px -16px rgba(45, 212, 167, 0.25)' }}
              aria-label="Incident Detail Console Preview"
              onClick={() => navigate('incident-detail', 'INC-2041')}
            >
              {/* Mock Window Chrome */}
              <div className="px-gutter-md py-2.5 bg-background border-b border-border flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 shrink-0">
                  <span className="w-2.5 h-2.5 rounded-full bg-critical/70" aria-hidden="true" />
                  <span className="w-2.5 h-2.5 rounded-full bg-warning/70" aria-hidden="true" />
                  <span className="w-2.5 h-2.5 rounded-full bg-primary/70" aria-hidden="true" />
                </div>
                <span className="font-mono text-mono-sm text-on-surface-muted truncate">
                  console.aegisops.internal / INC-2041
                </span>
                <span className="px-2 py-0.5 rounded-full bg-warning-container border border-warning/30 text-on-warning-container font-label text-label-sm whitespace-nowrap shrink-0">
                  Awaiting Approval
                </span>
              </div>

              {/* Mock Incident Detail Content */}
              <div className="p-gutter-lg flex flex-col gap-gutter-md">
                <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
                  <div className="flex items-center gap-gutter-sm">
                    <span className="font-mono text-mono-sm text-primary bg-primary-container px-2 py-0.5 rounded-sm border border-primary/30">
                      INC-2041
                    </span>
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-critical-container border border-critical/30 text-on-critical-container font-label text-label-sm">
                      <span className="w-1.5 h-1.5 rounded-full bg-critical" aria-hidden="true" /> High
                    </span>
                  </div>
                  <span className="font-mono text-mono-sm text-on-surface-muted">prod-db-02</span>
                </div>

                <p className="font-headline text-title-md text-on-surface">
                  Disk usage at 94% on prod-db-02
                </p>

                {/* Mini Pipeline Strip */}
                <div className="grid grid-cols-5 gap-1.5">
                  <span className="px-2 py-1 rounded bg-primary-container border border-primary/30 text-primary font-label text-label-sm text-center">
                    Triage
                  </span>
                  <span className="px-2 py-1 rounded bg-primary-container border border-primary/30 text-primary font-label text-label-sm text-center">
                    Investigate
                  </span>
                  <span className="px-2 py-1 rounded bg-warning-container border border-warning/40 text-warning font-label text-label-sm text-center">
                    Planner
                  </span>
                  <span className="px-2 py-1 rounded bg-background border border-border text-on-surface-muted font-label text-label-sm text-center">
                    Executor
                  </span>
                  <span className="px-2 py-1 rounded bg-background border border-border text-on-surface-muted font-label text-label-sm text-center">
                    Validate
                  </span>
                </div>

                {/* Mini Hypothesis + Log */}
                <div className="p-3 rounded bg-background border border-border flex flex-col gap-2">
                  <div className="flex items-center justify-between">
                    <span className="font-body text-body-sm text-on-surface">
                      Root Cause: Log rotation failure
                    </span>
                    <span className="font-mono text-mono-sm text-primary tabular-nums">87%</span>
                  </div>
                  <div className="w-full h-1.5 rounded-full bg-surface border border-border overflow-hidden">
                    <div className="h-full bg-primary rounded-full" style={{ width: '87%' }} />
                  </div>
                  <pre className="font-mono text-mono-sm text-critical pt-1 overflow-x-auto">
                    ERROR logrotate: permission denied on /var/log/postgresql
                  </pre>
                </div>

                {/* Mini Approval Footer */}
                <div className="p-3 rounded bg-background border border-warning/40 flex flex-wrap items-center justify-between gap-gutter-sm">
                  <span className="font-body text-body-sm text-on-surface">
                    Step 3: Purge 165 GB stale archives
                  </span>
                  <div className="flex items-center gap-gutter-xs">
                    <span className="px-3 py-1 rounded bg-primary text-on-primary font-label text-label-md">
                      Approve
                    </span>
                    <span className="px-3 py-1 rounded border border-critical text-critical font-label text-label-md">
                      Reject
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* SECTION 1: How It Works */}
        <section id="how-it-works" aria-labelledby="how-heading" className="border-t border-border bg-surface/40">
          <div className="max-w-6xl mx-auto px-gutter-lg py-16 flex flex-col gap-gutter-lg">
            <div>
              <h2 id="how-heading" className="font-headline text-headline-md text-on-surface">
                How it works
              </h2>
              <p className="font-body text-body-md text-on-surface-muted mt-1">
                From noisy alert storm to verified recovery in five deterministic stages.
              </p>
            </div>

            <ol className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-gutter-md items-stretch">
              <li className="bg-surface border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <span className="p-2 rounded bg-primary-container border border-primary/30 text-primary">
                    <Radar className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <span className="font-mono text-mono-sm text-on-surface-muted">01</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Detect</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Ingests alerts and groups correlated signals into a single incident.
                </p>
              </li>

              <li className="bg-surface border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <span className="p-2 rounded bg-primary-container border border-primary/30 text-primary">
                    <Search className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <span className="font-mono text-mono-sm text-on-surface-muted">02</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Investigate</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Queries logs, metrics, and runbooks to rank root-cause hypotheses.
                </p>
              </li>

              <li className="bg-surface border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <span className="p-2 rounded bg-warning-container border border-warning/30 text-warning">
                    <ClipboardList className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <span className="font-mono text-mono-sm text-on-surface-muted">03</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Plan</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Builds ordered remediation steps with risk tiers and rollback specs.
                </p>
              </li>

              <li className="bg-surface border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <span className="p-2 rounded bg-critical-container border border-critical/30 text-critical">
                    <Terminal className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <span className="font-mono text-mono-sm text-on-surface-muted">04</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Execute</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Runs low-risk steps under policy; pauses high-risk actions for humans.
                </p>
              </li>

              <li className="bg-surface border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <span className="p-2 rounded bg-primary-container border border-primary/30 text-primary">
                    <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                  </span>
                  <span className="font-mono text-mono-sm text-on-surface-muted">05</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Validate</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Confirms SLO recovery and writes an immutable post-incident summary.
                </p>
              </li>
            </ol>
          </div>
        </section>

        {/* SECTION 2: Six Specialized Agents */}
        <section id="agents" aria-labelledby="agents-heading" className="border-t border-border">
          <div className="max-w-6xl mx-auto px-gutter-lg py-16 flex flex-col gap-gutter-lg">
            <div>
              <h2 id="agents-heading" className="font-headline text-headline-md text-on-surface">
                Six specialized agents
              </h2>
              <p className="font-body text-body-md text-on-surface-muted mt-1">
                Each agent operates with scoped permissions and explicit tool boundaries.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-gutter-md items-stretch">
              <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <Cpu className="w-5 h-5 text-primary" aria-hidden="true" />
                  <span className="font-label text-label-sm text-warning">Planning only</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Orchestrator</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Coordinates incident state transitions, SLA timers, and agent handoffs.
                </p>
              </article>

              <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <GitMerge className="w-5 h-5 text-primary" aria-hidden="true" />
                  <span className="font-label text-label-sm text-primary">Read-only</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Triage &amp; Correlation</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Deduplicates noisy alert storms and assigns initial blast-radius severity.
                </p>
              </article>

              <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <Search className="w-5 h-5 text-primary" aria-hidden="true" />
                  <span className="font-label text-label-sm text-primary">Read-only</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Investigation &amp; RCA</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Correlates logs, traces, and runbooks into ranked root-cause hypotheses.
                </p>
              </article>

              <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <ClipboardList className="w-5 h-5 text-warning" aria-hidden="true" />
                  <span className="font-label text-label-sm text-warning">Planning only</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Remediation Planner</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Drafts step-by-step fix plans with risk classification and rollback hooks.
                </p>
              </article>

              <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <Terminal className="w-5 h-5 text-critical" aria-hidden="true" />
                  <span className="font-label text-label-sm text-critical">Policy-gated</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Executor</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Applies approved commands and triggers automatic rollbacks on regression.
                </p>
              </article>

              <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-sm">
                <div className="flex items-center justify-between">
                  <CheckCircle2 className="w-5 h-5 text-primary" aria-hidden="true" />
                  <span className="font-label text-label-sm text-primary">Read-only</span>
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Validation &amp; Reporting</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Verifies post-fix health probes and compiles audit-ready summaries.
                </p>
              </article>
            </div>
          </div>
        </section>

        {/* SECTION 3: Safety by Design */}
        <section id="safety" aria-labelledby="safety-heading" className="border-t border-border bg-surface/40">
          <div className="max-w-6xl mx-auto px-gutter-lg py-16 flex flex-col gap-gutter-lg">
            <div>
              <h2 id="safety-heading" className="font-headline text-headline-md text-on-surface">
                Safety by design
              </h2>
              <p className="font-body text-body-md text-on-surface-muted mt-1">
                Guardrails are enforced at the execution layer, never left to prompt instructions.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-gutter-lg items-stretch">
              <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-sm">
                <div className="p-2 rounded bg-primary-container border border-primary/30 text-primary self-start">
                  <Layers className="w-4 h-4" aria-hidden="true" />
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Risk-tiered actions</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Every tool call is classified as Low, Medium, or High risk before execution,
                  separating read-only diagnostics from state-changing commands.
                </p>
              </article>

              <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-sm">
                <div className="p-2 rounded bg-warning-container border border-warning/30 text-warning self-start">
                  <UserCheck className="w-4 h-4" aria-hidden="true" />
                </div>
                <h3 className="font-headline text-title-md text-on-surface">Human approval</h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  High-impact actions such as service restarts, data purges, and production
                  rollbacks pause automatically until an operator signs off.
                </p>
              </article>

              <article className="bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-sm">
                <div className="p-2 rounded bg-critical-container border border-critical/30 text-critical self-start">
                  <RotateCcw className="w-4 h-4" aria-hidden="true" />
                </div>
                <h3 className="font-headline text-title-md text-on-surface">
                  Rollback and audit trail
                </h3>
                <p className="font-body text-body-sm text-on-surface-muted">
                  Every decision, tool call, and human approval is recorded in an immutable
                  hash-chained log paired with pre-computed rollback steps.
                </p>
              </article>
            </div>
          </div>
        </section>

        {/* SECTION 4: Stats Band */}
        <section aria-label="Operational Impact" className="border-t border-border">
          <div className="max-w-6xl mx-auto px-gutter-lg py-12 grid grid-cols-1 md:grid-cols-3 gap-gutter-lg text-center">
            <div className="p-gutter-lg rounded-md bg-surface border border-border">
              <p className="font-headline text-headline-lg text-primary tabular-nums">70%</p>
              <p className="font-body text-body-md text-on-surface-muted mt-1">Less manual triage</p>
            </div>
            <div className="p-gutter-lg rounded-md bg-surface border border-border">
              <p className="font-headline text-headline-lg text-on-surface tabular-nums">&lt; 5 min</p>
              <p className="font-body text-body-md text-on-surface-muted mt-1">
                Median resolution time
              </p>
            </div>
            <div className="p-gutter-lg rounded-md bg-surface border border-border">
              <p className="font-headline text-headline-lg text-primary tabular-nums">0</p>
              <p className="font-body text-body-md text-on-surface-muted mt-1">
                Unsafe actions executed
              </p>
            </div>
          </div>
        </section>

        {/* SECTION 5: Final Call-to-Action Band */}
        <section id="demo" aria-label="Call to Action" className="border-t border-border bg-surface">
          <div className="max-w-4xl mx-auto px-gutter-lg py-16 text-center flex flex-col items-center gap-gutter-md">
            <h2 className="font-headline text-headline-lg text-on-surface text-balance">
              See autonomous incident resolution in action
            </h2>
            <p className="font-body text-body-md text-on-surface-muted max-w-xl">
              Explore the simulated production environment with live incident triage, human approval
              gates, and full auditability.
            </p>
            <button
              type="button"
              onClick={() => navigate('dashboard')}
              className="inline-flex items-center justify-center gap-gutter-sm px-gutter-lg py-gutter-sm rounded bg-primary hover:bg-primary-hover text-on-primary transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary mt-2"
            >
              <Terminal className="w-4 h-4" aria-hidden="true" />
              <span className="font-label text-label-lg">View Live Demo</span>
            </button>
          </div>
        </section>
      </main>

      {/* SECTION 6: Footer */}
      <footer className="border-t border-border bg-background">
        <div className="max-w-6xl mx-auto px-gutter-lg py-8 flex flex-wrap items-center justify-between gap-gutter-md">
          <div className="flex items-center gap-gutter-sm">
            <span className="font-label text-label-lg text-on-surface">
              Autonomous IT Incident Resolution (AegisOps)
            </span>
          </div>
          <p className="font-label text-label-md text-on-surface-muted">
            Built by Platform SRE &amp; Multi-Agent Systems Team • Simulated Environment
          </p>
        </div>
      </footer>
    </div>
  );
};
