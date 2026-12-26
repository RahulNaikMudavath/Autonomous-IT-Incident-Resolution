import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  Check,
  Clock,
  Cpu,
  GitBranch,
  HardDrive,
  Lock,
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  Zap,
} from 'lucide-react';
import { RiskBadge } from '../components/Badges';
import { ConsoleShell } from '../components/ConsoleShell';
import { useAegis } from '../context/AegisContext';
import { SIMULATOR_SCENARIOS } from '../data/simulatorScenarios';
import { Severity, SimulatorScenario } from '../types/aegis';

type SimStatus = 'Awaiting Approval' | 'Running' | 'Resolved' | 'Escalated' | 'Rolled Back' | 'Failed';

interface SimLogEntry {
  time: string;
  agent: string;
  text: string;
  highlight?: string;
  tone: 'primary' | 'warning' | 'critical';
}

const STEP_LABELS = [
  'Orchestrator',
  'Triage & Correlation',
  'Investigation & RCA',
  'Remediation Planner',
  'Executor',
  'Validation & Reporting',
];

function nowClock(): string {
  const d = new Date();
  return d.toISOString().slice(11, 19);
}

export const SimulatorPage: React.FC = () => {
  const {
    refreshAll,
    approveIncidentGate,
    rejectIncidentGate,
    authFetch,
    executionMode,
    navigate,
    pushToast,
  } = useAegis();

  const [selectedScenarioId, setSelectedScenarioId] = useState<string>('disk-full');
  const [severity, setSeverity] = useState<Severity>('High');
  const [targetService, setTargetService] = useState<string>('prod-db-02');
  const [requireApproval, setRequireApproval] = useState<boolean>(true);
  const [simulateValidationFailure, setSimulateValidationFailure] = useState<boolean>(false);

  // Live run state
  const [runId, setRunId] = useState<string>('SIM-2042');
  const [linkedIncidentId, setLinkedIncidentId] = useState<string | null>('INC-2041');
  const [simStatus, setSimStatus] = useState<SimStatus>('Awaiting Approval');
  const [completedSteps, setCompletedSteps] = useState<number>(3);
  const [paused, setPaused] = useState<boolean>(false);
  const [activeRunConfig, setActiveRunConfig] = useState<{
    scenario: SimulatorScenario;
    service: string;
    severity: Severity;
    requireApproval: boolean;
  }>({
    scenario: SIMULATOR_SCENARIOS[0],
    service: 'prod-db-02',
    severity: 'High',
    requireApproval: true,
  });

  const [logs, setLogs] = useState<SimLogEntry[]>([
    {
      time: '14:02:08',
      agent: 'Orchestrator',
      text: 'initialized incident SIM-2042 on prod-db-02',
      tone: 'primary',
    },
    {
      time: '14:02:11',
      agent: 'Triage & Correlation',
      text: 'grouped 14 alerts into 1 incident',
      tone: 'primary',
    },
    {
      time: '14:02:19',
      agent: 'Investigation & RCA',
      text: 'retrieved 3 runbooks and 2 similar past tickets',
      tone: 'primary',
    },
    {
      time: '14:02:24',
      agent: 'Investigation & RCA',
      text: 'matched root cause logrotate permission denied (92% confidence)',
      tone: 'primary',
    },
    {
      time: '14:02:29',
      agent: 'Remediation Planner',
      text: 'paused at approval gate for high-risk action',
      tone: 'warning',
    },
  ]);

  const streamAbortRef = useRef<AbortController | null>(null);

  const selectedScenario = useMemo(
    () => SIMULATOR_SCENARIOS.find((s) => s.id === selectedScenarioId) || SIMULATOR_SCENARIOS[0],
    [selectedScenarioId]
  );

  const clearStream = () => {
    if (streamAbortRef.current) {
      streamAbortRef.current.abort();
      streamAbortRef.current = null;
    }
  };

  useEffect(() => {
    return () => clearStream();
  }, []);

  const handleSelectScenario = (sc: SimulatorScenario) => {
    setSelectedScenarioId(sc.id);
    setTargetService(sc.defaultService);
    setSeverity(sc.defaultSeverity);
  };

  const startSimulationSequence = async (
    scenario: SimulatorScenario,
    svc: string,
    sev: Severity,
    reqApproval: boolean,
    failValidation = false
  ) => {
    clearStream();
    setPaused(false);
    setActiveRunConfig({ scenario, service: svc, severity: sev, requireApproval: reqApproval });
    setSimStatus('Running');
    setCompletedSteps(0);
    setLogs([
      {
        time: nowClock(),
        agent: 'Orchestrator',
        text: `dispatching ${scenario.name} simulation (${sev}) on ${svc}…`,
        tone: 'primary',
      },
    ]);

    try {
      const res = await authFetch('/api/simulator/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scenario_key: scenario.id,
          target_service: svc,
          severity: sev,
          require_human_approval: reqApproval,
          simulate_validation_failure: failValidation,
        }),
      });
      if (!res.ok) {
        let msg = 'Simulation run failed';
        try {
          const err = await res.json();
          if (err?.detail) msg = String(err.detail);
        } catch {
          // ignore parse error
        }
        setSimStatus('Escalated');
        if (res.status !== 401 && res.status !== 403) {
          pushToast('Simulation error', msg, 'critical');
        }
        return;
      }
      const simState = await res.json();
      const simId = simState.sim_id as string;
      setRunId(simId);
      setLinkedIncidentId(simId);

      const abortController = new AbortController();
      streamAbortRef.current = abortController;

      const streamRes = await authFetch(`/api/simulator/stream/${encodeURIComponent(simId)}`, {
        signal: abortController.signal,
      });
      if (!streamRes.ok || !streamRes.body) {
        void refreshAll();
        return;
      }

      const reader = streamRes.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const events = buffer.split('\n\n');
        buffer = events.pop() || '';
        for (const block of events) {
          const dataLine = block
            .split('\n')
            .find((line) => line.startsWith('data:'));
          if (!dataLine) continue;
          try {
            const payload = JSON.parse(dataLine.slice(5).trim());
            const stageIdx = Number(payload.stage_idx ?? 0);
            setCompletedSteps(payload.awaiting_approval ? 3 : Math.min(6, stageIdx + 1));
            setLogs((prev) => [
              ...prev,
              {
                time: nowClock(),
                agent: payload.agent || 'Agent',
                text: payload.message || '',
                tone: payload.tone || 'primary',
              },
            ]);

            if (payload.awaiting_approval) {
              setSimStatus('Awaiting Approval');
            } else if (payload.rolled_back) {
              setSimStatus('Rolled Back');
            } else if (payload.escalated) {
              setSimStatus('Escalated');
            } else if (payload.failed) {
              setSimStatus('Failed');
            }

            if (payload.done) {
              clearStream();
              if (payload.rolled_back) {
                setSimStatus('Rolled Back');
                pushToast(`${simId} Auto-Rolled Back`, `Validation failed on ${svc}; pre-change snapshot restored.`, 'critical');
              } else if (payload.escalated) {
                setSimStatus('Escalated');
                pushToast(`${simId} Escalated`, `Automated remediation escalated safely on ${svc}.`, 'critical');
              } else if (payload.failed) {
                setSimStatus('Failed');
                pushToast(`${simId} Failed`, `Execution or health verification failed on ${svc}.`, 'critical');
              } else if (payload.awaiting_approval) {
                setSimStatus('Awaiting Approval');
                pushToast(`Injected ${simId}`, `${scenario.name} paused at approval gate.`, 'warning');
              } else {
                setSimStatus('Resolved');
                pushToast(`Resolved ${simId}`, `${scenario.name} completed autonomously on ${svc}.`, 'primary');
              }
              void refreshAll();
            }
          } catch {
            // Ignore malformed SSE frame
          }
        }
      }
    } catch {
      setSimStatus('Escalated');
      pushToast('Simulation error', 'Could not start live backend simulation.', 'critical');
    }
  };

  const handleInject = () => {
    void startSimulationSequence(
      selectedScenario,
      targetService,
      severity,
      requireApproval,
      simulateValidationFailure
    );
  };

  const handleBannerApprove = async () => {
    clearStream();
    const ts = nowClock();
    const targetId = linkedIncidentId && linkedIncidentId.startsWith('INC-') ? linkedIncidentId : 'INC-2041';
    const resultingStatus = await approveIncidentGate(targetId);
    if (!resultingStatus) return;

    if (resultingStatus === 'Resolved') {
      setCompletedSteps(6);
      setSimStatus('Resolved');
      setLogs((prev) => [
        ...prev,
        {
          time: ts,
          agent: 'Executor',
          text: `approved and executed ${activeRunConfig.scenario.approvalActionLabel}`,
          tone: 'primary',
        },
        {
          time: ts,
          agent: 'Validation & Reporting',
          text: `verified recovery (${activeRunConfig.scenario.peakLabel} → ${activeRunConfig.scenario.postFixLabel})`,
          tone: 'primary',
        },
      ]);
    } else if (resultingStatus === 'Rolled Back') {
      setCompletedSteps(5);
      setSimStatus('Rolled Back');
      setLogs((prev) => [
        ...prev,
        {
          time: ts,
          agent: 'Executor',
          text: `post-execution validation failed; triggered rollback for ${targetId}`,
          tone: 'critical',
        },
      ]);
    } else {
      setCompletedSteps(4);
      setSimStatus(resultingStatus === 'Failed' ? 'Failed' : 'Escalated');
      setLogs((prev) => [
        ...prev,
        {
          time: ts,
          agent: 'Orchestrator',
          text: `execution ended in ${resultingStatus} on ${targetId}`,
          tone: 'critical',
        },
      ]);
    }
  };

  const handleBannerReject = async () => {
    clearStream();
    const ts = nowClock();
    if (linkedIncidentId && linkedIncidentId.startsWith('INC-')) {
      const resultingStatus = await rejectIncidentGate(linkedIncidentId);
      if (!resultingStatus) return;
    } else {
      pushToast('Rejected simulated action', 'Execution halted and escalated to on-call SRE.', 'critical');
    }
    setSimStatus('Escalated');
    setLogs((prev) => [
      ...prev,
      {
        time: ts,
        agent: 'Human Operator',
        text: `rejected gated step; halted execution and escalated ${runId}`,
        tone: 'critical',
      },
    ]);
  };

  const handleReset = () => {
    clearStream();
    setPaused(false);
    setRunId('SIM-2042');
    setLinkedIncidentId('INC-2041');
    setActiveRunConfig({
      scenario: SIMULATOR_SCENARIOS[0],
      service: 'prod-db-02',
      severity: 'High',
      requireApproval: true,
    });
    setSimStatus('Awaiting Approval');
    setCompletedSteps(3);
    setLogs([
      {
        time: '14:02:08',
        agent: 'Orchestrator',
        text: 'initialized incident SIM-2042 on prod-db-02',
        tone: 'primary',
      },
      {
        time: '14:02:11',
        agent: 'Triage & Correlation',
        text: 'grouped 14 alerts into 1 incident',
        tone: 'primary',
      },
      {
        time: '14:02:19',
        agent: 'Investigation & RCA',
        text: 'retrieved 3 runbooks and 2 similar past tickets',
        tone: 'primary',
      },
      {
        time: '14:02:24',
        agent: 'Investigation & RCA',
        text: 'matched root cause logrotate permission denied (92% confidence)',
        tone: 'primary',
      },
      {
        time: '14:02:29',
        agent: 'Remediation Planner',
        text: 'paused at approval gate for high-risk action',
        tone: 'warning',
      },
    ]);
  };

  const handleReplay = () => {
    void startSimulationSequence(
      activeRunConfig.scenario,
      activeRunConfig.service,
      activeRunConfig.severity,
      activeRunConfig.requireApproval,
      simulateValidationFailure
    );
  };

  const getScenarioIcon = (icon: SimulatorScenario['icon']) => {
    switch (icon) {
      case 'hard-drive':
        return HardDrive;
      case 'alert-octagon':
        return AlertOctagon;
      case 'cpu':
        return Cpu;
      case 'activity':
        return Activity;
      case 'lock':
        return Lock;
      case 'git-branch':
        return GitBranch;
    }
  };

  const graphScenario = activeRunConfig.scenario;
  const showRecoveryCurve = simStatus === 'Resolved';

  return (
    <ConsoleShell activeNav="simulator">
      {/* Page Header */}
      <header className="flex flex-wrap items-start justify-between gap-gutter-md">
        <div>
          <h1 className="font-headline text-headline-lg text-on-surface">Simulation Lab</h1>
          <p className="font-body text-body-md text-on-surface-muted mt-1">
            Inject a simulated incident and watch the agents resolve it
          </p>
        </div>
        <span
          className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full border shrink-0 ${executionMode === 'LIVE'
            ? 'bg-critical-container border-critical/30 text-on-critical-container'
            : 'bg-warning-container border-warning/30 text-on-warning-container'
            }`}
        >
          <span
            className={`w-2 h-2 rounded-full ${executionMode === 'LIVE' ? 'bg-critical' : 'bg-warning'}`}
            aria-hidden="true"
          />
          <span className="font-label text-label-md">{executionMode} Environment</span>
        </span>
      </header>

      {/* Main 2-Column Layout: Left Panel (5 cols) + Right Panel (7 cols) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-start">
        {/* LEFT PANEL */}
        <section
          aria-labelledby="scenario-heading"
          className="lg:col-span-5 bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-lg"
        >
          <div className="flex items-center justify-between gap-gutter-sm">
            <h2 id="scenario-heading" className="font-headline text-headline-md text-on-surface">
              Choose a scenario
            </h2>
            <span className="font-mono text-mono-sm text-on-surface-muted">6 presets</span>
          </div>

          <div
            className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm items-stretch"
            role="radiogroup"
            aria-label="Incident scenarios"
          >
            {SIMULATOR_SCENARIOS.map((sc) => {
              const Icon = getScenarioIcon(sc.icon);
              const selected = selectedScenarioId === sc.id;
              const iconBox =
                sc.cardRiskBadge === 'High'
                  ? 'bg-critical-container border-critical/30 text-critical'
                  : sc.icon === 'hard-drive' || sc.icon === 'lock'
                    ? 'bg-primary-container border-primary/30 text-primary'
                    : 'bg-warning-container border-warning/30 text-warning';

              return (
                <button
                  key={sc.id}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  onClick={() => handleSelectScenario(sc)}
                  className={`h-full text-left p-gutter-md rounded-md flex flex-col justify-between gap-gutter-sm transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${selected
                    ? 'bg-primary-container/20 border-2 border-primary'
                    : 'bg-background border border-border hover:bg-surface-elevated'
                    }`}
                >
                  <div className="flex items-start justify-between gap-gutter-xs w-full">
                    <div className={`p-2 rounded border shrink-0 ${iconBox}`}>
                      <Icon className="w-4 h-4" aria-hidden="true" />
                    </div>
                    <RiskBadge risk={sc.cardRiskBadge} />
                  </div>
                  <div className="flex flex-col gap-1">
                    <span className="font-label text-label-md text-on-surface">{sc.name}</span>
                    <span className="font-body text-body-sm text-on-surface-muted">
                      {sc.description}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Configuration Controls */}
          <div className="flex flex-col gap-gutter-md pt-gutter-md border-t border-border">
            <div className="flex flex-col gap-gutter-xs">
              <span className="font-label text-label-md text-on-surface-muted">Severity</span>
              <div className="grid grid-cols-4 gap-gutter-xs" role="group" aria-label="Severity selector">
                {(['Low', 'Medium', 'High', 'Critical'] as const).map((sev) => {
                  const active = severity === sev;
                  return (
                    <button
                      key={sev}
                      type="button"
                      aria-pressed={active}
                      onClick={() => setSeverity(sev)}
                      className={`px-2.5 py-2 rounded border font-label text-label-md transition-colors duration-100 ${active
                        ? 'border-primary/40 bg-primary-container text-primary'
                        : 'border-border bg-background text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated'
                        }`}
                    >
                      {sev}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex flex-col gap-gutter-xs">
              <label htmlFor="target-service" className="font-label text-label-md text-on-surface-muted">
                Target Service
              </label>
              <select
                id="target-service"
                value={targetService}
                onChange={(e) => setTargetService(e.target.value)}
                className="w-full px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
              >
                <option value="prod-db-02">prod-db-02</option>
                <option value="payments-api">payments-api</option>
                <option value="web-03">web-03</option>
                <option value="auth-service">auth-service</option>
              </select>
            </div>

            <div className="flex items-center justify-between gap-gutter-md p-3 rounded bg-background border border-border">
              <label
                htmlFor="approval-toggle"
                className="font-body text-body-sm text-on-surface cursor-pointer"
              >
                Require human approval for high-risk actions
              </label>
              <button
                id="approval-toggle"
                type="button"
                role="switch"
                aria-checked={requireApproval}
                onClick={() => setRequireApproval((v) => !v)}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${requireApproval
                  ? 'border-primary/40 bg-primary'
                  : 'border-border bg-surface-elevated'
                  }`}
              >
                <span
                  className={`pointer-events-none inline-block h-5 w-5 rounded-full transition-transform duration-100 ${requireApproval
                    ? 'translate-x-5 bg-on-primary'
                    : 'translate-x-0 bg-on-surface-muted'
                    }`}
                />
              </button>
            </div>

            <div className="flex items-center justify-between gap-gutter-md p-3 rounded bg-background border border-border">
              <label
                htmlFor="val-fail-toggle"
                className="font-body text-body-sm text-on-surface cursor-pointer"
              >
                Simulate validation failure (auto-rollback)
              </label>
              <button
                id="val-fail-toggle"
                type="button"
                role="switch"
                aria-checked={simulateValidationFailure}
                onClick={() => setSimulateValidationFailure((v) => !v)}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-critical ${simulateValidationFailure
                  ? 'border-critical/40 bg-critical'
                  : 'border-border bg-surface-elevated'
                  }`}
              >
                <span
                  className={`pointer-events-none inline-block h-5 w-5 rounded-full transition-transform duration-100 ${simulateValidationFailure
                    ? 'translate-x-5 bg-on-critical'
                    : 'translate-x-0 bg-on-surface-muted'
                    }`}
                />
              </button>
            </div>

            <button
              type="button"
              onClick={handleInject}
              className="w-full inline-flex items-center justify-center gap-gutter-sm px-gutter-lg py-3 rounded bg-primary hover:bg-primary-hover text-on-primary transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              <Zap className="w-4 h-4" aria-hidden="true" />
              <span className="font-label text-label-lg font-medium">Inject Incident</span>
            </button>
          </div>
        </section>

        {/* RIGHT PANEL: Live Run Card */}
        <section
          aria-labelledby="live-run-heading"
          className="lg:col-span-7 bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-lg"
        >
          <header className="flex flex-wrap items-center justify-between gap-gutter-md pb-gutter-md border-b border-border">
            <div className="flex items-center gap-gutter-sm">
              <h2 id="live-run-heading" className="font-headline text-headline-md text-on-surface">
                Live Run
              </h2>
              <span className="font-mono text-mono-sm text-primary bg-primary-container px-2.5 py-0.5 rounded-sm border border-primary/30">
                {runId}
              </span>
            </div>

            <div className="flex items-center gap-gutter-sm">
              {simStatus === 'Resolved' ? (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-primary-container border border-primary/30 text-on-primary-container">
                  <span className="w-2 h-2 rounded-full bg-primary" aria-hidden="true" />
                  <span className="font-label text-label-md">Resolved</span>
                </span>
              ) : simStatus === 'Escalated' || simStatus === 'Rolled Back' ? (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-critical-container border border-critical/30 text-on-critical-container">
                  <span className="w-2 h-2 rounded-full bg-critical" aria-hidden="true" />
                  <span className="font-label text-label-md">{simStatus}</span>
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-warning-container border border-warning/30 text-on-warning-container">
                  <span className="w-2 h-2 rounded-full bg-warning animate-pulse" aria-hidden="true" />
                  <span className="font-label text-label-md">
                    {paused ? 'Paused' : simStatus}
                  </span>
                </span>
              )}
            </div>
          </header>

          {/* 6-Step Agent Pipeline Strip */}
          <div aria-label="Agent Pipeline">
            <ol className="grid grid-cols-1 sm:grid-cols-2 gap-gutter-sm">
              {STEP_LABELS.map((label, idx) => {
                const isDone = idx < completedSteps;
                const isGate = idx === 3 && simStatus === 'Awaiting Approval';
                const isEscalated = idx === 3 && simStatus === 'Escalated';
                const isRunningStep = idx === completedSteps && simStatus === 'Running';

                if (isDone) {
                  return (
                    <li
                      key={label}
                      className="flex items-center gap-gutter-sm p-2.5 rounded bg-primary-container/50 border border-primary/30"
                    >
                      <span className="w-6 h-6 rounded-full bg-primary text-on-primary flex items-center justify-center shrink-0">
                        <Check className="w-3.5 h-3.5" aria-hidden="true" />
                      </span>
                      <div className="flex flex-col min-w-0">
                        <span className="font-label text-label-md text-on-surface leading-tight">
                          {label}
                        </span>
                        <span className="font-label text-label-sm text-primary leading-tight">
                          Completed
                        </span>
                      </div>
                    </li>
                  );
                }

                if (isEscalated) {
                  return (
                    <li
                      key={label}
                      className="flex items-center gap-gutter-sm p-2.5 rounded bg-critical-container border border-critical/40"
                    >
                      <span className="w-6 h-6 rounded-full bg-critical text-on-critical flex items-center justify-center shrink-0">
                        <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                      </span>
                      <div className="flex flex-col min-w-0">
                        <span className="font-label text-label-md text-on-surface leading-tight">
                          {label}
                        </span>
                        <span className="font-label text-label-sm text-critical leading-tight">
                          Halted
                        </span>
                      </div>
                    </li>
                  );
                }

                if (isGate || isRunningStep) {
                  return (
                    <li
                      key={label}
                      className="flex items-center gap-gutter-sm p-2.5 rounded bg-warning-container border border-warning/40"
                    >
                      <span className="w-6 h-6 rounded-full bg-warning text-on-warning flex items-center justify-center shrink-0 animate-pulse">
                        <Clock className="w-3.5 h-3.5" aria-hidden="true" />
                      </span>
                      <div className="flex flex-col min-w-0">
                        <span className="font-label text-label-md text-on-surface leading-tight">
                          {label}
                        </span>
                        <span className="font-label text-label-sm text-warning leading-tight">
                          {isGate ? 'Awaiting Gate' : 'Running'}
                        </span>
                      </div>
                    </li>
                  );
                }

                return (
                  <li
                    key={label}
                    className="flex items-center gap-gutter-sm p-2.5 rounded bg-background border border-border"
                  >
                    <span className="w-6 h-6 rounded-full bg-surface-elevated border border-border text-on-surface-muted flex items-center justify-center shrink-0 font-mono text-mono-sm">
                      {idx + 1}
                    </span>
                    <div className="flex flex-col min-w-0">
                      <span className="font-label text-label-md text-on-surface-muted leading-tight">
                        {label}
                      </span>
                      <span className="font-label text-label-sm text-on-surface-muted leading-tight">
                        Pending
                      </span>
                    </div>
                  </li>
                );
              })}
            </ol>
          </div>

          {/* Streaming Agent Log */}
          <div className="flex flex-col gap-gutter-xs">
            <div className="flex items-center justify-between">
              <span className="font-label text-label-md text-on-surface-muted">
                Streaming Agent Log
              </span>
              <span className="font-mono text-mono-sm text-primary tabular-nums">
                {logs.length} {logs.length === 1 ? 'event' : 'events'}
              </span>
            </div>
            <div className="bg-background border border-border rounded-md p-gutter-md font-mono text-mono-sm flex flex-col gap-1.5 overflow-x-auto max-h-56 overflow-y-auto">
              {logs.map((entry, idx) => (
                <div key={`${entry.time}-${idx}`} className="text-on-surface-muted">
                  <span
                    className={`tabular-nums ${entry.tone === 'warning'
                      ? 'text-warning'
                      : entry.tone === 'critical'
                        ? 'text-critical'
                        : 'text-primary'
                      }`}
                  >
                    {entry.time}
                  </span>{' '}
                  <span className="text-on-surface">{entry.agent}:</span> {entry.text}
                </div>
              ))}
            </div>
          </div>

          {/* Affected Metric Health Graph */}
          <div className="flex flex-col gap-gutter-sm bg-background border border-border rounded-md p-gutter-md">
            <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
              <div className="flex flex-wrap items-center gap-gutter-sm">
                <span className="font-label text-label-md text-on-surface">
                  {graphScenario.metricTitle} — {activeRunConfig.service}
                </span>
                <span className="font-mono text-mono-sm text-critical tabular-nums">
                  {graphScenario.peakLabel}
                </span>
                <span className="text-on-surface-muted">→</span>
                <span className="font-mono text-mono-sm text-primary tabular-nums">
                  {graphScenario.postFixLabel}
                </span>
              </div>
              <div className="flex items-center gap-gutter-md">
                <span className="inline-flex items-center gap-1.5 font-label text-label-sm text-on-surface-muted">
                  <span className="w-2 h-2 rounded-full bg-critical" aria-hidden="true" />
                  Incident Spike
                </span>
                <span className="inline-flex items-center gap-1.5 font-label text-label-sm text-on-surface-muted">
                  <span className="w-2 h-2 rounded-full bg-primary" aria-hidden="true" />
                  {showRecoveryCurve ? 'Recovered' : 'Projected Recovery'}
                </span>
              </div>
            </div>

            <div className="w-full overflow-hidden">
              <svg
                viewBox="0 0 640 160"
                className="w-full h-40"
                role="img"
                aria-label={`${graphScenario.metricTitle} graph showing spike and recovery`}
              >
                <line x1="40" y1="20" x2="620" y2="20" stroke="#262B35" strokeWidth="1" />
                <line x1="40" y1="60" x2="620" y2="60" stroke="#262B35" strokeWidth="1" />
                <line x1="40" y1="100" x2="620" y2="100" stroke="#262B35" strokeWidth="1" />
                <line x1="40" y1="140" x2="620" y2="140" stroke="#262B35" strokeWidth="1" />

                <text x="8" y="24" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">
                  {graphScenario.yLabels[0]}
                </text>
                <text x="14" y="64" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">
                  {graphScenario.yLabels[1]}
                </text>
                <text x="14" y="104" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">
                  {graphScenario.yLabels[2]}
                </text>
                <text x="14" y="144" fill="#9AA3AF" fontFamily="JetBrains Mono, monospace" fontSize="10">
                  {graphScenario.yLabels[3]}
                </text>

                <polyline
                  fill="none"
                  stroke="#F43F5E"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points={graphScenario.spikePoints}
                />

                <line
                  x1="370"
                  y1="12"
                  x2="370"
                  y2="144"
                  stroke="#F59E0B"
                  strokeWidth="1.5"
                  strokeDasharray="4 4"
                />
                <rect
                  x="378"
                  y="10"
                  width="136"
                  height="20"
                  rx="4"
                  fill="#2A1700"
                  stroke="#F59E0B"
                  strokeOpacity="0.4"
                />
                <text
                  x="386"
                  y="23"
                  fill="#F59E0B"
                  fontFamily="DM Sans, sans-serif"
                  fontSize="10"
                  fontWeight="500"
                >
                  {showRecoveryCurve ? 'Remediation applied' : 'Gate checkpoint'}
                </text>

                <polyline
                  fill="none"
                  stroke="#2DD4A7"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  strokeDasharray={showRecoveryCurve ? undefined : '4 4'}
                  strokeOpacity={showRecoveryCurve ? 1 : 0.65}
                  points={graphScenario.recoveryPoints}
                />

                <circle
                  cx={graphScenario.peakCoord.x}
                  cy={graphScenario.peakCoord.y}
                  r="4"
                  fill="#F43F5E"
                />
                <circle
                  cx={graphScenario.recoveryCoord.x}
                  cy={graphScenario.recoveryCoord.y}
                  r="4"
                  fill="#2DD4A7"
                />
              </svg>
            </div>
          </div>

          {/* Conditional Amber Approval Banner */}
          {simStatus === 'Awaiting Approval' && (
            <div
              role="alert"
              className="bg-warning-container border border-warning/40 rounded-md p-gutter-md flex flex-wrap items-center justify-between gap-gutter-md"
            >
              <div className="flex items-center gap-gutter-sm min-w-0">
                <ShieldAlert className="w-5 h-5 text-warning shrink-0" aria-hidden="true" />
                <span className="font-body text-body-md text-on-surface">
                  Awaiting your approval: {activeRunConfig.scenario.approvalActionLabel}
                </span>
              </div>
              <div className="flex items-center gap-gutter-sm shrink-0">
                <button
                  type="button"
                  onClick={handleBannerApprove}
                  className="inline-flex items-center justify-center gap-gutter-xs px-gutter-md py-gutter-sm rounded bg-primary hover:bg-primary-hover text-on-primary transition-colors duration-100 whitespace-nowrap"
                >
                  <Check className="w-4 h-4" aria-hidden="true" />
                  <span className="font-label text-label-lg font-medium">Approve</span>
                </button>
                <button
                  type="button"
                  onClick={handleBannerReject}
                  className="inline-flex items-center justify-center gap-gutter-xs px-gutter-md py-gutter-sm rounded bg-transparent border border-critical hover:bg-critical-container text-critical transition-colors duration-100 whitespace-nowrap"
                >
                  <span className="font-label text-label-lg font-medium">Reject</span>
                </button>
              </div>
            </div>
          )}

          {/* Bottom Controls */}
          <footer className="flex flex-wrap items-center justify-between gap-gutter-md pt-gutter-md border-t border-border">
            <div className="flex flex-wrap items-center gap-gutter-sm">
              <button
                type="button"
                onClick={() => setPaused((p) => !p)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-border bg-transparent hover:bg-surface-elevated text-on-surface font-label text-label-md transition-colors duration-100"
              >
                {paused ? (
                  <>
                    <Play className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
                    <span>Resume</span>
                  </>
                ) : (
                  <>
                    <Pause className="w-3.5 h-3.5 text-on-surface-muted" aria-hidden="true" />
                    <span>Pause</span>
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={handleReset}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-border bg-transparent hover:bg-surface-elevated text-on-surface font-label text-label-md transition-colors duration-100"
              >
                <RotateCcw className="w-3.5 h-3.5 text-on-surface-muted" aria-hidden="true" />
                <span>Reset</span>
              </button>
              <button
                type="button"
                onClick={handleReplay}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-border bg-transparent hover:bg-surface-elevated text-on-surface font-label text-label-md transition-colors duration-100"
              >
                <Play className="w-3.5 h-3.5 text-on-surface-muted" aria-hidden="true" />
                <span>Replay</span>
              </button>
            </div>

            <button
              type="button"
              onClick={() => navigate('incident-detail', linkedIncidentId || 'INC-2041')}
              className="inline-flex items-center gap-1.5 font-label text-label-lg text-primary hover:text-primary-hover transition-colors whitespace-nowrap"
            >
              <span>View Incident Detail</span>
              <ArrowRight className="w-4 h-4" aria-hidden="true" />
            </button>
          </footer>
        </section>
      </div>
    </ConsoleShell>
  );
};
