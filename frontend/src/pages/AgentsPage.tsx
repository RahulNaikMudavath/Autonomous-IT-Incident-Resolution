import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  ClipboardList,
  Cpu,
  GitMerge,
  Search,
  Terminal,
  X,
} from 'lucide-react';
import { ConsoleShell } from '../components/ConsoleShell';
import { useAegis } from '../context/AegisContext';
import { AgentRoleId } from '../types/aegis';

interface RegisteredFoundationAgent {
  agent_id: string;
  name: string;
  agent_type: string;
  description: string;
  version: string;
  enabled: boolean;
  capabilities: string[];
  input_schema_version: string;
  output_schema_version: string;
  foundation_stage: boolean;
  health?: {
    status: 'healthy' | 'degraded' | 'disabled';
    ready: boolean;
  };
}

export const AgentsPage: React.FC = () => {
  const { agents, navigate, authFetch } = useAegis();
  const [selectedAgentId, setSelectedAgentId] = useState<AgentRoleId>('investigation');
  const [drawerOpen, setDrawerOpen] = useState(true);
  const [registeredAgents, setRegisteredAgents] = useState<RegisteredFoundationAgent[]>([]);

  useEffect(() => {
    let active = true;
    authFetch('/api/agents')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (active && data && Array.isArray(data.registered_agents)) {
          setRegisteredAgents(data.registered_agents);
        }
      })
      .catch(() => {
        // Non-blocking: existing Agent Fleet view remains fully functional.
      });
    return () => {
      active = false;
    };
  }, [authFetch]);

  const selectedAgent = agents.find((a) => a.id === selectedAgentId) || agents[2];

  const getAgentIcon = (id: AgentRoleId) => {
    switch (id) {
      case 'orchestrator':
        return Cpu;
      case 'triage':
        return GitMerge;
      case 'investigation':
        return Search;
      case 'planner':
        return ClipboardList;
      case 'executor':
        return Terminal;
      case 'validation':
        return CheckCircle2;
    }
  };

  const getScopeBadgeClass = (scope: string) => {
    if (scope === 'Read-only') {
      return 'bg-primary-container border-primary/30 text-on-primary-container';
    }
    if (scope === 'Planning only') {
      return 'bg-warning-container border-warning/30 text-on-warning-container';
    }
    return 'bg-critical-container border-critical/30 text-on-critical-container';
  };

  return (
    <ConsoleShell activeNav="agents">
      {/* Top Header + Architecture Diagram */}
      <section aria-label="Agent Fleet Overview" className="flex flex-col gap-gutter-md">
        <div className="flex flex-wrap items-end justify-between gap-gutter-md">
          <div>
            <h1 className="font-headline text-headline-lg text-on-surface">Agent Fleet</h1>
            <p className="font-body text-body-md text-on-surface-muted mt-1">
              Six specialized autonomous agents coordinated under strict least-privilege policies.
            </p>
          </div>
          <div className="flex items-center gap-gutter-md">
            <span className="inline-flex items-center gap-1.5 font-label text-label-md text-on-surface-muted">
              <span className="w-2 h-2 rounded-full bg-primary" aria-hidden="true" /> Healthy
            </span>
            <span className="inline-flex items-center gap-1.5 font-label text-label-md text-on-surface-muted">
              <span className="w-2 h-2 rounded-full bg-warning animate-pulse" aria-hidden="true" /> Working
            </span>
            <span className="inline-flex items-center gap-1.5 font-label text-label-md text-on-surface-muted">
              <span className="w-2 h-2 rounded-full bg-on-surface-muted" aria-hidden="true" /> Idle
            </span>
          </div>
        </div>

        {/* Architecture Diagram */}
        <div className="bg-surface border border-border rounded-md p-gutter-md overflow-x-auto">
          <svg
            viewBox="0 0 880 128"
            className="w-full min-w-[640px] h-32"
            role="img"
            aria-label="Agent Fleet Architecture: Orchestrator coordinates Triage, Investigation, Remediation Planner, Executor, and Validation"
          >
            <defs>
              <marker
                id="arrow-emerald"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#2DD4A7" />
              </marker>
              <marker
                id="arrow-amber"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#F59E0B" />
              </marker>
              <marker
                id="arrow-gray"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#9AA3AF" />
              </marker>
            </defs>

            <path d="M 365 30 L 90 78" fill="none" stroke="#2DD4A7" strokeWidth="1.5" markerEnd="url(#arrow-emerald)" />
            <path d="M 400 42 L 265 78" fill="none" stroke="#F59E0B" strokeWidth="1.5" markerEnd="url(#arrow-amber)" />
            <path d="M 440 46 L 440 76" fill="none" stroke="#F59E0B" strokeWidth="1.5" markerEnd="url(#arrow-amber)" />
            <path d="M 480 42 L 615 78" fill="none" stroke="#9AA3AF" strokeWidth="1.5" markerEnd="url(#arrow-gray)" />
            <path d="M 515 30 L 790 78" fill="none" stroke="#2DD4A7" strokeWidth="1.5" markerEnd="url(#arrow-emerald)" />

            <g
              className="cursor-pointer"
              onClick={() => {
                setSelectedAgentId('orchestrator');
                setDrawerOpen(true);
              }}
            >
              <rect x="350" y="6" width="180" height="38" rx="8" fill="#002117" stroke="#2DD4A7" strokeWidth="1.5" />
              <circle cx="368" cy="25" r="4" fill="#2DD4A7" />
              <text x="446" y="29" textAnchor="middle" fill="#E8EAED" fontFamily="DM Sans, sans-serif" fontSize="13" fontWeight="600">
                Orchestrator
              </text>
            </g>

            {(
              [
                { id: 'triage' as AgentRoleId, x: 12, label: 'Triage & Correlation', dot: '#2DD4A7', stroke: '#262B35' },
                { id: 'investigation' as AgentRoleId, x: 187, label: 'Investigation & RCA', dot: '#F59E0B', stroke: '#F59E0B' },
                { id: 'planner' as AgentRoleId, x: 362, label: 'Remediation Planner', dot: '#F59E0B', stroke: '#F59E0B' },
                { id: 'executor' as AgentRoleId, x: 537, label: 'Executor', dot: '#9AA3AF', stroke: '#262B35' },
                { id: 'validation' as AgentRoleId, x: 712, label: 'Validation & Reporting', dot: '#2DD4A7', stroke: '#262B35' },
              ]
            ).map((node) => (
              <g
                key={node.id}
                className="cursor-pointer"
                onClick={() => {
                  setSelectedAgentId(node.id);
                  setDrawerOpen(true);
                }}
              >
                <rect
                  x={node.x}
                  y="82"
                  width="156"
                  height="36"
                  rx="8"
                  fill="#0F1115"
                  stroke={selectedAgentId === node.id ? '#2DD4A7' : node.stroke}
                  strokeWidth={selectedAgentId === node.id ? '1.5' : '1'}
                />
                <circle cx={node.x + 16} cy="100" r="3.5" fill={node.dot} />
                <text
                  x={node.x + 84}
                  y="104"
                  textAnchor="middle"
                  fill="#E8EAED"
                  fontFamily="DM Sans, sans-serif"
                  fontSize="12"
                  fontWeight="500"
                >
                  {node.label}
                </text>
              </g>
            ))}
          </svg>
        </div>
      </section>

      {/* Main Workspace: 6 Agent Cards (3x2) + Right-Side Activity Drawer */}
      <div
        className={`grid grid-cols-1 gap-gutter-md items-start ${
          drawerOpen ? 'xl:grid-cols-[1fr_300px]' : ''
        }`}
      >
        <section
          aria-label="Agent Cards"
          className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-gutter-md items-stretch"
        >
          {agents.map((agent) => {
            const Icon = getAgentIcon(agent.id);
            const selected = selectedAgentId === agent.id && drawerOpen;
            const iconBoxClass =
              agent.status === 'Healthy'
                ? 'bg-primary-container border-primary/30 text-primary'
                : agent.status === 'Working'
                ? 'bg-warning-container border-warning/30 text-warning'
                : 'bg-surface-elevated border-border text-on-surface-muted';
            const statusTextClass =
              agent.status === 'Healthy'
                ? 'text-primary'
                : agent.status === 'Working'
                ? 'text-warning'
                : 'text-on-surface-muted';
            const statusDotClass =
              agent.status === 'Healthy'
                ? 'bg-primary'
                : agent.status === 'Working'
                ? 'bg-warning animate-pulse'
                : 'bg-on-surface-muted';

            return (
              <button
                key={agent.id}
                type="button"
                onClick={() => {
                  setSelectedAgentId(agent.id);
                  setDrawerOpen(true);
                }}
                className={`h-full text-left border hover:bg-surface-elevated rounded-md p-gutter-md flex flex-col justify-between gap-gutter-md transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
                  selected
                    ? 'bg-surface-elevated border-primary'
                    : 'bg-surface border-border'
                }`}
              >
                <div className="flex flex-col gap-gutter-sm w-full">
                  <div className="flex items-center justify-between gap-gutter-sm">
                    <div className={`p-2 rounded border ${iconBoxClass}`}>
                      <Icon className="w-4 h-4" aria-hidden="true" />
                    </div>
                    <span className={`inline-flex items-center gap-1.5 font-label text-label-md ${statusTextClass}`}>
                      <span className={`w-2 h-2 rounded-full ${statusDotClass}`} aria-hidden="true" />
                      {agent.status}
                    </span>
                  </div>

                  <h2 className="font-label text-label-lg text-on-surface">{agent.name}</h2>
                  <p className="font-body text-body-sm text-on-surface-muted">{agent.description}</p>

                  <div className="flex flex-wrap gap-1.5 pt-1">
                    <span
                      className={`px-2 py-0.5 rounded-full border font-label text-label-sm ${getScopeBadgeClass(
                        agent.permissionScope
                      )}`}
                    >
                      {agent.permissionScope}
                    </span>
                  </div>

                  <div className="flex flex-wrap gap-1 pt-1">
                    {agent.tools.map((tool) => (
                      <span
                        key={tool}
                        className="px-1.5 py-0.5 rounded-sm bg-background border border-border font-mono text-mono-sm text-on-surface-muted"
                      >
                        {tool}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-gutter-xs pt-gutter-sm border-t border-border w-full">
                  <div>
                    <span className="block font-label text-label-sm text-on-surface-muted">Tasks</span>
                    <span className="font-mono text-mono-sm text-on-surface tabular-nums">
                      {agent.tasks}
                    </span>
                  </div>
                  <div>
                    <span className="block font-label text-label-sm text-on-surface-muted">
                      Success
                    </span>
                    <span className="font-mono text-mono-sm text-primary tabular-nums">
                      {agent.successRate}
                    </span>
                  </div>
                  <div>
                    <span className="block font-label text-label-sm text-on-surface-muted">
                      Latency
                    </span>
                    <span className="font-mono text-mono-sm text-on-surface tabular-nums">
                      {agent.latency}
                    </span>
                  </div>
                </div>
              </button>
            );
          })}
        </section>

        {/* Right-Side Activity Drawer */}
        {drawerOpen && selectedAgent && (
          <aside
            aria-label="Agent Activity Drawer"
            className="bg-surface border border-border rounded-md p-gutter-md flex flex-col gap-gutter-md sticky top-6"
          >
            <header className="flex items-start justify-between gap-gutter-sm border-b border-border pb-gutter-sm">
              <div className="flex flex-col gap-1">
                <span className="font-label text-label-sm text-on-surface-muted uppercase tracking-wider">
                  Recent Activity Log
                </span>
                <h2 className="font-headline text-title-md text-on-surface">
                  {selectedAgent.name}
                </h2>
                <span
                  className={`inline-flex items-center gap-1.5 font-label text-label-md ${
                    selectedAgent.status === 'Working'
                      ? 'text-warning'
                      : selectedAgent.status === 'Healthy'
                      ? 'text-primary'
                      : 'text-on-surface-muted'
                  }`}
                >
                  <span
                    className={`w-2 h-2 rounded-full ${
                      selectedAgent.status === 'Working'
                        ? 'bg-warning animate-pulse'
                        : selectedAgent.status === 'Healthy'
                        ? 'bg-primary'
                        : 'bg-on-surface-muted'
                    }`}
                    aria-hidden="true"
                  />
                  {selectedAgent.status} • {selectedAgent.permissionScope}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                aria-label="Close activity drawer"
                className="inline-flex items-center justify-center w-8 h-8 rounded border border-border text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </header>

            <div className="bg-background border border-border rounded p-3 font-mono text-mono-sm flex flex-col gap-2 max-h-[420px] overflow-y-auto">
              {selectedAgent.logs.map((line, i) => (
                <div
                  key={`${line.time}-${i}`}
                  className={
                    line.level === 'WARN'
                      ? 'text-warning'
                      : line.level === 'ROLLBACK'
                      ? 'text-critical'
                      : 'text-on-surface-muted'
                  }
                >
                  <span
                    className={`tabular-nums ${
                      line.level === 'WARN'
                        ? 'text-warning'
                        : line.level === 'ROLLBACK'
                        ? 'text-critical'
                        : 'text-primary'
                    }`}
                  >
                    {line.time}
                  </span>{' '}
                  [{line.level}] {line.text}
                </div>
              ))}
            </div>

            <footer className="flex items-center justify-between gap-gutter-sm pt-gutter-xs border-t border-border">
              <span className="font-mono text-mono-sm text-on-surface-muted">Streaming live</span>
              <button
                type="button"
                onClick={() => navigate('audit-trail')}
                className="font-label text-label-md text-primary hover:text-primary-hover transition-colors"
              >
                Full Audit Trail →
              </button>
            </footer>
          </aside>
        )}
      </div>

      {/* Shared Agent Foundation Registry (Step 1.1 verified metadata only) */}
      {registeredAgents.length > 0 && (
        <section
          aria-label="Registered Agent Foundation"
          className="bg-surface border border-border rounded-md p-gutter-md flex flex-col gap-gutter-sm"
        >
          <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
            <div>
              <h2 className="font-headline text-title-md text-on-surface">
                Agent Foundation Registry
              </h2>
              <p className="font-body text-body-sm text-on-surface-muted mt-0.5">
                Live metadata from the shared multi-agent execution foundation. Only verified capabilities are listed.
              </p>
            </div>
            <span className="px-2 py-0.5 rounded-full border border-warning/30 bg-warning-container font-label text-label-sm text-on-warning-container">
              Foundation Stage
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-gutter-sm">
            {registeredAgents.map((reg) => {
              const isEnabled = Boolean(reg.enabled);
              return (
                <div
                  key={reg.agent_id}
                  className="bg-background border border-border rounded-md p-gutter-sm flex flex-col gap-2"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-label text-label-lg text-on-surface">
                          {reg.name}
                        </span>
                        <span className="font-mono text-mono-sm text-on-surface-muted">
                          v{reg.version}
                        </span>
                      </div>
                      <span className="font-mono text-mono-sm text-on-surface-muted">
                        {reg.agent_id}
                      </span>
                    </div>
                    <span
                      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full border font-label text-label-sm ${
                        isEnabled
                          ? 'bg-primary-container border-primary/30 text-on-primary-container'
                          : 'bg-surface-elevated border-border text-on-surface-muted'
                      }`}
                    >
                      <span
                        className={`w-1.5 h-1.5 rounded-full ${
                          isEnabled ? 'bg-primary' : 'bg-on-surface-muted'
                        }`}
                        aria-hidden="true"
                      />
                      {isEnabled ? 'Enabled' : 'Disabled'}
                    </span>
                  </div>

                  <p className="font-body text-body-sm text-on-surface-muted">
                    {reg.description}
                  </p>

                  <div className="flex flex-wrap items-center gap-1.5">
                    {reg.foundation_stage && (
                      <span className="px-2 py-0.5 rounded-full border border-warning/30 bg-warning-container font-label text-label-sm text-on-warning-container">
                        Step 1.1 Skeleton
                      </span>
                    )}
                    <span className="font-label text-label-sm text-on-surface-muted">
                      Schemas: in v{reg.input_schema_version} / out v{reg.output_schema_version}
                    </span>
                  </div>

                  <div className="flex flex-wrap gap-1 pt-1">
                    {reg.capabilities.map((cap) => (
                      <span
                        key={cap}
                        className="px-1.5 py-0.5 rounded-sm bg-surface border border-border font-mono text-mono-sm text-on-surface-muted"
                      >
                        {cap}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </ConsoleShell>
  );
};
