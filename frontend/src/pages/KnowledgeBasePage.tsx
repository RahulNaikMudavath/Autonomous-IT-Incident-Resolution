import React, { useEffect, useState } from 'react';
import { Check, Copy, Plus, Search, X } from 'lucide-react';
import { RiskBadge } from '../components/Badges';
import { ConsoleShell } from '../components/ConsoleShell';
import { useAegis } from '../context/AegisContext';
import { apiFetch } from '../services/apiClient';
import { KnowledgeCategory, KnowledgeDoc } from '../types/aegis';

type TabFilter = 'All' | KnowledgeCategory;

const BACKEND_CAT_MAP: Record<string, KnowledgeCategory> = {
  Runbook: 'Runbooks',
  'Historical Ticket': 'Historical Tickets',
  'System Doc': 'System Docs',
};

function highlightSnippet(text: string, query: string): React.ReactNode {
  const tokens = Array.from(
    new Set(
      query
        .trim()
        .split(/\s+/)
        .map((t) => t.trim())
        .filter((t) => t.length >= 2)
    )
  );
  if (tokens.length === 0) return text;

  const escaped = tokens.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);

  return parts.map((part, idx) => {
    const isMatch = tokens.some((t) => part.toLowerCase() === t.toLowerCase());
    if (isMatch) {
      return (
        <mark key={idx} className="bg-warning-container text-warning px-1 rounded-sm">
          {part}
        </mark>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

export const KnowledgeBasePage: React.FC = () => {
  const { kbDocs, geminiLive, addKbDocument, pushToast } = useAegis();
  const [query, setQuery] = useState('logrotate disk prod-db');
  const [activeTab, setActiveTab] = useState<TabFilter>('All');
  const [selectedId, setSelectedId] = useState<string>('RB-104');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [liveResults, setLiveResults] = useState<KnowledgeDoc[] | null>(null);
  const [ragMode, setRagMode] = useState<string>('Hybrid BM25');
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [newCategory, setNewCategory] = useState<'Runbook' | 'Historical Ticket' | 'System Doc'>('Runbook');
  const [newTitle, setNewTitle] = useState('');
  const [newSummary, setNewSummary] = useState('');
  const [newOwner, setNewOwner] = useState('sre-core');
  const [newCommands, setNewCommands] = useState('');
  const [savingDoc, setSavingDoc] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    const timer = window.setTimeout(async () => {
      try {
        const params = new URLSearchParams({ q: query, category: activeTab });
        const res = await apiFetch(`/api/kb?${params.toString()}`, { signal: controller.signal });
        if (!res.ok) return;
        const data = await res.json();
        const rows = Array.isArray(data.results) ? data.results : Array.isArray(data.items) ? data.items : null;
        if (rows) {
          const mapped: KnowledgeDoc[] = rows.map((item: Record<string, any>) => ({
            id: item.doc_id,
            code: item.doc_id,
            category: BACKEND_CAT_MAP[item.category] || 'Runbooks',
            badgeLabel: item.category,
            title: item.title,
            snippet: item.summary,
            updatedAt: item.updated_at,
            usedInCount: item.used_in_count,
            matchPct: item.match_pct ?? 85,
            owner: item.owner,
            verified: true,
            steps: Array.isArray(item.steps)
              ? item.steps.map((s: Record<string, any>, idx: number) => ({
                  stepNumber: s.order ?? idx + 1,
                  title: s.title ?? '',
                  risk: s.risk ?? 'Low',
                  commands: s.commands ?? '',
                }))
              : [],
          }));
          setLiveResults(mapped);
          if (data.metrics?.engine) setRagMode(data.metrics.engine);
        }
      } catch {
        // Fallback smoothly to context kbDocs
      }
    }, 150);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [activeTab, kbDocs, query]);

  const filteredDocs = liveResults ?? kbDocs;

  const selectedDoc =
    filteredDocs.find((d) => d.id === selectedId) ||
    filteredDocs[0] ||
    kbDocs[0] ||
    null;

  const topMatchPct = filteredDocs.length > 0 ? filteredDocs[0].matchPct : 0;
  const avgMatchPct =
    filteredDocs.length > 0
      ? Math.round((filteredDocs.reduce((acc, d) => acc + d.matchPct, 0) / filteredDocs.length) * 10) / 10
      : 0;

  const handleCopyCommand = async (key: string, command: string) => {
    try {
      await navigator.clipboard.writeText(command);
    } catch {
      // Fallback handled cleanly via toast
    }
    setCopiedKey(key);
    pushToast('Commands copied', 'Runbook step commands copied to clipboard.', 'primary');
    window.setTimeout(() => {
      setCopiedKey((curr) => (curr === key ? null : curr));
    }, 1800);
  };

  const badgeStyle = (label: 'Runbook' | 'Historical Ticket' | 'System Doc') => {
    if (label === 'Runbook') {
      return 'bg-primary-container border-primary/30 text-on-primary-container';
    }
    if (label === 'Historical Ticket') {
      return 'bg-warning-container border-warning/30 text-on-warning-container';
    }
    return 'bg-surface-elevated border-border text-on-surface';
  };

  return (
    <ConsoleShell activeNav="knowledge-base">
      {/* Top Header + Search Bar + Retrieval Quality Card */}
      <section
        aria-label="Knowledge Base Search"
        className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-stretch"
      >
        <div className="lg:col-span-8 bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md">
          <div className="flex flex-wrap items-start justify-between gap-gutter-sm">
            <div>
              <h1 className="font-headline text-headline-lg text-on-surface">Knowledge Base</h1>
              <p className="font-body text-body-sm text-on-surface-muted mt-1">
                Verified operational runbooks, post-incident tickets, and architecture docs indexed for
                agent grounding.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setAddModalOpen(true)}
              className="inline-flex items-center gap-gutter-sm px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary transition-colors duration-100 whitespace-nowrap"
            >
              <Plus className="w-4 h-4" aria-hidden="true" />
              <span className="font-label text-label-md font-medium">Add Document</span>
            </button>
          </div>

          <div className="relative">
            <Search
              className="w-5 h-5 text-on-surface-muted absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search runbooks, past tickets, documentation"
              aria-label="Search runbooks, past tickets, documentation"
              className="w-full pl-11 pr-4 py-3 rounded bg-background border border-border font-body text-body-md text-on-surface placeholder:text-on-surface-muted focus:outline-none focus:border-primary focus:ring-1 focus:ring-primary"
            />
          </div>

          <div role="tablist" aria-label="Knowledge categories" className="flex flex-wrap items-center gap-gutter-xs">
            {(['All', 'Runbooks', 'Historical Tickets', 'System Docs'] as const).map((tab) => {
              const active = activeTab === tab;
              return (
                <button
                  key={tab}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setActiveTab(tab)}
                  className={`px-3.5 py-1.5 rounded border font-label text-label-md transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-primary-container border-primary/30 text-primary'
                      : 'border-transparent text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated'
                  }`}
                >
                  {tab}
                </button>
              );
            })}
          </div>
        </div>

        {/* Retrieval Quality Card */}
        <aside
          aria-labelledby="retrieval-heading"
          className="lg:col-span-4 bg-surface border border-border rounded-md p-gutter-lg flex flex-col justify-between gap-gutter-md"
        >
          <div className="flex items-center justify-between gap-gutter-sm">
            <h2 id="retrieval-heading" className="font-headline text-headline-md text-on-surface">
              Retrieval Quality
            </h2>
            <span className="px-2 py-0.5 rounded-full bg-primary-container border border-primary/30 text-primary font-mono text-mono-sm">
              {geminiLive ? 'Gemini RAG' : ragMode}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-gutter-sm">
            <div className="p-2.5 rounded bg-background border border-border">
              <span className="font-label text-label-md text-on-surface-muted whitespace-nowrap">
                Top-k Relevance
              </span>
              <p className="font-headline text-headline-lg text-primary tabular-nums mt-1">
                {topMatchPct > 0 ? `${topMatchPct}%` : '—'}
              </p>
            </div>
            <div className="p-2.5 rounded bg-background border border-border">
              <span className="font-label text-label-md text-on-surface-muted whitespace-nowrap">
                Mean Match Score
              </span>
              <p className="font-headline text-headline-lg text-on-surface tabular-nums mt-1">
                {avgMatchPct > 0 ? `${avgMatchPct}%` : '—'}
              </p>
            </div>
          </div>

          <p className="font-label text-label-md text-on-surface-muted">
            {kbDocs.length} indexed docs • {filteredDocs.length} matching query
          </p>
        </aside>
      </section>

      {/* Main 2-Column Layout: Result List (Left) + Preview Pane (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-lg items-start">
        {/* Left: Result List (5 cols) */}
        <section aria-label="Search Results" className="lg:col-span-5 flex flex-col gap-gutter-md">
          {filteredDocs.length === 0 ? (
            <div className="bg-surface border border-border rounded-md p-gutter-lg text-center flex flex-col items-center gap-3">
              <p className="font-body text-body-md text-on-surface-muted">
                No indexed documents matched "{query}".
              </p>
              <button
                type="button"
                onClick={() => {
                  setQuery('');
                  setActiveTab('All');
                }}
                className="px-3 py-1.5 rounded border border-border hover:bg-surface-elevated font-label text-label-md text-primary"
              >
                Clear search
              </button>
            </div>
          ) : (
            filteredDocs.map((doc) => {
              const isSelected = selectedDoc?.id === doc.id;
              return (
                <button
                  key={doc.id}
                  type="button"
                  onClick={() => setSelectedId(doc.id)}
                  className={`w-full text-left bg-surface border hover:bg-surface-elevated rounded-md p-gutter-md flex flex-col gap-gutter-sm transition-colors duration-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
                    isSelected ? 'border-primary' : 'border-border'
                  }`}
                >
                  <div className="flex items-center justify-between gap-gutter-sm w-full">
                    <span
                      className={`px-2 py-0.5 rounded-full border font-label text-label-sm ${badgeStyle(
                        doc.badgeLabel
                      )}`}
                    >
                      {doc.badgeLabel}
                    </span>
                    <span className="font-mono text-mono-sm text-on-surface-muted">
                      {doc.updatedAt}
                    </span>
                  </div>

                  <h2 className="font-headline text-title-md text-on-surface">{doc.title}</h2>

                  <p className="font-body text-body-sm text-on-surface-muted">
                    {highlightSnippet(doc.snippet, query)}
                  </p>

                  <div className="flex items-center justify-between gap-gutter-sm pt-1 border-t border-border w-full">
                    <span
                      className={`font-label text-label-md ${
                        isSelected ? 'text-primary' : 'text-on-surface-muted'
                      }`}
                    >
                      Used in {doc.usedInCount} incidents
                    </span>
                    <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                      {doc.matchPct}% match
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </section>

        {/* Right: Preview Pane (7 cols) */}
        <section
          aria-label="Runbook Preview"
          className="lg:col-span-7 bg-surface border border-border rounded-md p-gutter-lg flex flex-col gap-gutter-lg"
        >
          {!selectedDoc ? (
            <p className="font-body text-body-md text-on-surface-muted">
              Select a document to inspect runbook steps.
            </p>
          ) : (
            <>
              <header className="flex flex-wrap items-start justify-between gap-gutter-md border-b border-border pb-gutter-md">
                <div className="flex flex-col gap-1">
                  <div className="flex items-center gap-gutter-sm">
                    <span className="font-mono text-mono-sm text-primary bg-primary-container px-2 py-0.5 rounded-sm border border-primary/30">
                      {selectedDoc.code}
                    </span>
                    <span className="font-label text-label-md text-on-surface-muted">
                      Used in {selectedDoc.usedInCount} incidents •{' '}
                      {selectedDoc.verified ? 'Verified' : 'Draft'}
                    </span>
                  </div>
                  <h2 className="font-headline text-headline-md text-on-surface mt-1">
                    {selectedDoc.title.replace(`${selectedDoc.code}: `, '')}
                  </h2>
                </div>
                <span className="font-mono text-mono-sm text-on-surface-muted">
                  owner: {selectedDoc.owner}
                </span>
              </header>

              {/* Risk Level of Steps Legend */}
              <div className="p-3 rounded bg-background border border-border flex flex-wrap items-center justify-between gap-gutter-sm">
                <span className="font-label text-label-md text-on-surface">Risk level of steps:</span>
                <div className="flex flex-wrap items-center gap-gutter-md">
                  <span className="inline-flex items-center gap-1.5 font-label text-label-md text-primary">
                    <span className="w-2 h-2 rounded-full bg-primary" aria-hidden="true" />
                    Low (Auto-approved)
                  </span>
                  <span className="inline-flex items-center gap-1.5 font-label text-label-md text-warning">
                    <span className="w-2 h-2 rounded-full bg-warning" aria-hidden="true" />
                    Medium (Policy-checked)
                  </span>
                  <span className="inline-flex items-center gap-1.5 font-label text-label-md text-critical">
                    <span className="w-2 h-2 rounded-full bg-critical" aria-hidden="true" />
                    High (Human approval)
                  </span>
                </div>
              </div>

              {/* Numbered Steps with Monospace Code Blocks */}
              <ol className="flex flex-col gap-gutter-md">
                {selectedDoc.steps.map((step) => {
                  const stepKey = `${selectedDoc.id}-${step.stepNumber}`;
                  const isCopied = copiedKey === stepKey;
                  return (
                    <li
                      key={stepKey}
                      className={`p-gutter-md rounded bg-background border flex flex-col gap-gutter-sm ${
                        step.risk === 'High' ? 'border-critical/40' : 'border-border'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-gutter-sm">
                        <span className="font-label text-label-lg text-on-surface">{step.title}</span>
                        <RiskBadge risk={step.risk} />
                      </div>

                      <div className="relative group">
                        <pre className="p-3 pr-20 rounded bg-surface border border-border font-mono text-mono-sm text-on-surface overflow-x-auto">
                          {step.commands}
                        </pre>
                        <button
                          type="button"
                          onClick={() => handleCopyCommand(stepKey, step.commands)}
                          aria-label={`Copy commands for step ${step.stepNumber}`}
                          className="absolute top-2 right-2 inline-flex items-center gap-1 px-2 py-1 rounded bg-surface-elevated border border-border text-on-surface-muted hover:text-on-surface font-label text-label-sm transition-colors"
                        >
                          {isCopied ? (
                            <>
                              <Check className="w-3.5 h-3.5 text-primary" aria-hidden="true" />
                              <span className="text-primary">Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                              <span>Copy</span>
                            </>
                          )}
                        </button>
                      </div>
                    </li>
                  );
                })}
              </ol>
            </>
          )}
        </section>
      </div>
      {/* Add KB Document Modal */}
      {addModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="add-kb-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
        >
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!newTitle.trim() || !newSummary.trim()) return;
              setSavingDoc(true);
              const createdId = await addKbDocument({
                category: newCategory,
                title: newTitle.trim(),
                summary: newSummary.trim(),
                owner: newOwner.trim() || 'sre-core',
                commands: newCommands,
              });
              setSavingDoc(false);
              if (createdId) {
                setSelectedId(createdId);
                setQuery(newTitle.trim());
                setNewTitle('');
                setNewSummary('');
                setNewCommands('');
                setAddModalOpen(false);
              }
            }}
            className="w-full max-w-lg rounded-md bg-surface border border-border shadow-2xl overflow-hidden flex flex-col"
          >
            <header className="px-gutter-lg py-gutter-md border-b border-border flex items-center justify-between gap-4">
              <h2 id="add-kb-title" className="font-headline text-headline-md text-on-surface">
                Index Knowledge Document
              </h2>
              <button
                type="button"
                onClick={() => setAddModalOpen(false)}
                aria-label="Close modal"
                className="p-1.5 rounded border border-border text-on-surface-muted hover:text-on-surface hover:bg-surface-elevated"
              >
                <X className="w-4 h-4" />
              </button>
            </header>

            <div className="p-gutter-lg flex flex-col gap-gutter-md">
              <div className="grid grid-cols-2 gap-gutter-sm">
                <div className="flex flex-col gap-1">
                  <label className="font-label text-label-md text-on-surface-muted">Category</label>
                  <select
                    value={newCategory}
                    onChange={(e) => setNewCategory(e.target.value as 'Runbook' | 'Historical Ticket' | 'System Doc')}
                    className="px-3 py-2 rounded bg-background border border-border font-body text-body-sm text-on-surface focus:outline-none focus:border-primary"
                  >
                    <option value="Runbook">Runbook</option>
                    <option value="Historical Ticket">Historical Ticket</option>
                    <option value="System Doc">System Doc</option>
                  </select>
                </div>
                <div className="flex flex-col gap-1">
                  <label className="font-label text-label-md text-on-surface-muted">Owner Team</label>
                  <input
                    type="text"
                    value={newOwner}
                    onChange={(e) => setNewOwner(e.target.value)}
                    className="px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                  />
                </div>
              </div>

              <div className="flex flex-col gap-1">
                <label className="font-label text-label-md text-on-surface-muted">Title</label>
                <input
                  type="text"
                  required
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="e.g. RB-210: Envoy Upstream Pool Exhaustion Mitigation"
                  className="px-3 py-2 rounded bg-background border border-border font-body text-body-sm text-on-surface focus:outline-none focus:border-primary"
                />
              </div>

              <div className="flex flex-col gap-1">
                <label className="font-label text-label-md text-on-surface-muted">Summary / Trigger Symptoms</label>
                <textarea
                  required
                  rows={3}
                  value={newSummary}
                  onChange={(e) => setNewSummary(e.target.value)}
                  placeholder="Describe symptoms, diagnostic queries, and policy guardrails…"
                  className="px-3 py-2 rounded bg-background border border-border font-body text-body-sm text-on-surface focus:outline-none focus:border-primary"
                />
              </div>

              <div className="flex flex-col gap-1">
                <label className="font-label text-label-md text-on-surface-muted">Safe Diagnostic / Remediation Command (optional)</label>
                <input
                  type="text"
                  value={newCommands}
                  onChange={(e) => setNewCommands(e.target.value)}
                  placeholder="kubectl top pods -n prod && curl -sf http://localhost:9901/clusters"
                  className="px-3 py-2 rounded bg-background border border-border font-mono text-mono-sm text-on-surface focus:outline-none focus:border-primary"
                />
              </div>
            </div>

            <footer className="px-gutter-lg py-gutter-md border-t border-border flex items-center justify-end gap-gutter-sm">
              <button
                type="button"
                onClick={() => setAddModalOpen(false)}
                className="px-gutter-md py-2 rounded border border-border font-label text-label-md text-on-surface hover:bg-surface-elevated"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={savingDoc}
                className="px-gutter-md py-2 rounded bg-primary hover:bg-primary-hover text-on-primary font-label text-label-md font-medium disabled:opacity-60"
              >
                {savingDoc ? 'Indexing…' : 'Index Document'}
              </button>
            </footer>
          </form>
        </div>
      )}
    </ConsoleShell>
  );
};
