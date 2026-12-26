import React, { useEffect, useMemo, useState } from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Timer } from 'lucide-react';
import { Incident, Severity } from '../types/aegis';

export const SLA_MINUTES_BY_SEVERITY: Record<Severity, number> = {
  Critical: 15,
  High: 30,
  Medium: 120,
  Low: 240,
};

// Reference clock aligned with the seeded operational snapshot in mockData.ts
// so seeded active incidents tick down realistically rather than appearing 20h+ overdue.
const SNAPSHOT_REFERENCE_MS = Date.parse('2026-12-07T19:10:12Z');
const LIVE_INCIDENT_CUTOFF_MS = Date.parse('2026-12-08T00:00:00Z');

function parseIncidentTimestampMs(ts: string): number {
  const iso = ts.replace(' ', 'T').replace(' UTC', 'Z');
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? Date.now() : ms;
}

function parseTtrSeconds(ttr: string): number | null {
  if (!ttr || ttr === '—') return null;
  let total = 0;
  let matched = false;
  const h = ttr.match(/(\d+)\s*h/);
  const m = ttr.match(/(\d+)\s*m/);
  const s = ttr.match(/(\d+)\s*s/);
  if (h) {
    total += Number(h[1]) * 3600;
    matched = true;
  }
  if (m) {
    total += Number(m[1]) * 60;
    matched = true;
  }
  if (s) {
    total += Number(s[1]);
    matched = true;
  }
  return matched ? total : null;
}

function formatDurationClock(totalSeconds: number): string {
  const abs = Math.max(0, Math.floor(Math.abs(totalSeconds)));
  const hours = Math.floor(abs / 3600);
  const mins = Math.floor((abs % 3600) / 60);
  const secs = abs % 60;

  if (hours > 0) {
    return `${hours}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
  }
  return `${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
}

function formatSlaTargetLabel(minutes: number): string {
  if (minutes >= 60) {
    const hrs = minutes / 60;
    return `${hrs}h 00m`;
  }
  return `${minutes}m 00s`;
}

interface SlaCountdownProps {
  incident: Incident;
}

export const SlaCountdown: React.FC<SlaCountdownProps> = ({ incident }) => {
  const isSettled = incident.status === 'Resolved' || incident.status === 'Rolled Back';
  const openedMs = useMemo(
    () => parseIncidentTimestampMs(incident.openedTimestamp),
    [incident.openedTimestamp]
  );

  const [clockState, setClockState] = useState<{ mountRealMs: number; nowRealMs: number }>(() => {
    const now = Date.now();
    return { mountRealMs: now, nowRealMs: now };
  });

  useEffect(() => {
    const mount = Date.now();
    setClockState({ mountRealMs: mount, nowRealMs: mount });

    if (isSettled) return;

    const timer = window.setInterval(() => {
      setClockState((prev) => ({
        mountRealMs: prev.mountRealMs,
        nowRealMs: Date.now(),
      }));
    }, 1000);

    return () => window.clearInterval(timer);
  }, [incident.id, incident.openedTimestamp, isSettled]);

  const slaMinutes = SLA_MINUTES_BY_SEVERITY[incident.severity];
  const slaBudgetSeconds = slaMinutes * 60;
  const deadlineMs = openedMs + slaBudgetSeconds * 1000;
  const deadlineIso = new Date(deadlineMs).toISOString();
  const openedDatePart = new Date(openedMs).toISOString().slice(0, 10);
  const deadlineDatePart = deadlineIso.slice(0, 10);
  const deadlineLabel =
    deadlineDatePart === openedDatePart
      ? `${deadlineIso.slice(11, 19)} UTC`
      : `${deadlineDatePart} ${deadlineIso.slice(11, 19)} UTC`;

  if (isSettled) {
    const ttrSec = parseTtrSeconds(incident.ttr);
    const metSla = ttrSec !== null ? ttrSec <= slaBudgetSeconds : true;
    const usedPct =
      ttrSec !== null ? Math.min(100, Math.max(4, Math.round((ttrSec / slaBudgetSeconds) * 100))) : 15;

    return (
      <div
        aria-label="Service Level Agreement Status"
        className="flex flex-col justify-between gap-2 min-w-[260px] lg:min-w-[290px]"
      >
        <div className="flex items-center justify-between gap-3">
          <span className="font-label text-label-sm text-on-surface-muted whitespace-nowrap">
            SLA Target ({incident.severity} · {formatSlaTargetLabel(slaMinutes)})
          </span>
          <span
            className={`inline-flex items-center gap-1 font-label text-label-md whitespace-nowrap ${metSla ? 'text-primary' : 'text-critical'
              }`}
          >
            {metSla ? (
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            ) : (
              <AlertOctagon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            )}
            <span>{metSla ? 'SLA Met' : 'SLA Missed'}</span>
          </span>
        </div>

        <div className="flex items-baseline justify-between gap-3">
          <span
            className={`font-mono text-headline-md tabular-nums ${metSla ? 'text-primary' : 'text-critical'
              }`}
          >
            {incident.ttr !== '—' ? incident.ttr : 'Closed'}
          </span>
          <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
            {usedPct}% budget used
          </span>
        </div>

        <div
          role="progressbar"
          aria-valuenow={usedPct}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label="SLA budget consumed"
          className="w-full h-1.5 rounded-full bg-background border border-border overflow-hidden"
        >
          <div
            className={`h-full rounded-full ${metSla ? 'bg-primary' : 'bg-critical'}`}
            style={{ width: `${usedPct}%` }}
          />
        </div>

        <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
          Clock stopped at {incident.status.toLowerCase()} · Deadline {deadlineLabel}
        </span>
      </div>
    );
  }

  const isLiveSimulated = openedMs >= LIVE_INCIDENT_CUTOFF_MS;
  const effectiveNowMs = isLiveSimulated
    ? clockState.nowRealMs
    : SNAPSHOT_REFERENCE_MS + (clockState.nowRealMs - clockState.mountRealMs);

  const elapsedSeconds = Math.max(0, Math.floor((effectiveNowMs - openedMs) / 1000));
  const remainingSeconds = slaBudgetSeconds - elapsedSeconds;
  const isBreached = remainingSeconds <= 0;
  const remainingRatio = Math.max(0, Math.min(1, remainingSeconds / slaBudgetSeconds));
  const isAtRisk = !isBreached && (remainingRatio <= 0.25 || remainingSeconds <= 300);

  const progressWidthPct = isBreached
    ? 100
    : Math.max(2, Math.round(remainingRatio * 100));

  const toneText = isBreached
    ? 'text-critical'
    : isAtRisk
      ? 'text-warning'
      : 'text-primary';

  const barBg = isBreached
    ? 'bg-critical'
    : isAtRisk
      ? 'bg-warning'
      : 'bg-primary';

  const statusLabel = isBreached ? 'Breached' : isAtRisk ? 'At Risk' : 'On Track';

  return (
    <div
      aria-label="SLA Breach Countdown"
      className="flex flex-col justify-between gap-2 min-w-[260px] lg:min-w-[290px]"
    >
      <div className="flex items-center justify-between gap-3">
        <span className="font-label text-label-sm text-on-surface-muted whitespace-nowrap">
          SLA Target ({incident.severity} · {formatSlaTargetLabel(slaMinutes)})
        </span>
        <span className={`inline-flex items-center gap-1 font-label text-label-md whitespace-nowrap ${toneText}`}>
          {isBreached ? (
            <AlertOctagon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          ) : isAtRisk ? (
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          ) : (
            <Timer className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          )}
          <span>{statusLabel}</span>
        </span>
      </div>

      <div className="flex items-baseline justify-between gap-3">
        <span className={`font-mono text-headline-md tabular-nums ${toneText}`}>
          {isBreached
            ? `+${formatDurationClock(Math.abs(remainingSeconds))}`
            : formatDurationClock(remainingSeconds)}
        </span>
        <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
          {isBreached ? 'overdue' : 'until breach'}
        </span>
      </div>

      <div
        role="progressbar"
        aria-valuenow={isBreached ? 0 : Math.round(remainingRatio * 100)}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label="SLA time remaining"
        className="w-full h-1.5 rounded-full bg-background border border-border overflow-hidden"
      >
        <div
          className={`h-full rounded-full transition-all duration-300 ${barBg}`}
          style={{ width: `${progressWidthPct}%` }}
        />
      </div>

      <span className="font-mono text-mono-sm text-on-surface-muted tabular-nums">
        {isBreached ? `Breached at ${deadlineLabel}` : `Breaches at ${deadlineLabel}`}
      </span>
    </div>
  );
};
