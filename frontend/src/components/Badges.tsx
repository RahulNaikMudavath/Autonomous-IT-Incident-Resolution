import React from 'react';
import { Clock } from 'lucide-react';
import { IncidentStatus, RiskTier, Severity } from '../types/aegis';

export const SeverityBadge: React.FC<{ severity: Severity; compact?: boolean }> = ({
  severity,
  compact = false,
}) => {
  const config: Record<Severity, { container: string; dot: string }> = {
    Critical: {
      container: 'bg-critical-container border-critical/30 text-on-critical-container',
      dot: 'bg-critical',
    },
    High: {
      container: 'bg-critical-container border-critical/30 text-on-critical-container',
      dot: 'bg-critical',
    },
    Medium: {
      container: 'bg-warning-container border-warning/30 text-on-warning-container',
      dot: 'bg-warning',
    },
    Low: {
      container: 'bg-primary-container border-primary/30 text-on-primary-container',
      dot: 'bg-primary',
    },
  };

  const style = config[severity];

  return (
    <span
      role="status"
      className={`inline-flex items-center gap-1.5 rounded-full border whitespace-nowrap shrink-0 ${compact ? 'px-2 py-0.5 text-label-sm' : 'px-2.5 py-0.5 text-label-md'
        } font-label ${style.container}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${style.dot}`} aria-hidden="true" />
      <span>{severity}</span>
    </span>
  );
};

export const StatusBadge: React.FC<{ status: IncidentStatus; withClockIcon?: boolean }> = ({
  status,
  withClockIcon = false,
}) => {
  const styles: Record<IncidentStatus, string> = {
    'Awaiting Approval': 'bg-warning-container border-warning/30 text-on-warning-container',
    Approved: 'bg-surface-elevated border-primary/40 text-on-surface',
    Executing: 'bg-warning-container border-warning/30 text-on-warning-container',
    Validating: 'bg-surface-elevated border-primary/40 text-on-surface',
    Investigating: 'bg-surface-elevated border-border text-on-surface',
    Resolved: 'bg-primary-container border-primary/30 text-on-primary-container',
    'Rolled Back': 'bg-critical-container border-critical/30 text-on-critical-container',
    Escalated: 'bg-critical-container border-critical/30 text-on-critical-container',
    Failed: 'bg-critical-container border-critical/30 text-on-critical-container',
  };

  return (
    <span
      role="status"
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border font-label text-label-md whitespace-nowrap shrink-0 ${styles[status]}`}
    >
      {withClockIcon && status === 'Awaiting Approval' && (
        <Clock className="w-3.5 h-3.5" aria-hidden="true" />
      )}
      <span>{status}</span>
    </span>
  );
};

export const RiskBadge: React.FC<{ risk: RiskTier; suffix?: string }> = ({ risk, suffix = '' }) => {
  const config: Record<RiskTier, { container: string; dot: string }> = {
    Low: {
      container: 'bg-primary-container border-primary/30 text-on-primary-container',
      dot: 'bg-primary',
    },
    Medium: {
      container: 'bg-warning-container border-warning/30 text-on-warning-container',
      dot: 'bg-warning',
    },
    High: {
      container: 'bg-critical-container border-critical/30 text-on-critical-container',
      dot: 'bg-critical',
    },
  };

  const style = config[risk];
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border font-label text-label-md whitespace-nowrap shrink-0 ${style.container}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${style.dot}`} aria-hidden="true" />
      <span>{suffix ? `${risk} ${suffix}` : risk}</span>
    </span>
  );
};
