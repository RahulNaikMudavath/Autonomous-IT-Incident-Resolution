import React from 'react';
import { CheckCircle2, Circle } from 'lucide-react';

interface PasswordStrengthProps {
  password: string;
}

export const PasswordStrength: React.FC<PasswordStrengthProps> = ({ password }) => {
  const minLengthMet = password.length >= 15;
  const isPassphraseOrLong = password.length >= 24;
  const uniqueCharsMet = new Set(password).size >= 4;
  const hasMixedClasses =
    [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((rx) => rx.test(password)).length >= 3;

  const score =
    (minLengthMet ? 1 : 0) +
    (uniqueCharsMet ? 1 : 0) +
    (hasMixedClasses || isPassphraseOrLong ? 1 : 0) +
    (password.length >= 20 ? 1 : 0);

  const label =
    password.length === 0
      ? 'Minimum 15 characters'
      : score <= 1
        ? 'Weak'
        : score === 2
          ? 'Fair'
          : score === 3
            ? 'Strong'
            : 'Enterprise Strong';

  const barTone =
    score <= 1
      ? 'bg-critical'
      : score === 2
        ? 'bg-warning'
        : 'bg-primary';

  return (
    <div className="p-3 rounded bg-background border border-border flex flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <span className="font-label text-label-sm text-on-surface-muted">Password Policy</span>
        <span className="font-mono text-mono-sm text-on-surface">
          {label} ({password.length} chars)
        </span>
      </div>
      <div className="grid grid-cols-4 gap-1.5">
        {[1, 2, 3, 4].map((idx) => (
          <span
            key={idx}
            className={`h-1 rounded-full transition-colors ${
              password.length > 0 && score >= idx ? barTone : 'bg-surface-elevated'
            }`}
          />
        ))}
      </div>
      <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1 text-on-surface-muted font-body text-body-sm">
        <li className="flex items-center gap-1.5">
          {minLengthMet ? (
            <CheckCircle2 className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
          ) : (
            <Circle className="w-3.5 h-3.5 text-on-surface-muted shrink-0" aria-hidden="true" />
          )}
          <span className={minLengthMet ? 'text-on-surface' : undefined}>At least 15 characters</span>
        </li>
        <li className="flex items-center gap-1.5">
          {uniqueCharsMet ? (
            <CheckCircle2 className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
          ) : (
            <Circle className="w-3.5 h-3.5 text-on-surface-muted shrink-0" aria-hidden="true" />
          )}
          <span className={uniqueCharsMet ? 'text-on-surface' : undefined}>Passphrases &amp; Unicode supported (64+)</span>
        </li>
      </ul>
    </div>
  );
};
