---
name: "Autonomous IT Incident Resolution"
description: "Calm, trustworthy dark-mode operations console design system for multi-agent IT incident detection, investigation, remediation planning, and human-in-the-loop approval."
---

## Overview

Autonomous IT Incident Resolution is a desktop-first, responsive operations console built for SREs, on-call engineers, and IT operations leads overseeing multi-agent AI incident response. The interface balances high-density telemetry, audit logs, and remediation plans with calm visual restraint so operators can assess blast radius and approve high-impact actions without cognitive overload.

The visual language follows a **Low-Contrast Flat Graphite** aesthetic: deep charcoal-graphite surfaces separated by crisp 1px borders rather than heavy drop shadows, paired with high-legibility Inter typography, JetBrains Mono for machine-readable identifiers and logs, and a strict semantic triad of Emerald (healthy/primary action), Amber (warning/awaiting attention), and Rose (critical/destructive). Blue, navy, indigo, cyan, and purple are strictly excluded everywhere in the interface.

## Colors

The palette is locked to a dark graphite foundation with semantic signal colors that never compete with operational data.

- **Background (`#0F1115`):** Deep graphite canvas for the main application shell and workspace backdrop.
- **Cards & Surfaces (`#171A21`):** Elevated graphite surface for cards, panels, sidebars, and table containers.
- **Borders (`#262B35`):** Crisp 1px structural dividers, card outlines, input borders, and table hairlines.
- **Primary Emerald (`#2DD4A7`):** Reserved for primary actions, active navigation indicators, healthy states, and resolved statuses. Hover state shifts to `#22B88D`, paired with `#06130F` dark text for high contrast.
- **Warning Amber (`#F59E0B`):** Signals medium severity, degraded states, and actions awaiting human approval.
- **Critical Rose (`#F43F5E`):** Signals high/critical severity, escalations, rollbacks, and destructive or high-risk actions.
- **Text Hierarchy (`#E8EAED` / `#9AA3AF`):** Soft off-white primary text for high readability without glare, paired with muted slate-gray secondary text for metadata, captions, and timestamps.

**Strict Color Lock:** Never use blue, navy, indigo, cyan, or purple anywhere—including links, focus rings, charts, icons, gradients, or hover states. Focus rings use `#2DD4A7` (emerald).

```yaml
colors:
  background: "#0F1115"
  on-background: "#E8EAED"
  surface: "#171A21"
  on-surface: "#E8EAED"
  on-surface-muted: "#9AA3AF"
  surface-elevated: "#1D212A"
  border: "#262B35"
  outline: "#262B35"
  primary: "#2DD4A7"
  primary-hover: "#22B88D"
  on-primary: "#06130F"
  primary-container: "#002117"
  on-primary-container: "#2DD4A7"
  warning: "#F59E0B"
  on-warning: "#06130F"
  warning-container: "#2A1700"
  on-warning-container: "#F59E0B"
  critical: "#F43F5E"
  on-critical: "#0F1115"
  critical-container: "#40000D"
  on-critical-container: "#F43F5E"
  error: "#F43F5E"
  on-error: "#0F1115"
  success: "#2DD4A7"
  on-success: "#06130F"
```

## Typography

A dual-font system separates human-facing operational context from machine-generated telemetry. **Inter** handles all navigation, page titles, section headers, body copy, and controls. **JetBrains Mono** is used exclusively for incident IDs (`INC-4092`), agent identifiers, timestamps, log streams, CLI commands, and code diffs.

Icons: Lucide

```yaml
typography:
  headline-lg:
    fontFamily: "Inter"
    fontSize: 28px
    fontWeight: 600
    lineHeight: 36px
    letterSpacing: -0.02em
  headline-md:
    fontFamily: "Inter"
    fontSize: 18px
    fontWeight: 600
    lineHeight: 26px
    letterSpacing: -0.01em
  title-md:
    fontFamily: "Inter"
    fontSize: 16px
    fontWeight: 600
    lineHeight: 24px
  body-md:
    fontFamily: "Inter"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 22px
  body-sm:
    fontFamily: "Inter"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 20px
  label-lg:
    fontFamily: "Inter"
    fontSize: 14px
    fontWeight: 500
    lineHeight: 20px
  label-md:
    fontFamily: "Inter"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
  label-sm:
    fontFamily: "Inter"
    fontWeight: 500
    fontSize: 11px
    lineHeight: 14px
    letterSpacing: 0.02em
  mono-md:
    fontFamily: "JetBrains Mono"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 20px
  mono-sm:
    fontFamily: "JetBrains Mono"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
```

## Layout & Spacing

The console uses a **desktop-first responsive shell** anchored by a fixed **240px left sidebar** (housing the brand mark and primary navigation: *Dashboard*, *Incidents*, *Approvals*, *Audit Trail*, *Knowledge Base*, *Agents*) and a **64px top bar** (containing global search `Cmd+K`, the *"Simulated Environment"* status tag, notification bell, and operator avatar).

On viewports below `1024px`, the sidebar collapses into a slide-over drawer triggered from the top bar, and multi-column KPI and investigation grids reflow cleanly to 1–2 columns. All layout geometry, card padding, and grid gaps adhere strictly to an **8px spacing grid** (with a `4px` half-step for tight badge and icon-to-label alignment) and generous whitespace around dense tables and log panels.

```yaml
spacing:
  gutter-xs: 4px
  gutter-sm: 8px
  gutter-md: 16px
  gutter-lg: 24px
  gutter-xl: 32px
  section: 32px
  page-margin: 24px
  sidebar-width: 240px
  topbar-height: 64px
```

## Elevation & Depth

Hierarchy relies on **tonal surface separation and 1px hairline borders (`#262B35`)** rather than drop shadows. Cards sit on `#171A21` over the `#0F1115` canvas with zero heavy shadows. Interactive table rows and list items use subtle `#1D212A` background shifts on hover, and sticky table headers use `#171A21` with a crisp bottom border so scrolling telemetry stays anchored. Modals and approval confirmation dialogs use a `#171A21` surface, `#262B35` border, and a `#0F1115` 75% backdrop scrim.

## Shapes

Corners are crisp and technical: **12px** (`md`) for cards, panels, and modals; **8px** (`DEFAULT`) for buttons, inputs, and sidebar navigation items; **6px** (`sm`) for inline code blocks and compact action buttons; and **9999px** (`full`) for severity pills, status chips, and user avatars.

```yaml
rounded:
  sm: 6px
  DEFAULT: 8px
  md: 12px
  lg: 16px
  full: 9999px
```

## Motion & Micro-interaction

Motion is crisp, mechanical, and restrained—never decorative. Button hovers, row highlights, and focus rings respond within `100ms` so the console feels immediate during high-stakes triage. Drawers, approval modals, and toast notifications enter smoothly over `200ms` with deceleration and exit over `150ms`. All transitions honor `prefers-reduced-motion` and animate only `opacity`, `background-color`, `border-color`, and `transform`.

```yaml
motion:
  state-change:
    duration: 100ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 200ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
  surface-exit:
    duration: 150ms
    delay: 0ms
    timingFunction: cubic-bezier(0.3, 0, 1, 1)
```

## Voice & Content Strategy

- **Tone of voice:** Calm, factual, and accountable. State what the agent observed, what action it proposes, and what the blast radius is—never hype, exclamation marks, or anthropomorphized chatter.
- **Capitalization:** Sentence case for page titles, section headers, table headers, and button labels; Title Case only for top-level navigation items (*Dashboard*, *Incidents*, *Approvals*, *Audit Trail*, *Knowledge Base*, *Agents*) and status chips (*Investigating*, *Awaiting Approval*, *Resolved*, *Rolled Back*, *Escalated*).
- **Button & action labels:** Verb-object phrases that name the exact operational outcome (*Approve remediation*, *Roll back deployment*, *Escalate to on-call*, *Pause agent*).
- **Identifiers & timestamps:** Always render incident IDs (`INC-4092`), runbook IDs (`RB-118`), and UTC/ISO timestamps (`2026-12-07 19:08:42 UTC`) in `JetBrains Mono` with tabular alignment.

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Badge** → `@components/badge.html` — `badge-numeric`, `badge-dot`
- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **Card** → `@components/card.html` — `card-elevated`, `card-action`, `card-interactive`, `card-interactive-2`
- **Table** → `@components/table.html` — `table-standard`, `table-interactive`, `table-selectable`
- **Typography** → `@components/typography.html` — `typography-display`, `typography-body`, `typography-label`
