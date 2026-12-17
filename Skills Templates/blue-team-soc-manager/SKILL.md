---
name: blue-team-soc-manager
description: >-
  Manages SOC operations including operational metrics dashboards, 24/7 analyst
  shift scheduling, alert-volume capacity planning, quarterly KPI tracking, and
  executive summaries. Use when sizing SOC staffing, tracking MTTD/MTTR, or
  preparing leadership operational reviews.
---

# SOC Manager

## Overview

Provides templates and operational calculators for Security Operations Center management: weekly/monthly SOC metrics, shift roster planning, alert capacity vs SLA sizing, KPI reviews (MTTD, MTTR, escalation accuracy), and executive briefings.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and standard POSIX tools.

## Quick Start

```bash
chmod +x ./scripts/soc-manager.sh
./scripts/soc-manager.sh metrics --period weekly
./scripts/soc-manager.sh capacity --alerts-per-day 500 --target-sla 15
./scripts/soc-manager.sh executive-brief --period monthly
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `soc-manager.sh` | Generates SOC metrics dashboards, shift schedules, SLA capacity analyses, KPI sheets, and executive summaries | [scripts/soc-manager.sh](./scripts/soc-manager.sh) |

### Supported Commands (`soc-manager.sh`)

```bash
# Generate SOC operational metrics overview
./scripts/soc-manager.sh metrics --period weekly

# Draft 24/7 / follow-the-sun shift schedules
./scripts/soc-manager.sh schedule --month 2027-02 --analysts 8

# Estimate staffing capacity against daily alert volume & SLA
./scripts/soc-manager.sh capacity --alerts-per-day 500 --target-sla 15

# Generate quarterly KPI tracking template
./scripts/soc-manager.sh kpis --quarter Q1-2027

# Build monthly executive security operations brief
./scripts/soc-manager.sh executive-brief --period monthly
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-soc-manager/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-soc-manager/`
- **Claude Code:** `.claude/skills/blue-team-soc-manager/`

## Common Mistakes

- **Optimizing exclusively for alert closure count:** Incentivizing speed over investigation quality causes false negatives and burnout; balance MTTR with escalation accuracy and tuning throughput.
- **Ignoring night/weekend handover structure:** Unstructured shift handovers drop context on long-running investigations; enforce formal handover checklists.
- **Treating noisy rules as a staffing problem:** Before adding headcount in `capacity`, partner with `blue-team-detection-engineer` to suppress top false-positive generators.
