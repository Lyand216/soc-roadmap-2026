---
name: blue-team-cti-manager
description: >-
  Manages Strategic Cyber Threat Intelligence (CTI) program operations including
  Priority Intelligence Requirements (PIRs), source quality evaluation, ISAC
  contribution reports, executive intelligence briefs, and program KPIs. Use when
  building CTI governance workflows, evaluating threat feeds, or briefing leadership.
---

# Cyber Threat Intelligence (CTI) Manager

## Overview

Provides structured frameworks, scoring rubrics, and repeatable Markdown templates for managing an enterprise Cyber Threat Intelligence program—covering metrics tracking, Priority Intelligence Requirements (PIRs), ISAC sharing, threat-source evaluations, and strategic leadership briefs.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and standard POSIX tools. Run from inside this skill folder or pass its path.

## Quick Start

```bash
chmod +x ./scripts/cti-manager.sh
./scripts/cti-manager.sh metrics --period quarterly
./scripts/cti-manager.sh pir --action review
./scripts/cti-manager.sh strategic --topic ransomware_trends
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `cti-manager.sh` | Generates CTI program metrics, ISAC reports, strategic briefs, PIR workflows, and feed evaluations | [scripts/cti-manager.sh](./scripts/cti-manager.sh) |

### Supported Commands (`cti-manager.sh`)

```bash
# Generate intel program metrics and KPI templates
./scripts/cti-manager.sh metrics --period quarterly

# Draft ISAC sector contribution & sharing reports
./scripts/cti-manager.sh isac-report --sector financial

# Build strategic threat brief for executives
./scripts/cti-manager.sh strategic --topic ransomware_trends

# Manage Priority Intelligence Requirements (standing vs emerging)
./scripts/cti-manager.sh pir --action review

# Score commercial, OSINT, ISAC, and internal sources
./scripts/cti-manager.sh sources --action evaluate
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-cti-manager/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-cti-manager/`
- **Claude Code:** `.claude/skills/blue-team-cti-manager/`

## Common Mistakes

- **Skipping PIR alignment:** Measuring CTI by raw IOC volume rather than whether intelligence answers stakeholder PIRs leads to noisy feeds.
- **Unvalidated feed overlap:** Buying overlapping commercial feeds without running `sources --action evaluate` hides coverage blind spots and wastes budget.
- **Tactical-only reporting:** Sending raw hashes to leadership instead of translating trends into business risk via `strategic` briefs limits executive buy-in.
