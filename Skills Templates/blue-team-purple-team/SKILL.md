---
name: blue-team-purple-team
description: >-
  Plans and documents Purple Team adversary emulation exercises, MITRE ATT&CK
  test cases, detection validation runs, and detection gap analyses. Use when
  testing SIEM/EDR rules with Atomic Red Team in authorized labs or measuring
  defensive visibility across kill chains.
---

# Purple Team

## Overview

Provides structured methodologies and templates for collaborative Red/Blue exercises: adversary emulation planning, TTP test case design, detection validation, attack-chain gap analysis, and remediation tracking reports.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows). Run adversary emulation commands strictly inside authorized lab environments.

## Quick Start

```bash
chmod +x ./scripts/purple.sh
./scripts/purple.sh emulate --technique T1055 --scope endpoint
./scripts/purple.sh validate --rule "Process Injection"
./scripts/purple.sh gap-analysis --attack-chain "execution,persistence"
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `purple.sh` | Generates emulation plans, rule validation templates, ATT&CK gap analyses, test cases, and exercise reports | [scripts/purple.sh](./scripts/purple.sh) |

### Supported Commands (`purple.sh`)

```bash
# Plan adversary emulation exercise for a technique & scope
./scripts/purple.sh emulate --technique T1055 --scope endpoint

# Generate detection validation worksheet
./scripts/purple.sh validate --rule "Process Injection"

# Analyze telemetry & detection gaps across tactics
./scripts/purple.sh gap-analysis --attack-chain "execution,persistence"

# Generate structured Purple Team exercise report
./scripts/purple.sh report --exercise EX-2027-001

# Build test-case matrix mapped to a threat actor
./scripts/purple.sh test-cases --actor APT29
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-purple-team/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-purple-team/`
- **Claude Code:** `.claude/skills/blue-team-purple-team/`

## Common Mistakes

- **Testing atomic procedures without blue-team telemetry timestamps:** Executing tests without recording exact UTC timestamps and hostnames makes SIEM correlation ambiguous.
- **Counting "logged" as "detected":** Finding an event in raw Sysmon logs proves visibility, not detection—verify an actionable alert fires within SLA.
- **One-off exercises with no retest:** Failing to add validated test cases to regression schedules allows rules to silently break after log schema updates.
