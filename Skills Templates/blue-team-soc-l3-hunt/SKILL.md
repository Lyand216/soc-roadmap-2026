---
name: blue-team-soc-l3-hunt
description: >-
  Supports SOC Level 3 Hunt Lead and senior operations including enterprise
  threat-hunt plans, rapid pre-sandbox malware triage, junior analyst mentoring
  notes, ATT&CK detection gap analysis, and novel-threat runbooks. Use when
  leading proactive hunts or mentoring L1/L2 analysts.
---

# SOC L3 Hunt Lead & Senior Operations

## Overview

Provides senior SOC workflows for proactive hypothesis-based threat hunting, pre-sandbox binary triage, L1/L2 analyst coaching materials, MITRE ATT&CK endpoint/network gap assessments, and rapid runbook creation for emerging threats.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and standard POSIX tools.

## Quick Start

```bash
chmod +x ./scripts/hunt-lead.sh
./scripts/hunt-lead.sh hunt --technique T1055 --scope enterprise
./scripts/hunt-lead.sh gap-analysis --attack-layer endpoint
./scripts/hunt-lead.sh runbook --threat "BlackCat Ransomware"
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `hunt-lead.sh` | Generates senior L3 hunt plans, malware triage guides, mentoring notes, gap analyses, and threat runbooks | [scripts/hunt-lead.sh](./scripts/hunt-lead.sh) |

### Supported Commands (`hunt-lead.sh`)

```bash
# Draft an enterprise threat-hunting plan mapped to ATT&CK
./scripts/hunt-lead.sh hunt --technique T1055 --scope enterprise

# Perform quick static triage checks prior to sandbox submission
./scripts/hunt-lead.sh malware-triage --file suspicious.exe

# Generate structured coaching notes for L1/L2 analysts
./scripts/hunt-lead.sh mentor --topic "c2_investigation"

# Analyze visibility & detection coverage gaps across an ATT&CK layer
./scripts/hunt-lead.sh gap-analysis --attack-layer endpoint

# Author a new incident runbook for an emerging threat
./scripts/hunt-lead.sh runbook --threat "BlackCat Ransomware"
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-soc-l3-hunt/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-soc-l3-hunt/`
- **Claude Code:** `.claude/skills/blue-team-soc-l3-hunt/`

## Common Mistakes

- **Ending successful hunts without creating permanent detections:** Every validated L3 finding should transition to `blue-team-detection-engineer` as a tested rule or baseline update.
- **Confusing alert triage with hypothesis-driven hunting:** Hunts test behavioral hypotheses across raw telemetry where no SIEM alert fired yet.
- **Tribal knowledge silos:** Document novel TTPs immediately via `runbook` and `mentor` notes so L1/L2 teams recognize the pattern on sight.
