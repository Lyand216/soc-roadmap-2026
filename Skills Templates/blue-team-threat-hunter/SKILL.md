---
name: blue-team-threat-hunter
description: >-
  Generates structured threat hunting hypotheses mapped to MITRE ATT&CK, SIEM
  hunt queries for Splunk, Sentinel, and Elasticsearch, full hunt playbooks,
  finding reports, and coverage improvements. Use when designing hypothesis-driven
  proactive hunts across endpoint and network logs.
---

# Threat Hunter

## Overview

Supports proactive, hypothesis-driven threat hunting across Splunk SPL, Microsoft Sentinel KQL, and Elasticsearch: generating ATT&CK-backed hypotheses, starter hunt queries, playbook checklists, markdown hunt logs/reports, and coverage gap recommendations.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and standard POSIX tools.

## Quick Start

```bash
chmod +x ./scripts/hunt-gen.sh
./scripts/hunt-gen.sh hypothesis --mitre T1059
./scripts/hunt-gen.sh query --platform sentinel "Detect encoded PowerShell"
./scripts/hunt-gen.sh playbook "LSASS Credential Access Hunt"
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `hunt-gen.sh` | Generates threat hunt hypotheses, Splunk/Sentinel/Elastic queries, playbooks, hunt docs, and coverage improvements | [scripts/hunt-gen.sh](./scripts/hunt-gen.sh) |

### Supported Commands (`hunt-gen.sh`)

```bash
# Generate MITRE ATT&CK / threat-driven hunt hypotheses
./scripts/hunt-gen.sh hypothesis --mitre T1059

# Output SIEM hunt query templates (splunk, sentinel, or elastic)
./scripts/hunt-gen.sh query --platform splunk "Detect beaconing"
./scripts/hunt-gen.sh query --platform sentinel "Detect LSASS access"

# Scaffold a full threat-hunt playbook
./scripts/hunt-gen.sh playbook "Ransomware precursor hunt"

# Document hunt lifecycle (new log, finding, or summary report)
./scripts/hunt-gen.sh doc new "Q1-2027-Kerberoasting"
./scripts/hunt-gen.sh doc finding "Suspicious-SPN-Request"
./scripts/hunt-gen.sh doc report "Q1-2027-Summary"

# Review coverage gap workflow & priority technique hunts
./scripts/hunt-gen.sh coverage-gaps
./scripts/hunt-gen.sh coverage-improve
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-threat-hunter/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-threat-hunter/`
- **Claude Code:** `.claude/skills/blue-team-threat-hunter/`

## Common Mistakes

- **Hunting for high-noise indicators without baseline filtering:** Searching every `powershell.exe` or outbound HTTPS connection without excluding signed admin tools drowns true anomalies.
- **Unscoped time windows:** Running heavy stack-counting queries over 90+ days of high-volume DNS/proxy telemetry times out SIEM search heads—start with 24h–7d slices.
- **Leaving "null results" undocumented:** Recording what data sources were checked even when no adversary activity is found proves coverage and uncovers telemetry blind spots.
