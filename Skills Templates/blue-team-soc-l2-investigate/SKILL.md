---
name: blue-team-soc-l2-investigate
description: >-
  Guides SOC Level 2 deep investigations including multi-source timeline building,
  cross-log correlation (proxy, DNS, firewall), lateral movement checks, evidence
  packaging, and batch IOC enrichment. Use when escalating alerts from L1 or scoping
  compromised hosts and accounts.
---

# SOC L2 Investigation

## Overview

Provides structured Tier 2 investigation workflows to trace attack chains end-to-end: timeline reconstruction, multi-source event correlation, lateral movement hunting, IOC file enrichment, and forensic evidence packaging.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and standard POSIX utilities.

## Quick Start

```bash
chmod +x ./scripts/investigate.sh
./scripts/investigate.sh timeline --ip 192.168.1.50 --hours 24
./scripts/investigate.sh correlate --indicator "evil.example" --sources "proxy,dns,fw"
./scripts/investigate.sh lateral --src-ip 10.0.0.50 --timeframe "24h"
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `investigate.sh` | Generates L2 timeline queries, multi-source correlation plans, evidence checklists, lateral checks, and batch enrichment | [scripts/investigate.sh](./scripts/investigate.sh) |

### Supported Commands (`investigate.sh`)

```bash
# Build scoped investigation timeline for a host/IP
./scripts/investigate.sh timeline --ip 192.168.1.50 --hours 24

# Correlate indicator sightings across multiple telemetry layers
./scripts/investigate.sh correlate --indicator "evil.example" --sources "proxy,dns,fw"

# Package case evidence structure
./scripts/investigate.sh evidence --case-id INC-2027-001 --output ./evidence/

# Inspect lateral movement telemetry pivots
./scripts/investigate.sh lateral --src-ip 10.0.0.50 --timeframe "24h"

# Generate enrichment plan for an IOC list
./scripts/investigate.sh enrich --ioc-file indicators.txt
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-soc-l2-investigate/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-soc-l2-investigate/`
- **Claude Code:** `.claude/skills/blue-team-soc-l2-investigate/`

## Common Mistakes

- **Stopping investigation at patient zero:** Always run `lateral` pivots to check RDP (Event 4624 Type 10), SMB/admin shares (5140), and scheduled tasks across neighboring systems.
- **Timezone mismatches across log sources:** Convert local endpoint logs and firewall/proxy logs to UTC before building `timeline` sequences.
- **Unstructured handoff notes:** Preserve query strings, UTC timestamps, and file hashes inside `evidence` directories when escalating to Incident Response.
