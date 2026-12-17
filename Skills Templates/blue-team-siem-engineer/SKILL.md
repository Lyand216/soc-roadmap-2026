---
name: blue-team-siem-engineer
description: >-
  Assists SIEM engineering tasks including log parser creation, SPL/KQL dashboard
  templates, correlation rules, regex field extractors, ingestion health checks,
  and Sigma conversion workflows. Use when onboarding new log sources to Splunk,
  Microsoft Sentinel, or Wazuh.
---

# SIEM Engineer

## Overview

Provides SIEM engineering generators and templates for log parsing, field-extraction regexes, monitoring dashboards, multi-event correlation rules, ingestion health diagnostics, and Sigma-to-SIEM conversion references.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows). Sigma conversion workflows require `sigma` CLI (`pySigma`) installed separately.

## Quick Start

```bash
chmod +x ./scripts/siem-engineer.sh ./scripts/siem-tool.sh
./scripts/siem-engineer.sh parser --format json --source firewall
./scripts/siem-engineer.sh correlation --scenario brute-force
./scripts/siem-tool.sh parse --sample sample.log
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `siem-engineer.sh` | Core SIEM engineering templates: parsers, dashboards, correlations, health checks, and field regex helpers | [scripts/siem-engineer.sh](./scripts/siem-engineer.sh) |
| `siem-tool.sh` | Lightweight helper for log sample parsing, regex hints, dashboard presets, correlations, and Sigma CLI syntax | [scripts/siem-tool.sh](./scripts/siem-tool.sh) |

### Supported Commands

```bash
# Core SIEM Toolkit (siem-engineer.sh)
./scripts/siem-engineer.sh parser --format json --source firewall
./scripts/siem-engineer.sh dashboard --type security-overview
./scripts/siem-engineer.sh correlation --scenario brute-force
./scripts/siem-engineer.sh health-check --index windows-*
./scripts/siem-engineer.sh regex --sample "Mar 10 10:15:22 host sshd[1234]: Failed"

# SIEM Helper Toolkit (siem-tool.sh)
./scripts/siem-tool.sh parse --sample sample.log
./scripts/siem-tool.sh regex
./scripts/siem-tool.sh dashboard
./scripts/siem-tool.sh correlate "brute-force"
./scripts/siem-tool.sh sigma-convert
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-siem-engineer/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-siem-engineer/`
- **Claude Code:** `.claude/skills/blue-team-siem-engineer/`

## Common Mistakes

- **Ingesting raw noisy logs unparsed:** Boarding high-volume firewall or DNS streams without normalization breaks correlation rules and inflates ingest cost.
- **Ignoring ingestion lag or silent drops:** Running alerts without `health-check` telemetry misses silent agent disconnects and forwarder crashes.
- **Unbounded wildcard SPL/KQL queries:** Scanning all indexes (`index=*`) over wide time ranges slows dashboards and trips search concurrency limits.
