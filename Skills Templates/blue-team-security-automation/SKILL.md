---
name: blue-team-security-automation
description: >-
  Scaffolds Python/Bash SOC automation scripts, SIEM-to-ticketing integration
  patterns, scheduled IOC scanners, API client wrappers, and pipeline health
  monitors. Use when eliminating repetitive manual SOC tasks outside full SOAR
  platforms.
---

# Security Automation

## Overview

Provides starter automation templates, integration architectures, scheduler configs, API wrapper scaffolds, and ingestion-health monitoring scripts for security operations engineering.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows). Generated automation scaffolds may require Python 3, `requests`, or `jq` when implemented.

## Quick Start

```bash
chmod +x ./scripts/secauto.sh
./scripts/secauto.sh template --type ioc-scanner
./scripts/secauto.sh integration --source siem --dest ticketing
./scripts/secauto.sh api-wrapper --service virustotal
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `secauto.sh` | Generates automation script templates, SIEM/ticket integration patterns, cron/systemd schedulers, API wrappers, and monitors | [scripts/secauto.sh](./scripts/secauto.sh) |

### Supported Commands (`secauto.sh`)

```bash
# Scaffold an automation script (e.g., IOC scanner)
./scripts/secauto.sh template --type ioc-scanner

# Generate integration design between two security tools
./scripts/secauto.sh integration --source siem --dest ticketing

# Generate cron / timer scheduler configuration
./scripts/secauto.sh scheduler --task daily-ioc-check

# Scaffold a rate-limited REST API wrapper template
./scripts/secauto.sh api-wrapper --service virustotal

# Generate log-ingestion or service health monitor
./scripts/secauto.sh monitor --type log-ingestion
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-security-automation/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-security-automation/`
- **Claude Code:** `.claude/skills/blue-team-security-automation/`

## Common Mistakes

- **Hardcoding API keys inside scripts:** Always read credentials from environment variables or a secret manager rather than committing tokens into scripts.
- **No rate-limiting or backoff:** Polling threat-intel APIs (VirusTotal, AbuseIPDB) in unthrottled loops quickly exhausts quotas and breaks enrichment pipelines.
- **Automating destructive containment with zero guardrails:** Never allow automated scripts to isolate critical hosts or disable privileged accounts without explicit allowlists and human approval gates.
