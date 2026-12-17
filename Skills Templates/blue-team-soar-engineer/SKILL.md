---
name: blue-team-soar-engineer
description: >-
  Builds SOAR playbooks, Python/REST API integration connectors, automated
  triage workflows, connector documentation, and containment action scripts.
  Use when designing n8n, Shuffle, XSOAR, or custom SOAR alert enrichment pipelines.
---

# SOAR Engineer

## Overview

Provides SOAR playbook design patterns, API integration skeletons (Python / XSOAR-style wrappers), automated enrichment workflows, connector docs, and defensive action templates.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows). Generated Python integration scaffolds require Python 3 when executed against real SOAR APIs.

## Quick Start

```bash
chmod +x ./scripts/soar-engineer.sh ./scripts/soar-tool.sh
./scripts/soar-engineer.sh playbook --trigger phishing-alert
./scripts/soar-engineer.sh integration --platform virustotal
./scripts/soar-tool.sh playbook template phishing-triage
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `soar-engineer.sh` | Core SOAR toolkit: playbook templates, API integrations, workflows, connector docs, and action scripts | [scripts/soar-engineer.sh](./scripts/soar-engineer.sh) |
| `soar-tool.sh` | Rapid helper for playbook templates, integration scaffolds, and quick `curl` API test snippets | [scripts/soar-tool.sh](./scripts/soar-tool.sh) |

### Supported Commands

```bash
# Core SOAR Toolkit (soar-engineer.sh)
./scripts/soar-engineer.sh playbook --trigger phishing-alert
./scripts/soar-engineer.sh integration --platform virustotal
./scripts/soar-engineer.sh workflow --type triage-enrichment
./scripts/soar-engineer.sh connector-doc --system crowdstrike
./scripts/soar-engineer.sh action --type block-ip

# SOAR Helper Toolkit (soar-tool.sh)
./scripts/soar-tool.sh playbook create
./scripts/soar-tool.sh playbook template phishing-triage
./scripts/soar-tool.sh integration
./scripts/soar-tool.sh api-test
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-soar-engineer/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-soar-engineer/`
- **Claude Code:** `.claude/skills/blue-team-soar-engineer/`

## Common Mistakes

- **Auto-remediating without human-in-the-loop:** Allowing SOAR playbooks to isolate servers or revoke admin accounts without analyst approval risks high-impact outages on false positives.
- **No error handling or retry logic on webhook steps:** Unhandled HTTP 429/502 responses silently drop enrichments mid-playbook.
- **Private IPs sent to public threat feeds:** Always filter RFC 1918 and internal domains before calling external enrichment connectors.
