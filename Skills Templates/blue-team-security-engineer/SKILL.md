---
name: blue-team-security-engineer
description: >-
  Guides security engineering operations including security tool deployment
  verification, CIS/firewall configuration validation, OS hardening scripts,
  asset coverage audits, and change-request documentation. Use when hardening
  servers, validating EDR/SIEM agent coverage, or preparing firewall changes.
---

# Security Engineer

## Overview

Provides structured verification checklists, OS hardening scaffolds, CIS configuration validation references, agent coverage audits, and production change-request templates for defensive security engineering.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and standard POSIX tools. Test generated hardening scripts in a non-production lab before applying to servers.

## Quick Start

```bash
chmod +x ./scripts/seceng.sh
./scripts/seceng.sh deployment-check --tool crowdstrike
./scripts/seceng.sh harden --os windows-server-2022 --baseline cis-l1
./scripts/seceng.sh coverage-audit --scope servers
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `seceng.sh` | Generates deployment checks, configuration validations, CIS hardening steps, coverage audits, and change requests | [scripts/seceng.sh](./scripts/seceng.sh) |

### Supported Commands (`seceng.sh`)

```bash
# Check security agent / tool deployment status checklist
./scripts/seceng.sh deployment-check --tool crowdstrike

# Validate configuration against CIS or vendor baseline
./scripts/seceng.sh config-validate --type firewall --baseline cis

# Generate OS hardening script templates
./scripts/seceng.sh harden --os windows-server-2022 --baseline cis-l1

# Audit security tool telemetry coverage across assets
./scripts/seceng.sh coverage-audit --scope servers

# Draft structured change-request documentation
./scripts/seceng.sh change-request --change "Deploy SIEM agent to DMZ"
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-security-engineer/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-security-engineer/`
- **Claude Code:** `.claude/skills/blue-team-security-engineer/`

## Common Mistakes

- **Deploying hardening baselines directly to production:** Applying CIS Level 1/2 GPOs without testing service dependencies first can break legacy authentication or monitoring agents.
- **Unmonitored agent drift:** Assuming "installed" equals "healthy"—always verify heartbeat, sensor policy version, and log shipping during `coverage-audit`.
- **Skipping rollback steps in change requests:** Never schedule firewall or EDR blocking changes without a tested rollback plan in `change-request`.
