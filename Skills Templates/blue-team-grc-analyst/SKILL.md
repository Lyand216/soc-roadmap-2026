---
name: blue-team-grc-analyst
description: >-
  Supports Governance, Risk, and Compliance (GRC) operations including framework
  compliance checks (PCI-DSS, SOC 2, ISO 27001, NIST), audit preparation checklists,
  policy templates, risk registers, and control assessments. Use when preparing
  security audits or mapping technical SOC controls to compliance frameworks.
---

# GRC Analyst

## Overview

Provides Governance, Risk, and Compliance checklists, policy scaffolds, risk-register templates, and control-assessment structures aligned with common industry frameworks (SOC 2, PCI-DSS, NIST, ISO 27001).

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and standard POSIX utilities.

## Quick Start

```bash
chmod +x ./scripts/grc.sh
./scripts/grc.sh compliance --framework pci-dss
./scripts/grc.sh audit-prep --framework soc2 --type-ii
./scripts/grc.sh control --id AC-2 --assess
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `grc.sh` | Generates compliance checklists, audit-prep packets, policy templates, risk registers, and control assessments | [scripts/grc.sh](./scripts/grc.sh) |

### Supported Commands (`grc.sh`)

```bash
# Check compliance posture against a framework
./scripts/grc.sh compliance --framework pci-dss

# Prepare evidence checklists for an upcoming audit
./scripts/grc.sh audit-prep --framework soc2 --type-ii

# Generate baseline security policy templates
./scripts/grc.sh policy --type acceptable-use

# Review and update the organizational risk register
./scripts/grc.sh risk-register --action review

# Run control effectiveness assessment
./scripts/grc.sh control --id AC-2 --assess
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-grc-analyst/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-grc-analyst/`
- **Claude Code:** `.claude/skills/blue-team-grc-analyst/`

## Common Mistakes

- **Treating compliance as point-in-time:** Collecting screenshots once before an audit without continuous control monitoring fails Type II evidence windows.
- **Undocumented risk exceptions:** Allowing temporary waivers without an expiration date, owner, and compensating control turns exceptions into permanent exposure.
- **Policy-reality drift:** Publishing policy templates without verifying they match actual IAM, logging, and endpoint enforcement configurations.
