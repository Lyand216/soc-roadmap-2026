---
name: blue-team-vuln-management
description: >-
  Guides vulnerability management workflows including risk-based CVE
  prioritization (CVSS, EPSS, CISA KEV), remediation tracking, exposure risk
  scoring, SLA breach monitoring, and monthly executive reports. Use when
  triaging scanner exports or prioritizing patch cycles with SOC context.
---

# Vulnerability Management

## Overview

Provides structured frameworks for risk-based vulnerability prioritization beyond raw CVSS scores—incorporating EPSS exploitation probability, CISA KEV status, SLA monitoring, remediation tracking, and monthly reporting.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and standard POSIX tools.

## Quick Start

```bash
chmod +x ./scripts/vulnmgmt.sh
./scripts/vulnmgmt.sh prioritize --input scan.csv --method epss
./scripts/vulnmgmt.sh risk-score --cve CVE-2025-1234
./scripts/vulnmgmt.sh sla --check critical
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `vulnmgmt.sh` | Generates risk-prioritization matrices, remediation trackers, CVE risk scores, SLA checks, and vulnerability reports | [scripts/vulnmgmt.sh](./scripts/vulnmgmt.sh) |

### Supported Commands (`vulnmgmt.sh`)

```bash
# Prioritize scan findings using EPSS / KEV risk context
./scripts/vulnmgmt.sh prioritize --input scan.csv --method epss

# Track open vulnerabilities and approaching SLA breaches
./scripts/vulnmgmt.sh track --status open --sla-breach

# Calculate contextual risk score for a specific CVE
./scripts/vulnmgmt.sh risk-score --cve CVE-2025-1234

# Generate monthly vulnerability posture report
./scripts/vulnmgmt.sh report --period monthly

# Audit remediation SLA compliance by severity tier
./scripts/vulnmgmt.sh sla --check critical
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-vuln-management/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-vuln-management/`
- **Claude Code:** `.claude/skills/blue-team-vuln-management/`

## Common Mistakes

- **Prioritizing solely by CVSS base score:** Patching high-CVSS internal-only bugs ahead of actively exploited Internet-facing KEV/high-EPSS vulnerabilities leaves critical attack paths open.
- **Unmonitored compensating controls during patch delays:** When patching must wait for change windows, coordinate interim WAF/firewall/detection rules with SOC and track expiration dates.
- **Measuring scan counts instead of mean time to remediate (MTTR):** Unverified scanner exceptions or stale decommissioned assets skew compliance dashboards.
