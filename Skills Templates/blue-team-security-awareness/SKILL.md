---
name: blue-team-security-awareness
description: >-
  Plans and measures security awareness programs including authorized phishing
  simulations, training metrics, user security tips, role-based training modules,
  and campaign outcome analysis. Use when building organizational human-risk
  reduction workflows or phishing metrics reports.
---

# Security Awareness

## Overview

Provides templates and workflows for running measurable human-risk security awareness programs: authorized phishing simulation planning, metric tracking, topical awareness tips, training outlines, and post-campaign analytics.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows). Conduct phishing simulations only under formal organizational authorization.

## Quick Start

```bash
chmod +x ./scripts/awareness.sh
./scripts/awareness.sh phishing --template credential-harvest --target marketing
./scripts/awareness.sh metrics --period quarterly
./scripts/awareness.sh tips --topic passwords --format email
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `awareness.sh` | Generates phishing simulation plans, KPI metrics, awareness tips, training modules, and campaign result analysis | [scripts/awareness.sh](./scripts/awareness.sh) |

### Supported Commands (`awareness.sh`)

```bash
# Plan an authorized phishing simulation campaign
./scripts/awareness.sh phishing --template credential-harvest --target marketing

# Generate quarterly training & click-rate metrics template
./scripts/awareness.sh metrics --period quarterly

# Draft targeted security tips (email / Slack format)
./scripts/awareness.sh tips --topic passwords --format email

# Outline role-based security training content
./scripts/awareness.sh training --module social-engineering

# Analyze simulation click vs report rates
./scripts/awareness.sh analyze --campaign CAMP-2027-001
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-security-awareness/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-security-awareness/`
- **Claude Code:** `.claude/skills/blue-team-security-awareness/`

## Common Mistakes

- **Measuring click rates without report rates:** Encouraging employees to report suspicious emails rapidly improves SOC visibility and matters more than zero clicks.
- **Punitive phishing training:** Shaming users after simulated clicks discourages reporting real phishing incidents to the SOC.
- **Unplanned allowlisting:** Forgetting to coordinate simulation domains with SOC/email teams triggers false incident escalations.
