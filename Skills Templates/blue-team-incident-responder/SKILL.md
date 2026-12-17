---
name: blue-team-incident-responder
description: >-
  Guides end-to-end Incident Response (IR) execution including scenario checklists
  (ransomware, phishing, malware, data breach), endpoint containment commands,
  volatile evidence collection, post-incident reporting, and stakeholder comms.
  Use during active incident containment, triage escalation, or IR playbook drills.
---

# Incident Responder

## Overview

Provides structured incident response playbooks, platform-specific containment and forensic collection commands, executive communication briefs, and NIST-aligned incident report templates for L2/IR responders.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows). Scripts print commands and checklists for analyst verification—always review containment actions before running them on live systems.

## Quick Start

```bash
chmod +x ./scripts/ir.sh ./scripts/ir-assist.sh
./scripts/ir.sh checklist --type ransomware
./scripts/ir.sh contain --action isolate-host --target server01
./scripts/ir-assist.sh collect --platform windows --output C:\Evidence
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `ir.sh` | Core IR toolkit for checklists, host containment scripts, collection steps, incident reports, and stakeholder comms | [scripts/ir.sh](./scripts/ir.sh) |
| `ir-assist.sh` | Fast tactical IR assistant for playbook checklists, Windows/Linux containment, evidence capture, and workflow prompts | [scripts/ir-assist.sh](./scripts/ir-assist.sh) |

### Supported Commands

```bash
# Core IR Toolkit (ir.sh)
./scripts/ir.sh checklist --type ransomware
./scripts/ir.sh contain --action isolate-host --target server01
./scripts/ir.sh collect --type memory --host 192.168.1.50
./scripts/ir.sh report --incident INC-2027-001
./scripts/ir.sh comms --type executive-brief --severity critical

# IR Assistant (ir-assist.sh)
./scripts/ir-assist.sh checklist ransomware
./scripts/ir-assist.sh contain --platform windows --action isolate-host
./scripts/ir-assist.sh collect --platform linux --output /tmp/evidence
./scripts/ir-assist.sh doc
./scripts/ir-assist.sh workflow --type phishing
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-incident-responder/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-incident-responder/`
- **Claude Code:** `.claude/skills/blue-team-incident-responder/`

## Common Mistakes

- **Eradicating before scoping:** Resetting passwords or reimaging one host before mapping lateral movement alerts the adversary to switch persistence channels.
- **Unverified containment impact:** Blocking shared NAT gateways, domain controllers, or critical infrastructure IPs without checking dependencies causes self-inflicted outages.
- **Missing chain-of-custody hashes:** Collecting logs or disk artifacts without computing SHA-256 hashes immediately undermines forensic integrity.
