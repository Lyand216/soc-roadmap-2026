---
name: blue-team-soc-l1-triage
description: >-
  Guides SOC Level 1 alert triage including IOC extraction from alert logs,
  quick reputation pivot commands, alert severity classification (True/False
  Positive), and local false-positive pattern management. Use during initial L1
  alert review, phishing triage, or escalation decisions.
---

# SOC L1 Alert Triage

## Overview

Assists Tier 1 SOC analysts with fast initial alert triage: extracting IPs, domains, and hashes from raw alerts via stdin, generating IOC pivot lookups, evaluating alert severity/classification, and managing a local JSON false-positive allowlist (`~/.soc-triage/fp-patterns.json`).

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and `jq` (used by `fp-check` and `fp-add`).

## Quick Start

```bash
chmod +x ./scripts/soc-triage.sh
echo "Alert: src_ip=198.51.100.25 domain=bad-example.com" | ./scripts/soc-triage.sh analyze
./scripts/soc-triage.sh lookup --ip 198.51.100.25
./scripts/soc-triage.sh classify --alert-type brute-force --severity high
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `soc-triage.sh` | Extracts IOCs from stdin alerts, provides lookup pivots, classifies alerts, and manages the local false-positive database | [scripts/soc-triage.sh](./scripts/soc-triage.sh) |

### Supported Commands (`soc-triage.sh`)

```bash
# Parse IOCs (IPs, domains, MD5/SHA1/SHA256) from stdin alerts
cat alert.json | ./scripts/soc-triage.sh analyze

# Print OSINT pivot URLs and CLI checks for an indicator
./scripts/soc-triage.sh lookup --ip 198.51.100.25

# Get classification and escalation guidance
./scripts/soc-triage.sh classify --alert-type brute-force --severity high

# Check and manage local false-positive pattern database (~/.soc-triage/fp-patterns.json)
./scripts/soc-triage.sh fp-check "ExpectedBackupScanner"
./scripts/soc-triage.sh fp-add --name "ExpectedBackupScanner" --type benign --note "Weekly IT backup"

# View external API key setup guidance (requires VT/AbuseIPDB keys if automated)
./scripts/soc-triage.sh enrich
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-soc-l1-triage/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-soc-l1-triage/`
- **Claude Code:** `.claude/skills/blue-team-soc-l1-triage/`

## Common Mistakes

- **Auto-closing repeated alerts as false positives without context:** Always verify user, parent process, and destination before registering a pattern via `fp-add`.
- **Escalating without enriched context:** Include extracted IOCs, hostname, timestamp (UTC), and classification rationale when handing off to L2.
- **Missing `jq` dependency:** `fp-check` and `fp-add` require `jq` installed in your Bash/WSL environment to query and update `~/.soc-triage/fp-patterns.json`.
