---
name: blue-team-detection-engineer
description: >-
  Builds, converts, and validates Sigma and YARA detection rules mapped to MITRE
  ATT&CK techniques for Splunk, Microsoft Sentinel, and Elasticsearch. Use when
  authoring SIEM detections, converting Sigma rules to target queries, checking
  technique telemetry coverage, or scaffolding YARA signatures.
---

# Detection Engineer

## Overview

Provides standardized workflows and CLI generators for detection-as-code engineering: Sigma rule creation, cross-SIEM rule conversion, YARA rule scaffolding and syntax checks, MITRE ATT&CK technique templates, and telemetry coverage checklists.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows). Optional external tools for full conversion and validation: `sigma` CLI (`pip install pySigma pySigma-backend-splunk pySigma-backend-microsoft365defender`) and `yara`.

## Quick Start

```bash
chmod +x ./scripts/detect-gen.sh
./scripts/detect-gen.sh sigma "Detect encoded PowerShell execution"
./scripts/detect-gen.sh from-mitre T1059.001
./scripts/detect-gen.sh coverage T1003.001
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `detect-gen.sh` | Generates Sigma/YARA rules, converts Sigma to Splunk/Sentinel/Elastic, maps ATT&CK coverage, and validates structures | [scripts/detect-gen.sh](./scripts/detect-gen.sh) |

### Supported Commands (`detect-gen.sh`)

```bash
# Generate a Sigma YAML rule skeleton
./scripts/detect-gen.sh sigma "Detect encoded PowerShell commands"

# Convert Sigma rule (requires sigma CLI + backend plugins)
./scripts/detect-gen.sh convert sigma-to-splunk my-rule.yml
./scripts/detect-gen.sh convert sigma-to-sentinel my-rule.yml
./scripts/detect-gen.sh convert sigma-to-elastic my-rule.yml

# Generate and validate YARA rules
./scripts/detect-gen.sh yara --strings "mimikatz,sekurlsa"
./scripts/detect-gen.sh yara-validate my-rule.yar

# Generate starters from MITRE ATT&CK TID or tactic template
./scripts/detect-gen.sh from-mitre T1059.001
./scripts/detect-gen.sh template credential-access

# Show required telemetry checklist and verify rule/log inputs
./scripts/detect-gen.sh coverage T1059.001
./scripts/detect-gen.sh test my-rule.yml --logs sample.json
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-detection-engineer/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-detection-engineer/`
- **Claude Code:** `.claude/skills/blue-team-detection-engineer/`

## Common Mistakes

- **Deploying rules without telemetry checks:** Writing `EventID 4688` or Sysmon detections before confirming command-line logging is enabled produces silent blind spots—run `coverage <TID>` first.
- **Skipping false-positive baselines:** Pushing experimental Sigma rules directly to high-severity alerting without benign admin exclusions floods L1 queues.
- **Unquoted `$` or missing `sigma` backends:** Running `convert` without `pySigma` and the target backend installed (`pySigma-backend-splunk`, etc.) fails conversion.
