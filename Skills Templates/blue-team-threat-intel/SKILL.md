---
name: blue-team-threat-intel
description: >-
  Supports tactical and operational Cyber Threat Intelligence workflows including
  IOC enrichment workflows, behavior-to-ATT&CK TTP mapping, threat report
  summarization, actor briefs, regex IOC extraction, and detection recommendations.
  Use when triaging threat advisories or enriching observables.
---

# Threat Intelligence Analyst

## Overview

Provides tactical CTI workflows for IOC enrichment planning, behavioral TTP mapping to MITRE ATT&CK, document IOC extraction (IPs, domains, URLs, MD5/SHA256 hashes), threat actor briefings, and ATT&CK detection recommendations.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and standard POSIX tools (`grep`, `sort`). Scripts generate workflows, local regex extractions, and OSINT templates—always verify live threat feeds separately.

## Quick Start

```bash
chmod +x ./scripts/threatintel.sh ./scripts/ti-tool.sh
./scripts/threatintel.sh ttp-map --behavior "process_injection"
./scripts/threatintel.sh brief --actor APT29
./scripts/ti-tool.sh extract --input advisory.txt
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `threatintel.sh` | Core tactical CTI workflows: IOC enrichment templates, TTP mapping, report summaries, actor briefs, and feed queries | [scripts/threatintel.sh](./scripts/threatintel.sh) |
| `ti-tool.sh` | Helper CLI for quick IOC enrichment guidance, ATT&CK mapping, `mitre-detect` tips, and regex IOC extraction from text | [scripts/ti-tool.sh](./scripts/ti-tool.sh) |

### Supported Commands

```bash
# Core Threat Intelligence Toolkit (threatintel.sh)
./scripts/threatintel.sh enrich --ioc 198.51.100.10 --type ip
./scripts/threatintel.sh ttp-map --behavior "process_injection"
./scripts/threatintel.sh summarize --report apt_report.pdf
./scripts/threatintel.sh brief --actor APT29
./scripts/threatintel.sh feeds --query "ransomware" --days 7

# TI Helper Toolkit (ti-tool.sh)
./scripts/ti-tool.sh enrich 198.51.100.10
./scripts/ti-tool.sh mitre-map "encoded powershell"
./scripts/ti-tool.sh mitre-detect T1059.001
./scripts/ti-tool.sh extract --input advisory.txt
./scripts/ti-tool.sh brief
./scripts/ti-tool.sh package
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-threat-intel/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-threat-intel/`
- **Claude Code:** `.claude/skills/blue-team-threat-intel/`

## Common Mistakes

- **Treating aged atomic IOCs as high-confidence detections:** Attacker VPS IPs and throwaway domains rotate within hours; pair IOC lookups with durable behavioral TTP detections (`mitre-detect`).
- **Auto-blocking unvetted threat-feed indicators:** Blindly blocking shared CDNs, security scanners, or DNS resolvers (e.g., `8.8.8.8`) parsed by regex `extract` breaks business traffic.
- **Accepting unverified APT attribution:** Focus SOC response on observed capabilities and infrastructure overlap rather than premature threat-group naming.
