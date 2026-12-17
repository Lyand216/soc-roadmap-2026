---
name: blue-team-dfir-analyst
description: >-
  Guides Digital Forensics and Incident Response (DFIR) workflows including
  super-timeline generation, Windows/Linux artifact parsing, Volatility memory
  analysis, IOC evidence searching, and formal forensic reporting. Use when
  reconstructing host compromises or documenting forensic chain of custody.
---

# DFIR Analyst

## Overview

Provides structured digital forensics guidance, artifact reference paths, Volatility/log2timeline command workflows, IOC searching helpers, and forensic report templates for deep endpoint and memory investigations.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows). External forensic tools referenced in generated workflows (e.g., `log2timeline`, Volatility, EvtxECmd, Chainsaw) are installed separately per lab environment.

## Quick Start

```bash
chmod +x ./scripts/dfir.sh ./scripts/dfir-tool.sh
./scripts/dfir.sh locations --os windows --artifact prefetch
./scripts/dfir.sh memory --image memory.raw --profile Win10x64
./scripts/dfir-tool.sh report template
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `dfir.sh` | Core DFIR workflows: timeline commands, artifact parsing, memory forensics, OS artifact paths, and case reports | [scripts/dfir.sh](./scripts/dfir.sh) |
| `dfir-tool.sh` | Practical helper CLI for timeline creation, artifact parsing (`evtx`), IOC searching, correlation notes, and report scaffolds | [scripts/dfir-tool.sh](./scripts/dfir-tool.sh) |

### Supported Commands

```bash
# Core DFIR Toolkit (dfir.sh)
./scripts/dfir.sh timeline --evidence /case/disk.E01 --output timeline.csv
./scripts/dfir.sh artifacts --type browser --evidence /case/
./scripts/dfir.sh report --case CASE-2027-001
./scripts/dfir.sh memory --image memory.raw --profile Win10x64
./scripts/dfir.sh locations --os windows --artifact prefetch

# DFIR Helper Toolkit (dfir-tool.sh)
./scripts/dfir-tool.sh timeline create --evtx logs/ --output timeline.csv
./scripts/dfir-tool.sh parse --type evtx --input Security.evtx
./scripts/dfir-tool.sh search --iocs iocs.txt --evidence ./case/
./scripts/dfir-tool.sh correlate
./scripts/dfir-tool.sh report template
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-dfir-analyst/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-dfir-analyst/`
- **Claude Code:** `.claude/skills/blue-team-dfir-analyst/`

## Common Mistakes

- **Analyzing live disks directly:** Parsing evidence directly on the live/original image without working from a verified forensic copy or hashing first breaks chain of custody.
- **Clock skew blind spots:** Failing to normalize timestamps to UTC when correlating EVTX, browser history, and proxy logs distorts execution order.
- **Ignoring volatile memory before shutdown:** Rebooting a suspect endpoint destroys unbacked injected processes and active network sockets needed for `memory` analysis.
