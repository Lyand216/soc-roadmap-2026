---
name: blue-team-security-architect
description: >-
  Guides security architecture reviews, zero-trust reference designs, STRIDE/PASTA
  threat modeling, control mapping (NIST/CIS), and security requirements drafting.
  Use when reviewing cloud migrations, new applications, or network segmentation
  designs before production deployment.
---

# Security Architect

## Overview

Provides structured design review checklists, control-to-framework mappings, Zero Trust reference patterns, threat modeling templates, and non-functional security requirement specifications.

> **Runtime Note:** Companion scripts require Bash (Linux/macOS, WSL, or Git Bash on Windows) and standard POSIX tools.

## Quick Start

```bash
chmod +x ./scripts/secarch.sh
./scripts/secarch.sh review --type cloud-migration
./scripts/secarch.sh reference --architecture zero-trust
./scripts/secarch.sh threat-model --system web-application
```

## Utility Scripts

| Script | Purpose | Link |
|:-------|:--------|:-----|
| `secarch.sh` | Generates architecture reviews, NIST control mappings, reference architectures, threat models, and security requirements | [scripts/secarch.sh](./scripts/secarch.sh) |

### Supported Commands (`secarch.sh`)

```bash
# Generate security architecture review checklist
./scripts/secarch.sh review --type cloud-migration

# Map security requirements to NIST/compliance controls
./scripts/secarch.sh control-map --framework nist --requirement encryption

# Generate Zero Trust / segmented reference pattern
./scripts/secarch.sh reference --architecture zero-trust

# Build threat modeling worksheet for an application/system
./scripts/secarch.sh threat-model --system web-application

# Draft measurable security requirements for new builds
./scripts/secarch.sh requirements --project new-app
```

## Placement

`Skills Templates/` is a template library; agents do not auto-discover skills inside it until copied into a skill root:

- **Workspace (Antigravity / Codex):** `.agents/skills/blue-team-security-architect/`
- **Global (Antigravity):** `~/.gemini/config/skills/blue-team-security-architect/`
- **Claude Code:** `.claude/skills/blue-team-security-architect/`

## Common Mistakes

- **Perimeter-only segmentation:** Assuming internal VPC or corporate LAN traffic is trusted bypasses lateral-movement controls needed under Zero Trust.
- **Late-stage reviews:** Running `review` and `threat-model` right before go-live instead of design phase leads to expensive architectural rework or accepted risk waivers.
- **Missing telemetry requirements in specs:** Forgetting to require structured audit logging, SSO/MFA, and centralized forwarding in `requirements` leaves SOC blind on day one.
