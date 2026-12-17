# 🛡️ Blue Team Agent Skills Library (`Skills Templates`)

A collection of **20 standardized AI Agent Skills** (`blue-team-*`) containing role playbooks and **26 Bash CLI utility scripts** mapped across SOC L1–L3, Incident Response, DFIR, Threat Hunting, Detection Engineering, SIEM/SOAR, Threat Intelligence, Vulnerability Management, Security Engineering, Architecture, GRC, and Security Awareness.

> **Important:** `Skills Templates/` is an **in-repo template library**. AI coding agents (Antigravity, Codex, Claude Code) do **not** auto-load skills from `Skills Templates/` until you copy the desired skill folders into an active skills directory (see [Installation & Placement](#-installation--placement)).

---

## 📋 All 20 Skills Index

### 🔍 Core SOC Operations & Leadership
| Skill Folder | Role & Focus | Scripts | Link |
|:-------------|:-------------|:--------|:-----|
| `blue-team-soc-l1-triage` | L1 alert triage, stdin IOC extraction, classification, local FP DB (`fp-check`, `fp-add`) | `soc-triage.sh` | [SKILL.md](./blue-team-soc-l1-triage/SKILL.md) |
| `blue-team-soc-l2-investigate` | L2 scoped timelines, multi-source correlation, lateral movement checks, evidence packaging | `investigate.sh` | [SKILL.md](./blue-team-soc-l2-investigate/SKILL.md) |
| `blue-team-soc-l3-hunt` | Senior L3 threat hunt plans, pre-sandbox triage, analyst coaching, novel threat runbooks | `hunt-lead.sh` | [SKILL.md](./blue-team-soc-l3-hunt/SKILL.md) |
| `blue-team-soc-manager` | SOC metrics, 24/7 shift rosters, alert capacity vs SLA calculations, KPIs, executive briefs | `soc-manager.sh` | [SKILL.md](./blue-team-soc-manager/SKILL.md) |

### 🚨 Incident Response, Forensics & Malware
| Skill Folder | Role & Focus | Scripts | Link |
|:-------------|:-------------|:--------|:-----|
| `blue-team-incident-responder` | Playbook checklists, Windows/Linux containment, evidence collection, IR comms & reports | `ir.sh`, `ir-assist.sh` | [SKILL.md](./blue-team-incident-responder/SKILL.md) |
| `blue-team-dfir-analyst` | Super-timelines, EVTX/Registry/Prefetch parsing, Volatility memory forensics, IOC searches | `dfir.sh`, `dfir-tool.sh` | [SKILL.md](./blue-team-dfir-analyst/SKILL.md) |
| `blue-team-malware-analyst` | Safe static triage, FLARE-VM setup, string & IOC extraction, YARA rule scaffolding | `malware.sh`, `malware-tool.sh` | [SKILL.md](./blue-team-malware-analyst/SKILL.md) |

### 🎯 Detection, Threat Hunting & Purple Team
| Skill Folder | Role & Focus | Scripts | Link |
|:-------------|:-------------|:--------|:-----|
| `blue-team-detection-engineer` | Sigma/YARA rule generation, Splunk/Sentinel/Elastic conversion, MITRE coverage checks | `detect-gen.sh` | [SKILL.md](./blue-team-detection-engineer/SKILL.md) |
| `blue-team-threat-hunter` | ATT&CK hypotheses, SPL/KQL/Elastic hunt queries, hunt playbooks, markdown findings | `hunt-gen.sh` | [SKILL.md](./blue-team-threat-hunter/SKILL.md) |
| `blue-team-purple-team` | Adversary emulation planning, rule validation, attack-chain gap analysis, actor test cases | `purple.sh` | [SKILL.md](./blue-team-purple-team/SKILL.md) |

### 🛰️ Threat Intelligence
| Skill Folder | Role & Focus | Scripts | Link |
|:-------------|:-------------|:--------|:-----|
| `blue-team-threat-intel` | IOC enrichment pivots, TTP mapping, document IOC extraction, threat briefs & ATT&CK detection tips | `threatintel.sh`, `ti-tool.sh` | [SKILL.md](./blue-team-threat-intel/SKILL.md) |
| `blue-team-cti-manager` | CTI metrics, PIR lifecycle management, ISAC reporting, source quality evaluations | `cti-manager.sh` | [SKILL.md](./blue-team-cti-manager/SKILL.md) |

### ⚙️ SIEM, SOAR, Automation & Engineering
| Skill Folder | Role & Focus | Scripts | Link |
|:-------------|:-------------|:--------|:-----|
| `blue-team-siem-engineer` | Log parsers, regex field extractors, correlation rules, ingestion health checks, dashboards | `siem-engineer.sh`, `siem-tool.sh` | [SKILL.md](./blue-team-siem-engineer/SKILL.md) |
| `blue-team-soar-engineer` | Playbook scaffolds, Python API connectors, enrichment workflows, containment actions | `soar-engineer.sh`, `soar-tool.sh` | [SKILL.md](./blue-team-soar-engineer/SKILL.md) |
| `blue-team-security-automation` | Automation script templates, SIEM-to-ticket integrations, schedulers, API wrappers | `secauto.sh` | [SKILL.md](./blue-team-security-automation/SKILL.md) |
| `blue-team-security-engineer` | Tool deployment checks, CIS/firewall validation, OS hardening, asset coverage audits, change requests | `seceng.sh` | [SKILL.md](./blue-team-security-engineer/SKILL.md) |

### 🏛️ Architecture, Vulnerability Management, GRC & Awareness
| Skill Folder | Role & Focus | Scripts | Link |
|:-------------|:-------------|:--------|:-----|
| `blue-team-security-architect` | Architecture reviews, Zero Trust reference designs, threat modeling, NIST control mapping | `secarch.sh` | [SKILL.md](./blue-team-security-architect/SKILL.md) |
| `blue-team-vuln-management` | Risk-based CVE prioritization (EPSS/KEV), SLA breach tracking, risk scoring, monthly reports | `vulnmgmt.sh` | [SKILL.md](./blue-team-vuln-management/SKILL.md) |
| `blue-team-grc-analyst` | PCI-DSS/SOC 2 compliance checks, Type II audit prep, policy templates, risk registers | `grc.sh` | [SKILL.md](./blue-team-grc-analyst/SKILL.md) |
| `blue-team-security-awareness` | Authorized phishing simulation plans, training metrics, role tips, campaign analysis | `awareness.sh` | [SKILL.md](./blue-team-security-awareness/SKILL.md) |

---

## 📦 Installation & Placement

Copy individual skills (or the full set) into the skill discovery path used by your AI coding assistant:

| Platform / Agent | Workspace Path | User Global Path |
|:-----------------|:---------------|:-----------------|
| **Antigravity / Codex** | `.agents/skills/<skill-name>/` | `~/.gemini/config/skills/<skill-name>/` |
| **Claude Code** | `.claude/skills/<skill-name>/` | `~/.claude/skills/<skill-name>/` |

Example (install SOC L1 Triage + Detection Engineer into your workspace using PowerShell or Bash):

```bash
mkdir -p .agents/skills
cp -r "Skills Templates/blue-team-soc-l1-triage" .agents/skills/
cp -r "Skills Templates/blue-team-detection-engineer" .agents/skills/
```

---

## 💻 Runtime Prerequisites

- **Shell:** Linux/macOS Bash, Windows **WSL**, or **Git Bash** (`*.sh` scripts use LF line endings and `#!/bin/bash`).
- **Common CLI Utilities:** `jq` (required for `soc-triage.sh fp-check` / `fp-add`), `grep`, `awk`, `strings`.
- **Optional Security CLIs:** `sigma` (`pySigma` + Splunk/Sentinel/Elastic backends) for live Sigma conversion, `yara` for strict YARA syntax compilation.

---

Back to [Main Repository README](../README.md) · [2027 Job-Ready Roadmap](../2027-Job-Ready-Roadmap.md) · [Integration Guide](../INTEGRATION-GUIDE.md)
