# 🎯 SOC Analyst 2027 Integration Guide (India & Global)

---

## How Everything Fits Together

This repository combines three complementary layers into a single **2027 Job-Ready System**:

1. **The 2027 Master Curriculum ([`2027-Job-Ready-Roadmap.md`](2027-Job-Ready-Roadmap.md)):** 10 technical phases + Capstone (**600 hours**), India & Global market research, course-to-employer gap analysis, **10 core GitHub portfolio projects**, and **16 job-readiness competencies**.
2. **20 Step-by-Step Execution Templates ([`templates/`](templates/)):** Hands-on blueprints with daily commands, code, redacted evidence checklists, resume bullets, and STAR interview prep.
3. **20 Blue Team Agent Skills ([`Skills Templates/`](Skills%20Templates/README.md)):** Reusable AI agent playbooks (`SKILL.md` with YAML frontmatter) and **26 Bash CLI helper scripts** ready to copy into `.agents/skills/`, `~/.gemini/config/skills/`, or `.claude/skills/`.

---

## Master Mapping: 2027 Phases → Portfolio Projects → 20 Templates

| 2027 Phase | Hours | 2027 Core Portfolio Project | Mapped Repo Template(s) |
|---|---:|---|---|
| **Phase 1:** IT & Networking Foundations | 60h | **#2** Network traffic investigation | Home Lab (Wireshark/Nmap) · [P4](templates/Project-4-Template.md) (PCAP) |
| **Phase 2:** Cybersecurity & SOC Fundamentals | 35h | *(Core triage baseline)* | [P1: Local Home-Lab SOC Monitoring](templates/Project-1-Template.md) |
| **Phase 3:** Windows, Linux & Identity Security | 55h | **#3** Windows account compromise investigation | [P11: AD Attack & Defense Lab](templates/Project-11-Template.md) |
| **Phase 4:** SIEM & Log Analysis (SPL & KQL) | 80h | **#4** Splunk detection dashboard · **#1** Home lab | [P3: Local SIEM & EDR IR](templates/Project-3-Template.md) · [P20: Suricata + Wazuh](templates/Project-20-Template.md) · [Splunk 8-Dashboard Project](https://github.com/Ak-cybe/splunk-hands-on-project) |
| **Phase 5:** EDR & Network Security Monitoring | 55h | **#6** Endpoint malware alert investigation · **#2** Network traffic | [P4: Local Ransomware & DFIR](templates/Project-4-Template.md) · [P14: Malware RE](templates/Project-14-Template.md) · [P17: Automated Malware Analysis](templates/Project-17-Template.md) · [P19: Velociraptor DFIR](templates/Project-19-Template.md) · [P20: Suricata IDS](templates/Project-20-Template.md) |
| **Phase 6:** Threat Intelligence & Incident Response | 60h | **#5** Phishing email investigation | [P2: Local Phishing & BEC Forensics](templates/Project-2-Template.md) · [P8: Automated Threat Intel Platform](templates/Project-8-Template.md) |
| **Phase 7:** Cloud & Identity SOC Operations | 45h | **#7** Cloud identity incident investigation | [P12: Cloud Security Investigation (AWS/Azure)](templates/Project-12-Template.md) |
| **Phase 8:** Threat Hunting & Detection Engineering | 45h | **#8** Sigma detection rule repository · **#1** Home lab | [P5: Threat Hunting](templates/Project-5-Template.md) · [P6: Detection Engineering](templates/Project-6-Template.md) · [P13: Purple Team](templates/Project-13-Template.md) · [P19: Velociraptor Hunts](templates/Project-19-Template.md) |
| **Phase 9:** Python & SOC Automation | 45h | **#9** Python IOC enrichment and SOAR workflow | [P7: Automated Phishing Responder](templates/Project-7-Template.md) · [P18: Micro-SOAR Enrichment](templates/Project-18-Template.md) |
| **Phase 10:** AI-Powered SOC & AI Security | 55h | **#10** AI-powered SOC copilot | [P9: AI Threat Hunting](templates/Project-9-Template.md) · [P15: AI Firewall Audit](templates/Project-15-Template.md) · [P16: AI IR Pipeline](templates/Project-16-Template.md) |
| **Stage 11:** Capstone & Interview Prep | 65h | **10/10 Portfolio Complete** + Mock Interviews | [P10: Post-Quantum Crypto (Bonus)](templates/Project-10-Template.md) + Section 9 Readiness Checklist |

---

## 4 Strategic Learning Paths

### Path A: "L1 Job-Ready Core" (~14–16 weeks @ 20 hrs/wk)
- **Target Roles (India & Global):** SOC Analyst L1, Junior Cybersecurity Analyst, MDR Analyst, Security Monitoring Analyst
- **Phases & Templates:** Phases 1–6 + **P1, P2, P3** (+ core Windows/AD tasks from **P11**)
- **Portfolio Output:** 3–5 documented investigations (alert triage, phishing, Splunk/Sentinel queries, Windows Event ID timeline)
- **Readiness:** Start applying once you can independently investigate common L1 alerts.

### Path B: "Complete SOC Professional" (~20–24 weeks @ 20 hrs/wk)
- **Target Roles:** SOC Analyst L1.5 / L2, Junior Incident Response Analyst, Detection Analyst
- **Phases & Templates:** Phases 1–8 + **P1–P6, P11, P12, P19, P20**
- **Portfolio Output:** 7–8 projects including Cloud Identity (Entra ID / AWS CloudTrail), GitHub Sigma detection repository (10 documented rules), Velociraptor endpoint hunting, and Suricata IDS + Wazuh monitoring lab.

### Path C: "AI-Powered SOC Specialist" (~30 weeks / 600 hours @ 20 hrs/wk)
- **Target Roles:** AI-Powered SOC Analyst, AI Security Analyst, Security Automation Engineer, Detection Engineer
- **Phases & Templates:** All **10 Phases** + all **10 Portfolio Projects** (**P7, P8, P9, P16, P18, P19, P20**)
- **Portfolio Output:** Python IOC enrichment CLI, n8n/Shuffle SOAR workflows, RAG/MCP-aware AI SOC copilot with strict human-in-the-loop approval guardrails.

### Path D: "Elite Security Leader" (35–40 weeks)
- **Target Roles:** Senior SOC / Purple Team Lead, Security Engineer, Security Architect
- **Templates:** All **20 Templates** (adds **P10 PQC**, **P13 Purple Team APT Emulation**, **P14 Malware RE**, **P15 AI Firewall Audit**, **P17 Automated Sandbox Analysis**, **P19 Velociraptor DFIR**, **P20 Suricata + Wazuh**).

---

## Skill Progression Map (Phases 1 → 10)

```text
Phase 1 (60h): IT & Networking Foundations
  ↓ Wireshark, Nmap, TCP/IP, DNS, HTTP, Bash/PowerShell
Phase 2 (35h): Cybersecurity & SOC Fundamentals [P1]
  ↓ Alert triage, TP/FP, CVSS/EPSS, MITRE ATT&CK
Phase 3 (55h): Windows, Linux & Identity Security [P11]
  ↓ Event IDs (4624/4625/4688/4720/4740/4768/1102), Sysmon, AD, Entra ID
Phase 4 (80h): SIEM & Log Analysis [P3, P20 + Splunk 8-Dash]
  ↓ Splunk SPL, Microsoft Sentinel KQL, Wazuh home lab, correlation
Phase 5 (55h): EDR & Network Security Monitoring [P4, P14, P19, P20]
  ↓ Process trees, Suricata IDS, Zeek, Velociraptor endpoints, C2 & exfiltration
Phase 6 (60h): Threat Intel & Incident Response [P2, P8]
  ↓ SPF/DKIM/DMARC, BEC, Volatility, MISP, TheHive, NIST SP 800-61
Phase 7 (45h): Cloud & Identity SOC Operations [P12]
  ↓ Entra ID, M365, Sentinel, AWS IAM, CloudTrail, GuardDuty
Phase 8 (45h): Threat Hunting & Detection Engineering [P5, P6, P13, P19]
  ↓ Sigma rules, YARA, Atomic Red Team, ATT&CK Navigator, VQL Hunts
Phase 9 (45h): Python & SOC Automation [P7, P18]
  ↓ Regex, REST APIs, Python IOC enrichment, Shuffle/n8n SOAR
Phase 10 (55h): AI-Powered SOC & AI Security [P9, P15, P16, P17]
  ↓ SIEM + local LLM, MCP, n8n, Business Context Oracle, read-only & audit logs, observations vs. hypotheses vs. evidence
Stage 11 (65h): Enterprise SOC Capstone & Interview Prep
  ↓ Synthetic multi-source alert capstone + privacy/quality review + 10/10 Portfolio + 16/16 Competency Audit
```

> **Core rule:** We will not skip fundamentals to rush into AI. Automation and AI amplify analyst judgment — they do not replace understanding logs, packets, or identity mechanics.

---

## Blue Team Agent Skills Mapping ([`Skills Templates/`](Skills%20Templates/README.md))

| 2027 Roadmap Area | Companion Agent Skills to Copy into `.agents/skills/` |
|:------------------|:-------------------------------------------------------|
| **Phases 2 & 3 (Alert Triage & Host Telemetry)** | [`blue-team-soc-l1-triage`](Skills%20Templates/blue-team-soc-l1-triage/SKILL.md) · [`blue-team-security-engineer`](Skills%20Templates/blue-team-security-engineer/SKILL.md) |
| **Phases 4 & 5 (SIEM, EDR & Forensics)** | [`blue-team-siem-engineer`](Skills%20Templates/blue-team-siem-engineer/SKILL.md) · [`blue-team-soc-l2-investigate`](Skills%20Templates/blue-team-soc-l2-investigate/SKILL.md) · [`blue-team-dfir-analyst`](Skills%20Templates/blue-team-dfir-analyst/SKILL.md) · [`blue-team-malware-analyst`](Skills%20Templates/blue-team-malware-analyst/SKILL.md) |
| **Phase 6 (Threat Intel & Incident Response)** | [`blue-team-incident-responder`](Skills%20Templates/blue-team-incident-responder/SKILL.md) · [`blue-team-threat-intel`](Skills%20Templates/blue-team-threat-intel/SKILL.md) · [`blue-team-cti-manager`](Skills%20Templates/blue-team-cti-manager/SKILL.md) |
| **Phase 8 (Hunting, Detection & Purple Team)** | [`blue-team-detection-engineer`](Skills%20Templates/blue-team-detection-engineer/SKILL.md) · [`blue-team-threat-hunter`](Skills%20Templates/blue-team-threat-hunter/SKILL.md) · [`blue-team-soc-l3-hunt`](Skills%20Templates/blue-team-soc-l3-hunt/SKILL.md) · [`blue-team-purple-team`](Skills%20Templates/blue-team-purple-team/SKILL.md) |
| **Phase 9 & Operations (SOAR, Automation, GRC)** | [`blue-team-soar-engineer`](Skills%20Templates/blue-team-soar-engineer/SKILL.md) · [`blue-team-security-automation`](Skills%20Templates/blue-team-security-automation/SKILL.md) · [`blue-team-soc-manager`](Skills%20Templates/blue-team-soc-manager/SKILL.md) · [`blue-team-vuln-management`](Skills%20Templates/blue-team-vuln-management/SKILL.md) · [`blue-team-security-architect`](Skills%20Templates/blue-team-security-architect/SKILL.md) · [`blue-team-grc-analyst`](Skills%20Templates/blue-team-grc-analyst/SKILL.md) · [`blue-team-security-awareness`](Skills%20Templates/blue-team-security-awareness/SKILL.md) |

---

## Portfolio Assembly & Resume Strategy

### Every GitHub Project README Must Include:
1. **Objective & Lab Architecture** (diagram or tool stack)
2. **Investigation Methodology & Queries** (exact SPL, KQL, or Sigma rules)
3. **Redacted Screenshots & Evidence** *(never publish confidential logs, credentials, or PII)*
4. **Findings & MITRE ATT&CK Mapping**
5. **Recommendations & Lessons Learned**

### Resume Transformation (Metrics-Driven)

**❌ Before (Generic):**
```text
• Studied cybersecurity fundamentals and completed online courses
• Familiar with SIEM tools and incident response
```

**✅ After (2027 Competency-Aligned):**
```text
• Triaged simulated Windows, network, and phishing alerts across Wazuh, Splunk (SPL), and Microsoft Sentinel (KQL), mapping observed behaviors to MITRE ATT&CK and documenting root-cause incident reports
• Investigated simulated Active Directory and Microsoft Entra ID account-takeover scenarios using Event IDs (4624/4625/4688/4768/1102), Sysmon telemetry, and sign-in audit logs
• Authored and validated 10 Sigma detection rules with Atomic Red Team, documenting required telemetry, false-positive tuning, and coverage gaps
• Built a Python IOC enrichment and n8n/Shuffle SOAR workflow with human-in-the-loop approval gates and AI-assisted alert summarization
```

---

## 2027 Certification Timing & Budget Strategy

| Stage | Recommended Exam | Priority | Why Wait Until This Stage? |
|---|---|---|---|
| **After Phases 1–3** | **CompTIA Security+** *(or ISC2 CC optional)* | `High` | Validates core terminology & clears HR filters in India & Global markets |
| **After Phases 4–6** | **BTL1 (Blue Team Level 1)** | `High` | Practical exam aligns directly with triage, SIEM, phishing & forensics labs |
| **After Phase 7** | **Microsoft SC-200** | `High` | Directly covers Sentinel, KQL, Defender XDR & Entra ID — top GCC/global enterprise stack |
| **Optional / Later** | **Splunk Power User** · **CySA+** · **HTB CDSA** | `Optional / Later` | Targeted based on employer stack (Splunk MSSPs) or L2/L3 growth |

---

## India & Global Interview Preparation Workflow

### Technical Scenarios You Must Practice Out Loud
1. **Network & Protocol Walkthrough:** Explain DNS + TCP 3-way handshake + TLS/HTTP when visiting a website, and spot anomalies in Wireshark.
2. **SPL & KQL Live Queries:** Write failed-login (`EventCode=4625` / `SigninLogs`), process-creation (`4688`), and outbound-beacon queries without copying blind templates.
3. **Phishing & BEC Investigation:** Walk through SPF/DKIM/DMARC failures, payload extraction, and follow-up Entra ID / M365 sign-in scoping.
4. **Regional Compliance & Escalation Fluency:**
   - **India interviews:** Understand SLA escalation, **CERT-In 6-hour incident reporting window**, **DPDP Act** PII impact, and BFSI (RBI/SEBI) audit expectations.
   - **Global (US/UK/EU/Middle East/APAC) interviews:** Understand **NIST SP 800-61** lifecycle, **EU NIS2** rapid notification, **GDPR/UK GDPR** PII handling in logs, **HIPAA/PCI-DSS**, and **KSA NCA / UAE IA** governance.
5. **AI Security & Governance:** Explain how you validate AI-generated SPL/KQL/summaries for hallucinations, prevent prompt injection and sensitive log leakage, and enforce human approval before destructive containment.

### STAR Method Example
- **Situation:** Simulated phishing-to-account-compromise alert spanning email gateway and Entra ID sign-in logs.
- **Task:** Scope affected accounts, determine blast radius, preserve evidence, and draft containment + reporting steps.
- **Action:** Inspected email headers (SPF/DKIM/DMARC), enriched IOCs via Python/VirusTotal/AbuseIPDB, queried `SigninLogs` in KQL and `4624/4688` in SPL, and mapped techniques to MITRE ATT&CK.
- **Result:** Produced a full timeline incident report, recommended token revocation + conditional access hardening, and added a tuned detection rule.

---

## FAQ

### Q: Should I finish all 600 hours / all 20 templates before applying?
**A:** No. Start applying once you can independently handle common L1 investigations (typically after Phases 1–6 and core templates P1–P3 + P11). Continue Phases 7–10 while interviewing.

### Q: Why does the 2027 roadmap prioritize both Splunk and Microsoft Sentinel?
**A:** Across both India (IT services, MSSPs, BFSI, GCCs) and Global markets (US, UK, EU, Middle East, APAC), Splunk (SPL) and Microsoft Sentinel (KQL) consistently dominate enterprise SOC job descriptions, while **Wazuh** gives you a free, realistic home lab SIEM.

### Q: What if my PC only has 8 GB RAM?
**A:** Projects 1–4 run locally even on 8 GB RAM using a single lightweight VM or Windows Event Viewer/Sysmon + local `.eml`/`.evtx` files, and you can supplement with optional browser-based platforms (TryHackMe, LetsDefend, CyberDefenders, Microsoft Learn sandboxes, and free cloud trials).

### Q: What is my exact next step?
**A:** Open [`2027-Job-Ready-Roadmap.md`](2027-Job-Ready-Roadmap.md) and [`QUICK-START-GUIDE.md`](QUICK-START-GUIDE.md), set up your free accounts, and execute Phase 1 + [`templates/Project-1-Template.md`](templates/Project-1-Template.md).
