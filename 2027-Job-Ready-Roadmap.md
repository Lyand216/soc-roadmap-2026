# SOC Analyst 2027 — Job-Ready Roadmap

> **Zero to AI-powered SOC Analyst (India & Global Edition)**
>
> The goal is not simply to complete cybersecurity courses or collect certifications. It is to become capable of investigating real security incidents, working with enterprise security tools, using AI responsibly, and passing technical SOC analyst interviews in 2027 — across both Indian and international hiring markets.

---

## Core Architecture & Philosophy

This roadmap is built around **three pillars**:

1. **Core SOC expertise:** Networking, operating systems, SIEM, EDR, threat detection and incident response.
2. **Modern cybersecurity:** Cloud security, identity attacks, threat hunting and detection engineering.
3. **AI-powered security:** AI-assisted investigations, Python automation, intelligent playbooks and AI security.

Together, these three pillars provide a self-contained technical foundation mapped directly to this repository's [20 hands-on project templates](templates/) and the practical skills required for employment.

We follow **competency-based milestones** rather than a fixed 30-day schedule.

---

## Table of Contents

- [1. Job Market Research — What Employers Want in 2027 (India & Global)](#1-job-market-research--what-employers-want-in-2027-india--global)
- [2. Complete 2027 Learning Roadmap (600 Hours)](#2-complete-2027-learning-roadmap-600-hours)
- [3. Detailed Technical Curriculum (Phases 1–10)](#3-detailed-technical-curriculum-phases-110)
- [4. Course Gap Analysis — Standard Training vs. 2027 Readiness](#4-course-gap-analysis--standard-training-vs-2027-readiness)
- [5. Build Your Own SOC Home Lab](#5-build-your-own-soc-home-lab)
- [6. GitHub Portfolio — Proof of Your Skills (10 Projects + 20 Repo Templates)](#6-github-portfolio--proof-of-your-skills-10-projects--20-repo-templates)
- [7. Best Practical Learning Platforms](#7-best-practical-learning-platforms)
- [8. Certification Roadmap](#8-certification-roadmap)
- [9. When Will You Actually Be Job-Ready? (16 Competencies)](#9-when-will-you-actually-be-job-ready-16-competencies)
- [10. Target Job Roles for 2027](#10-target-job-roles-for-2027)
- [11. Our Personal Training Methodology & Research Limitations](#11-our-personal-training-methodology--research-limitations)

---

## 1. Job Market Research — What Employers Want in 2027 (India & Global)

**Research baseline:** December 2026.

| Metric | Value | Source & Context |
|---|---|---|
| **Projected US security analyst job growth** | **21%** | 2025–2035 · [US Bureau of Labor Statistics (bls.gov)](https://www.bls.gov/ooh/computer-and-information-technology/information-security-analysts.htm) |
| **Projected annual US openings** | **14,100** | Information security analysts · BLS |
| **Organizations reporting cybersecurity skills needs** | **95%** | [ISC2 2026 Cybersecurity Workforce Study](https://www.isc2.org/Insights/2026/12/2026-Cybersecurity-Workforce-Study) |
| **Professionals saying entry-level roles require more advanced skills** | **69%** | ISC2 2026 study (17,332 practitioners & decision-makers) |

The industry has strong long-term demand, but entry-level hiring remains competitive. AI is changing the responsibilities of junior analysts, and employers continue to value independent judgment and problem-solving. Globally, AI/ML security ranks as the **#1 organizational skills gap (41%)** in the ISC2 2026 study, while organizations face qualitative skill mismatches rather than mere headcount shortages.

### Actual Employer Requirements (India Sample)

I examined these employer job descriptions rather than relying exclusively on cybersecurity course advertisements:

| Employer | Position | Experience | Key Focus |
|---|---|---|---|
| [Metayb](https://metayb.keka.com/careers/jobdetails/169251) | Junior SOC Analyst | 0–2 years | 24x7 monitoring, L1 triage, SIEM (Wazuh/Sentinel/Splunk), Windows/Linux/AD/M365 logs, TCP/IP, MITRE ATT&CK |
| [Zensar](https://fa-etvl-saasfaprod1.fa.ocs.oraclecloud.com/hcmUI/CandidateExperience/en/sites/CX_1/job/152682_3) | SOC Analyst L1.5 | 3+ years | Enterprise/MSSP detection & containment, threat hunting, threat intel correlation, use-case tuning (Splunk/Sentinel/QRadar/EDR) |
| [eSec Forte](https://www.esecforte.com/careers/analyst-security-operations-soc-2026-002) | Security Operations Analyst | 2–3 years | Dedicated alert triage, playbook execution, custom dashboards/use cases, QRadar/SIEM, EDR, client escalation |

These descriptions emphasize SIEM, log analysis, incident investigation, endpoint security, networking, identity security, documentation and escalation. Cloud monitoring and automation provide additional advantages.

### India & Global Market Landscape Comparison

To ensure this roadmap prepares you for **both Indian and Global employers**, understand how regional hiring, tool stacks, and compliance frameworks differ:

| Region / Market | Primary Hiring Sectors | Dominant Tool Stack | Key Compliance & Reporting Frameworks | Hiring Reality & Differentiators |
|---|---|---|---|---|
| **India** (Bengaluru, Hyderabad, Pune, NCR, Chennai) | IT Services & Consulting, MSSPs, BFSI, Multinational GCCs (Global Capability Centers) | **Splunk**, **Microsoft Sentinel**, **IBM QRadar**, **Wazuh**, Defender/CrowdStrike/SentinelOne | **CERT-In** (6-hour incident reporting mandate), **DPDP Act**, **RBI / SEBI** cyber frameworks | SOC accounts for ~60–70% of entry/mid cyber openings; 24x7 rotational L1 shifts common; GCCs strongly favor Sentinel/KQL, cloud identity, and Python/SOAR automation. Typical entry L1 range: ~₹3.5–7 LPA (L2: ~₹7–14 LPA), higher at GCCs/product firms with strong hands-on portfolios. |
| **United States & North America** | Enterprise Security Teams, MDR/MSSP, Finance, Healthcare, Tech, Gov/Defense | **Microsoft Sentinel (KQL)**, **Splunk (SPL)**, CrowdStrike Falcon, Palo Alto Cortex, AWS/Azure | **NIST SP 800-53 / 800-61**, **CISA** directives, **HIPAA**, **PCI-DSS**, **SOC 2** | High bar for entry-level ("entry-level paradox"): employers test real log triage, cloud IAM, and automation even for junior hires. |
| **Europe & United Kingdom** | Critical Infrastructure, Financial Services, Digital Providers, MSSPs | **Microsoft Sentinel**, **Splunk**, **Elastic / Wazuh**, Defender XDR | **EU NIS2 Directive**, **GDPR / UK GDPR**, **NCSC CAF** (UK) | Strict PII & data-residency rules during log handling and triage; high emphasis on rapid incident reporting and open-source/cost-efficient telemetry (Elastic/Wazuh) alongside Sentinel. |
| **Middle East (UAE, Saudi Arabia / GCC)** | Government/Smart Cities, Energy, Banking, Sovereign Cloud & Telecom | **Splunk**, **Microsoft Sentinel**, **QRadar**, Sovereign Cloud SIEMs | **KSA NCA (ECC/CSCC)**, **SAMA**, **UAE IA** standards | Strong workforce growth driven by national digitization; high demand for cloud monitoring, threat intelligence, and formal incident escalation playbooks. |
| **APAC (Singapore, Australia, Regional Hubs)** | Banking/Fintech, Regional MSSPs, Cloud-Native Tech | **Microsoft Sentinel**, **Splunk**, **AWS/Azure**, CrowdStrike/Defender | **MAS TRM** (SG), **ASD Essential Eight / ACSC** (AU), regional privacy laws | Positive hiring momentum with heavy focus on cloud security, identity governance, and AI-assisted SecOps to manage alert scale. |

### Skills to Prioritize

My recommended learning priorities based on market research — *not* measured job-posting percentages:

| Skill Area | Priority | India & Global Relevance |
|---|---|---|
| **SIEM and log analysis** | `Essential` | Splunk (SPL) + Microsoft Sentinel (KQL) + Wazuh (home lab); QRadar awareness helpful in Indian MSSPs/BFSI |
| **Alert triage and incident response** | `Essential` | Core L1/L2 daily workflow; includes SLA handling & regional reporting awareness (CERT-In / NIS2 / NIST) |
| **Networking and operating systems** | `Essential` | Packet analysis, Windows Event IDs, Linux `/var/log` — heavily tested in technical interviews everywhere |
| **EDR and endpoint investigation** | `Essential` | Process trees, Sysmon, Defender XDR / CrowdStrike / SentinelOne telemetry |
| **Active Directory and identity security** | `Essential` | On-prem AD (Kerberos/NTLM) + Entra ID / OAuth — #1 modern compromise vector |
| **Cloud security** | `High` | Azure/M365 + AWS CloudTrail/IAM; critical differentiator for GCCs and global remote/enterprise teams |
| **Threat intelligence and MITRE ATT&CK** | `High` | Universal attacker-mapping language across global SOCs |
| **Python and SOAR automation** | `High` | Separates modern automation-ready analysts from manual ticket-watchers |
| **AI-assisted security operations** | `High` | Prompting, evidence verification, AI copilot workflows — top global skills deficit per ISC2 2026 |
| **Detection engineering** | `High` | Sigma rules, KQL/SPL detections, false-positive tuning |
| **Digital forensics** | `Advanced` | Memory/disk/PCAP deep dives for L2/IR progression |
| **AI agent security** | `Advanced` | Prompt injection, unsafe tool use, MCP/agent governance |

---

## 2. Complete 2027 Learning Roadmap (600 Hours)

| # | Learning Stage | Target Hours | Level | Repo Phase / Alignment |
|---:|---|---:|---|---|
| 1 | **IT and networking foundations** | 60 hours | Beginner | Phase 1 |
| 2 | **Cybersecurity and SOC fundamentals** | 35 hours | Beginner | Phase 2 · Project 1 |
| 3 | **Windows, Linux and identity security** | 55 hours | Foundation | Phase 3 · Project 11 |
| 4 | **SIEM and log investigation** | 80 hours | Intermediate | Phase 4 · Projects 3, 20 |
| 5 | **Endpoint and network detection** | 55 hours | Intermediate | Phase 5 · Projects 4, 14, 19, 20 |
| 6 | **Threat intelligence and incident response** | 60 hours | Intermediate | Phase 6 · Projects 2, 8 |
| 7 | **Cloud security operations** | 45 hours | Intermediate | Phase 7 · Project 12 |
| 8 | **Threat hunting and detection engineering** | 45 hours | Advanced | Phase 8 · Projects 5, 6, 13, 19 |
| 9 | **Python and security automation** | 45 hours | Advanced | Phase 9 · Projects 7, 18 |
| 10 | **AI-powered SOC and AI security** | 55 hours | Specialization | Phase 10 · Projects 9, 15, 16, 17 |
| 11 | **Enterprise SOC capstone and interview preparation** | 65 hours | Employment readiness | Sections 6, 9, 10 + Mock Interviews |
| | **Total learning target** | **600 hours** | **Zero → Job-Ready** | **~6.9 months at 20 hrs/week** |

### Estimated Learning Duration by Weekly Pace

| Weekly Study Pace | Estimated Weeks | Estimated Months | Best Suited For |
|---|---:|---:|---|
| **5 hours / week** | ~120 weeks | ~27.6 months | Very light part-time exploration |
| **20 hours / week** *(Recommended)* | **30 weeks** | **~6.9 months** | Working professionals / students building job-ready depth |
| **40 hours / week** | ~15 weeks | ~3.5 months | Full-time intensive bootcamp pace |

> *Planning estimates only. Progress depends on practical mastery, not hours completed.*

---

## 3. Detailed Technical Curriculum (Phases 1–10)

### Phase 1 — IT and Networking Foundations
**Priority:** `Essential` · **Target:** 60 hours

Understand how computers communicate before learning how to investigate attacks.

| Module | Topics |
|---|---|
| **Networking** | LAN, WAN, IP, MAC, subnetting, NAT |
| **Network models** | OSI, TCP/IP |
| **Protocols** | DNS, DHCP, HTTP, HTTPS, SSH, SMB, RDP, SMTP |
| **Traffic** | TCP handshake, UDP, packets |
| **Infrastructure** | Routers, switches, firewalls, proxies, VPN |
| **Operating systems** | Processes, services, memory, files, permissions |
| **Command line** | Bash, CMD, PowerShell |

- **Tools:** Wireshark, Nmap, Cisco Packet Tracer.
- **Practical project:** Capture and investigate DNS, TCP and HTTP traffic in your own lab.
- **Mastery test:** Explain what happens at the network level when someone visits a website and identify the corresponding packets.

---

### Phase 2 — Cybersecurity and SOC Fundamentals
**Priority:** `Essential` · **Target:** 35 hours

- CIA triad, authentication, authorization and accounting (AAA).
- Threats, vulnerabilities, exploits and risks.
- Malware, phishing, ransomware and password attacks.
- SOC L1, L2 and L3 responsibilities (plus escalation paths and regional reporting concepts like CERT-In 6-hour windows / NIS2 / GDPR PII awareness).
- Events, alerts and incidents.
- SIEM, EDR, XDR, NDR, IDS, IPS and SOAR.
- False positives, true positives and severity.
- MITRE ATT&CK and Cyber Kill Chain.
- CVE, CVSS, EPSS and vulnerability prioritization.

- **Practical project:** Classify 20 simulated security alerts and determine which require escalation.
- **Repo template:** [Project 1: Local Home-Lab SOC Alert Monitoring](templates/Project-1-Template.md) (Wazuh / Splunk Free / Windows & Linux Event Logs).

---

### Phase 3 — Windows, Linux and Identity Security
**Priority:** `Essential` · **Target:** 55 hours

This is particularly important because many SOC investigations involve compromised accounts and endpoints.

| Area | What You Must Learn |
|---|---|
| **Windows** | Registry, processes, services, scheduled tasks |
| **Windows security** | Event Viewer, audit policies, Sysmon |
| **Linux** | Permissions, SSH, sudo, systemd, authentication logs |
| **Active Directory** | Domains, domain controllers, users, groups, GPO |
| **Authentication** | Kerberos, NTLM, LDAP, MFA |
| **Identity attacks** | Password spraying, credential theft, privilege escalation |
| **Cloud identity** | Microsoft Entra ID, OAuth, conditional access |

#### Important Windows Event IDs

| Event ID | Meaning |
|---:|---|
| `4624` | Successful logon |
| `4625` | Failed logon |
| `4688` | Process creation |
| `4720` | User account created |
| `4728` | Member added to a security-enabled global group |
| `4740` | Account locked out |
| `4768` | Kerberos TGT requested |
| `1102` | Security audit log cleared |

- **Tools:** Sysmon, Process Explorer, Autoruns, Windows Event Viewer.
- **Practical project:** Investigate a simulated compromised Windows account and reconstruct its activity.
- **Repo template:** [Project 11: Active Directory Attack & Defense Lab](templates/Project-11-Template.md).

---

### Phase 4 — SIEM and Log Analysis
**Priority:** `Highest priority` · **Target:** 80 hours

SIEM stands for Security Information and Event Management. This will be one of our deepest learning phases.

| Skill | Required Depth |
|---|---|
| **Log ingestion** | Practical |
| **Parsing and normalization** | Practical |
| **Splunk SPL** | Strong |
| **Microsoft KQL** | Strong |
| **Event correlation** | Strong |
| **Alert creation** | Practical |
| **Dashboards** | Practical |
| **Investigation timelines** | Strong |
| **False-positive tuning** | Practical |

- **Primary platforms:** Splunk, Microsoft Sentinel *(plus IBM QRadar conceptual awareness for Indian MSSP/BFSI environments)*.
- **Home lab platform:** Wazuh.

**Example Splunk investigation query:**
```spl
index=windows EventCode=4625 | stats count by user, src_ip | where count > 10 | sort - count
```

**Example Microsoft Sentinel query:**
```kql
SigninLogs
| where ResultType != "0"
| summarize FailedAttempts=count() by UserPrincipalName, IPAddress, bin(TimeGenerated, 15m)
| where FailedAttempts > 10
```

> *These are starting points for failed-login investigations. Field names depend on the data source (`SigninLogs` covers Microsoft Entra ID cloud sign-ins; Windows VM Security logs in Sentinel use `SecurityEvent` with `EventID == 4625`), and repeated failures alone do not establish malicious activity.*

- **Official resource:** Microsoft provides an official [KQL learning path (SC-200)](https://learn.microsoft.com/en-us/training/paths/sc-200-utilize-kql-for-azure-sentinel/) for security detection and investigation (Microsoft Learn).
- **Practical project:** Build a working SIEM lab with multiple log sources, custom detections and an investigation dashboard.
- **Repo templates & projects:** [Project 3: Local SIEM & EDR Incident Response](templates/Project-3-Template.md) · [Project 20: Suricata IDS + Wazuh Monitoring](templates/Project-20-Template.md) · [Featured Splunk SIEM 8-Dashboard Project](https://github.com/Ak-cybe/splunk-hands-on-project).

---

### Phase 5 — EDR and Network Security Monitoring
**Priority:** `Essential / Core` · **Target:** 55 hours

Learn to investigate what happened inside a computer and across the network.

| Endpoint Investigation | Network Investigation |
|---|---|
| Process trees | Packet analysis |
| Parent-child relationships | DNS anomalies |
| Suspicious PowerShell | Command-and-control indicators |
| File hashes | Suspicious outbound traffic |
| Persistence indicators | Network beaconing |
| Endpoint containment | Data exfiltration indicators |
| Malware behavior | IDS alerts |

- **Tools:** Microsoft Defender XDR, Sysmon, Wireshark, Suricata, Zeek.
- **Practical project:** Investigate a simulated malware alert using endpoint telemetry and network captures.
- **Repo templates:** [Project 4: Local Ransomware & DFIR Forensics](templates/Project-4-Template.md) · [Project 14: Malware Reverse Engineering](templates/Project-14-Template.md) · [Project 19: Velociraptor Threat Hunting Lab](templates/Project-19-Template.md) · [Project 20: Suricata IDS + Wazuh Monitoring](templates/Project-20-Template.md).

---

### Phase 6 — Threat Intelligence and Incident Response
**Priority:** `Essential / High` · **Target:** 60 hours

Learn to handle incidents from initial alert to final closure.

- IOC enrichment: IP addresses, domains, URLs and file hashes.
- Indicators of Attack (IOAs).
- MITRE ATT&CK technique mapping.
- Email header analysis and SPF, DKIM, DMARC.
- Phishing and business email compromise (BEC).
- Ransomware investigations.
- Insider threats.
- Incident scoping and root cause analysis.
- Evidence preservation and containment.
- Incident tickets, escalation, SLAs and shift handovers (including statutory reporting awareness such as India CERT-In 6-hour rule, EU NIS2, GDPR/DPDP breach classification).
- NIST incident response guidance (NIST SP 800-61).

- **Tools:** VirusTotal, AbuseIPDB, URLhaus, CyberChef, MISP, TheHive, Volatility.
- **Practical project:** Complete a phishing-to-account-compromise investigation and produce a professional incident report.
- **Repo templates:** [Project 2: Local Phishing & BEC Forensics](templates/Project-2-Template.md) · [Project 8: Automated Threat Intel Platform](templates/Project-8-Template.md).

---

### Phase 7 — Cloud and Identity SOC Operations
**Priority:** `2027 Differentiator` · **Target:** 45 hours

Prioritize Microsoft cloud security, then expand to AWS.

| Microsoft Ecosystem | AWS Ecosystem |
|---|---|
| Entra ID | AWS IAM |
| Microsoft Sentinel | CloudTrail |
| Defender XDR | GuardDuty |
| Microsoft 365 audit logs | CloudWatch |
| Azure activity logs | VPC Flow Logs |
| Conditional access | Security Hub |

- **Key scenarios:** Investigate suspicious cloud logins, unauthorized privilege changes, MFA abuse, suspicious OAuth applications and compromised access credentials.
- **Practical project:** Investigate a simulated cloud account takeover using identity and audit logs.
- **Repo template:** [Project 12: Cloud Security Investigation (AWS/Azure)](templates/Project-12-Template.md).

---

### Phase 8 — Threat Hunting and Detection Engineering
**Priority:** `High / Advanced` · **Target:** 45 hours

Move beyond waiting for alerts.

- Hypothesis-driven threat hunting.
- Behavioral detection.
- Sigma detection rules.
- YARA file-detection fundamentals.
- MITRE ATT&CK coverage mapping.
- Detection-as-code using Git.
- Detection testing and validation.
- False-positive reduction.
- Purple-team exercises in authorized labs.

- **Tools:** Sigma, Atomic Red Team, MITRE ATT&CK Navigator, Splunk, Sentinel.
- **Practical project:** Create and test 10 detection rules, documenting their logic, required telemetry, limitations and false positives.
- **Repo templates:** [Project 5: Threat Hunting](templates/Project-5-Template.md) · [Project 6: Detection Engineering](templates/Project-6-Template.md) · [Project 13: Purple Team Exercise](templates/Project-13-Template.md) · [Project 19: Velociraptor Threat Hunting Lab](templates/Project-19-Template.md).

---

### Phase 9 — Python and SOC Automation
**Priority:** `High / Advanced` · **Target:** 45 hours

You do not need to become a full-stack developer. You need enough programming ability to automate security tasks reliably.

| Technology | SOC Application |
|---|---|
| **Python** | Log parsing and IOC extraction |
| **JSON and CSV** | Security data processing |
| **Regular expressions** | Pattern matching |
| **REST APIs** | Threat intelligence enrichment |
| **PowerShell** | Windows investigation |
| **Bash** | Linux investigation |
| **Git and GitHub** | Version control |
| **SOAR** | Repeatable investigation workflows |
| **n8n or Shuffle** | Workflow automation |

- **Practical project:** Build a Python IOC enrichment tool that processes suspicious indicators, queries authorized intelligence services and generates a structured investigation report.
- **Repo templates:** [Project 7: Automated Phishing Responder (Wazuh + Shuffle + TheHive)](templates/Project-7-Template.md) · [Project 18: SOC Enrichment Micro-SOAR (n8n)](templates/Project-18-Template.md).

---

### Phase 10 — AI-Powered SOC and AI Security
**Priority:** `Specialization` · **Target:** 55 hours

The 2026 ISC2 research identifies AI skills as an increasingly important professional priority, including AI-assisted detection and agent assurance ([isc2.org](https://www.isc2.org/)). This phase will make your profile different from a traditional junior SOC analyst.

| Level | AI Skills |
|---|---|
| **Foundation** | AI, ML, LLMs, tokens and context |
| **Applied** | Security prompt engineering |
| **Investigation** | AI-assisted log and phishing analysis |
| **Detection** | AI-generated SPL, KQL and Sigma rules |
| **Automation** | LLM APIs and structured outputs |
| **Knowledge systems** | RAG, **Business Context Oracle** (security policies, logs, enrichment, business context & data access requirements) |
| **AI correlation** | Linking related events across approved data sources; explicitly distinguishing **observations, hypotheses and evidence** |
| **Tools & integration** | SIEM, **local LLM**, **MCP** and **n8n** workflow connectivity |
| **Agentic SOC** | Controlled investigation agents |
| **AI security** | Prompt injection, data leakage, unsafe tool use |
| **Governance** | **Read-only access**, audit logging, human approval and workflow evaluation |

- **Architecture:** AI-powered SOC investigation architecture with read-only data scoping, audit logging, and human-in-the-loop governance.
- **Practical project:** Build an AI SOC copilot that correlates approved multi-source events, separates observations from hypotheses and evidence, enriches indicators, references policies/business context, and drafts an evidence-backed response proposal.
- **Safety boundary:** Enforce least-privilege read-only data integration where possible; the AI must never autonomously execute destructive commands, block users, or isolate production endpoints without explicit human approval.
- **Repo templates:** [Project 9: AI-Assisted Threat Hunting](templates/Project-9-Template.md) · [Project 15: AI Firewall Rulebase Audit](templates/Project-15-Template.md) · [Project 16: AI Incident Response Pipeline](templates/Project-16-Template.md) · [Project 17: Automated Malware Analysis](templates/Project-17-Template.md).

### Stage 11 — Enterprise SOC Capstone and Interview Preparation
**Priority:** `Employment readiness` · **Target:** 65 hours

Consolidate Phases 1–10 into your 10-project GitHub portfolio ([Section 6](#6-github-portfolio--proof-of-your-skills-10-projects--20-repo-templates)), verify all 16 job-readiness competencies ([Section 9](#9-when-will-you-actually-be-job-ready-16-competencies)), and practice STAR and technical scenario interviews tailored to Indian and Global SOC roles.

**Defensive Capstone — Integrated Defense & Purple Team Context:**
1. **Business Context Oracle:** Integrate security policies, SIEM logs, threat enrichment, asset/business criticality, and explicit data-access boundaries before running AI triage.
2. **AI-Assisted Correlation:** Link related alerts across approved telemetry sources while tagging every statement strictly as an **observation** (raw event), **hypothesis** (working inference), or **evidence** (verified artifact).
3. **Tools & Controls (SIEM + Local LLM + MCP + n8n):** Connect analysis workflows using read-only tool access, immutable audit logging, and mandatory human approval gates.
4. **Capstone Investigation & Review:** Investigate a synthetic multi-source alert end-to-end, produce an evidence-backed report with a concrete response proposal, and audit **privacy, detection quality, and workflow limitations**.

---

## 4. Course Gap Analysis — Standard Training vs. 2027 Readiness

Completing a typical entry-level cybersecurity or AI security course is a good starting point, but course completion alone should not be our definition of job readiness.

| Skill | Typical Course Coverage | Our Approach |
|---|---|---|
| **SOC fundamentals** | Strong | Learn and practice |
| **Networking** | Covered | Add packet-level labs |
| **AI fundamentals** | Strong | Add practical integrations |
| **Vulnerability management** | Strong | Learn risk prioritization |
| **Splunk and SPL** | Strong | Extensive investigations |
| **Incident response** | Strong | Realistic case simulations |
| **Windows internals** | Partial | Dedicated module |
| **Active Directory** | Needs expansion | Dedicated module |
| **Sentinel and KQL** | Needs expansion | Dedicated module |
| **EDR/XDR investigations** | Partial | Hands-on training |
| **Cloud security** | Partial | Dedicated module |
| **Python automation** | Needs expansion | Build projects |
| **AI agent security** | Needs expansion | Advanced specialization |
| **Interview preparation** | Additional requirement | Mock interviews |

> *This framework compares typical entry-level course outlines against 2027 employer expectations. Always supplement theoretical modules with hands-on home-lab investigations and documented portfolio projects.*

---

## 5. Build Your Own SOC Home Lab

| Component | Recommended Specification |
|---|---|
| **RAM** | 16 GB minimum for a modest multi-VM lab; 32 GB preferred |
| **Storage** | 150–250 GB available SSD space |
| **CPU** | 4–8 cores preferred |
| **Virtualization** | VirtualBox or VMware |
| **Operating systems** | Windows and Ubuntu |
| **SIEM** | Wazuh initially (plus Splunk Free / Microsoft Sentinel Azure trial) |

**8 GB RAM / Budget-Friendly Alternative (India & Global):**
If your computer has only 8 GB RAM, Projects 1–4 still run 100% locally using a single lightweight VM (or Windows Event Viewer/Sysmon + local `.eml`/`.evtx` analysis) alongside optional browser-based training platforms (TryHackMe, LetsDefend, CyberDefenders, Microsoft Learn sandboxes, and free cloud trials) at **$0 / ₹0 extra hardware cost**.

---

## 6. GitHub Portfolio — Proof of Your Skills (10 Projects + 20 Repo Templates)

By 2027, aim to have these **ten core projects** completed and documented (`Portfolio tracker: 0/10`), using this repository's [20 step-by-step project templates](templates/) as execution blueprints:

| # | 2027 Portfolio Project | Status | Mapped Repo Template(s) & Resources |
|---:|---|:---:|---|
| **1** | **Enterprise SOC home lab** | `[ ]` | [Home Lab Setup](#5-build-your-own-soc-home-lab) · [Project 6](templates/Project-6-Template.md) · [Project 7](templates/Project-7-Template.md) · [Project 19: Velociraptor Lab](templates/Project-19-Template.md) · [Project 20: Suricata + Wazuh](templates/Project-20-Template.md) |
| **2** | **Network traffic investigation** | `[ ]` | Phase 1 & 5 Wireshark/Zeek/Suricata · [Project 4: Local Ransomware & DFIR](templates/Project-4-Template.md) · [Project 14](templates/Project-14-Template.md) · [Project 20: Suricata IDS](templates/Project-20-Template.md) |
| **3** | **Windows account compromise investigation** | `[ ]` | Phase 3 · [Project 11: AD Attack & Defense Lab](templates/Project-11-Template.md) |
| **4** | **Splunk detection dashboard** | `[ ]` | Phase 4 · [Project 3: Local SIEM & EDR Incident Response](templates/Project-3-Template.md) · [Splunk 8-Dashboard Project](https://github.com/Ak-cybe/splunk-hands-on-project) |
| **5** | **Phishing email investigation** | `[ ]` | Phase 6 · [Project 2: Local Phishing & BEC Forensics](templates/Project-2-Template.md) |
| **6** | **Endpoint malware alert investigation** | `[ ]` | Phase 5 · [Project 14: Malware RE](templates/Project-14-Template.md) · [Project 17: Automated Malware Analysis](templates/Project-17-Template.md) · [Project 19: Velociraptor DFIR](templates/Project-19-Template.md) |
| **7** | **Cloud identity incident investigation** | `[ ]` | Phase 7 · [Project 12: Cloud Security Investigation](templates/Project-12-Template.md) |
| **8** | **Sigma detection rule repository** | `[ ]` | Phase 8 · [Project 5](templates/Project-5-Template.md) · [Project 6: Detection Engineering](templates/Project-6-Template.md) · [Project 13: Purple Team](templates/Project-13-Template.md) · [Project 19: Velociraptor Hunts](templates/Project-19-Template.md) |
| **9** | **Python IOC enrichment and SOAR workflow** | `[ ]` | Phase 9 · [Project 7: SOAR Responder](templates/Project-7-Template.md) · [Project 8: TIP](templates/Project-8-Template.md) · [Project 18: Micro-SOAR](templates/Project-18-Template.md) |
| **10** | **AI-powered SOC copilot** | `[ ]` | Phase 10 · [Project 9: AI Threat Hunting](templates/Project-9-Template.md) · [Project 15: AI Firewall Audit](templates/Project-15-Template.md) · [Project 16: AI IR Pipeline](templates/Project-16-Template.md) |

*(Optional / Bonus Specialization: [Project 1: Local Home-Lab SOC Alert Monitoring](templates/Project-1-Template.md) builds alert-triage muscle early in Phase 2, and [Project 10: Post-Quantum Cryptography (PQC)](templates/Project-10-Template.md) serves as an advanced emerging-tech bonus.)*

**Documentation standards for every project:**
- Objective & lab architecture
- Investigation methodology & queries (SPL / KQL / Sigma)
- Redacted screenshots & evidence
- Findings & MITRE ATT&CK mapping (where applicable)
- Recommendations & lessons learned

> **Security rule:** Never publish confidential organizational logs, credentials or sensitive personal information.

---

## 7. Best Practical Learning Platforms

| Platform | Focus Area | Free / Budget Notes (India & Global) |
|---|---|---|
| [TryHackMe](https://tryhackme.com/) | Beginner foundations, SOC Level 1 and guided security investigations | Free rooms available; affordable monthly subscription for full SOC paths |
| [LetsDefend](https://letsdefend.io/) | Simulated SOC environment, alert triage and incident investigation | Free tier available for starter alert triage |
| [CyberDefenders](https://cyberdefenders.org/) | Blue-team investigations, forensics and threat hunting | Free blue-team challenges available |
| [Hack The Box Academy](https://academy.hackthebox.com/) | Deeper technical security analysis and defensive training | Modular tiers; student discounts available |
| [Microsoft Learn](https://learn.microsoft.com/training/) | Sentinel, Defender, Entra ID, KQL and cloud security | **100% Free** official documentation & SC-200/KQL modules |
| [Splunk Education](https://www.splunk.com/en_us/training.html) | SPL, dashboards and SIEM investigations | Free foundational e-learning courses + Splunk Free download |

---

## 8. Certification Roadmap

Do not waste money collecting every cybersecurity certification.

| Certification | Purpose | Priority | India & Global Hiring Note |
|---|---|---|---|
| **ISC2 CC** | Beginner security fundamentals | `Optional` | Entry awareness; check current ISC2 free training/exam offers before paying |
| **CompTIA Security+** | Broad security knowledge and HR screening | `High` | Widely recognized by US/EU/Middle East HR filters and Indian GCCs |
| **BTL1** (Security Blue Team) | Practical blue-team skills | `High` | Strong hands-on signal in technical SOC interviews (India & Global) |
| **Microsoft SC-200** | Enterprise SOC and Microsoft security | `High` | High ROI for Sentinel + Defender XDR + KQL roles globally & in India |
| **Splunk Core Certified Power User** | SIEM proficiency | `Optional` | Valuable when targeting Splunk-heavy MSSPs/enterprises |
| **CompTIA CySA+** | Further defensive specialization | `Later` | Useful for L2 transition / US DoD-style compliance tracks |
| **HTB CDSA** | Deeper practical SOC analysis | `Later` | Elite practical credibility for L2/L3/Threat Hunting roles |

### Recommended Progression

1. **Security+ or equivalent knowledge** → Build your foundation
2. **BTL1** → Develop practical investigation skills
3. **SC-200** → Enterprise SOC specialization
4. **AI SOC portfolio** → Demonstrate your additional capabilities

> *Certifications are optional investments. We will prioritize practical knowledge and select exams according to your budget and target employers.*

---

## 9. When Will You Actually Be Job-Ready? (16 Competencies)

Use this competency checklist rather than measuring how many videos you have watched.

**Job-readiness self-assessment:** `0%` (`0 of 16 competencies`)

- [ ] Explain networking and common protocols without notes
- [ ] Investigate Windows and Linux security logs
- [ ] Write SPL queries independently
- [ ] Write KQL queries independently
- [ ] Triage alerts and justify severity
- [ ] Investigate phishing emails
- [ ] Analyze endpoint process trees
- [ ] Investigate suspicious identity activity
- [ ] Map observed behavior to MITRE ATT&CK
- [ ] Perform threat intelligence enrichment
- [ ] Create and test detection rules
- [ ] Write professional incident reports
- [ ] Automate a repetitive SOC task using Python
- [ ] Validate AI-generated security findings
- [ ] Complete an unfamiliar investigation without a walkthrough
- [ ] Pass a realistic SOC technical interview

> *Check a competency only after demonstrating it practically. This is a learning measure, not a probability of employment.*

---

## 10. Target Job Roles for 2027

| Position | Target Stage | Typical Market Fit (India & Global) |
|---|---|---|
| **SOC Analyst L1** | `Primary` | Indian MSSPs/IT Services/GCCs & Global L1/Junior SOC |
| **Junior Cybersecurity Analyst** | `Primary` | Entry security operations & vulnerability/alert monitoring |
| **MDR Analyst** | `Primary` | 24x7 Managed Detection & Response providers globally |
| **Security Monitoring Analyst** | `Primary` | Enterprise SIEM/EDR monitoring teams |
| **Cyber Defense Analyst** | `Primary` | Blue-team monitoring & triage |
| **Junior Incident Response Analyst** | `Stretch` | Candidates with strong forensics/IR case studies |
| **SOC Analyst L2** | `Future progression` | Escalated investigations, containment & tuning |
| **Detection Engineer** | `Future progression` | Sigma/SPL/KQL rule authoring & detection-as-code |
| **AI Security Analyst** | `Specialization` | AI-assisted SecOps + LLM/agent assurance |
| **Security Automation Engineer** | `Future progression` | Python + SOAR + API orchestration |

> **When to start applying:** Start applying once you can independently handle common L1 investigations. You do not need to finish every advanced AI or detection engineering topic before applying.

---

## 11. Our Personal Training Methodology & Research Limitations

### Recommended Allocation of Learning Time

| Activity | Share |
|---|---:|
| **Practical labs** | **50%** |
| **Technical theory** | **30%** |
| **Portfolio projects** | **15%** |
| **Interview practice** | **5%** |

For every concept, I will teach you the theory, demonstrate a real-world example, give you a practical scenario, evaluate your answer and correct your knowledge gaps before progressing.

**Core rule:** We will not skip fundamentals to rush into AI.

### Research Limitations

> This roadmap uses global workforce research, US employment projections and a small sample of Indian employer job descriptions. It is not an exhaustive survey of the 2027 job market, and future hiring requirements may change. I have assumed a beginner starting level, selected a Microsoft-and-Splunk-oriented enterprise tool stack, and estimated 600 learning hours until I can assess your individual circumstances.
