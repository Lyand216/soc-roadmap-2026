> 📌 **2027 Update:** Looking for the latest India & Global 10-Phase (600-hour) AI-powered SOC roadmap? See [**2027-Job-Ready-Roadmap.md**](2027-Job-Ready-Roadmap.md) and [**README.md**](README.md). This document preserves the original 6-project foundational track (Projects 1–6).

# SOC Analyst Project Roadmap
## Beginner to Intermediate Level | Target: SOC Analyst Role

---

## Overview

This roadmap contains **6 foundational portfolio projects** designed to build core SOC analyst skills primarily inside a **free local Home Lab** (Windows Event Logs/Sysmon, Wazuh/Splunk Free, `.eml` forensics, Volatility 3, Wireshark), with optional guided TryHackMe rooms in Project 5. Each project maps directly to skills demanded in SOC job descriptions.

**Progression:** Competency-based milestones (typical pace: ~8–12 weeks at 10–15 hours/week)

---

## Project Progression

### **Stage 1: Foundations (Core Triage & Phishing)**
Build core alert triage, log analysis, and email forensics skills locally.

- **Project 1:** [Local Home-Lab SOC Alert Monitoring & Triage](templates/Project-1-Template.md) (Home Lab — Windows/Linux Logs, Wazuh / Splunk Free)
- **Project 2:** [Local Phishing Email & BEC Forensics Lab](templates/Project-2-Template.md) (Home Lab — `.eml` Headers, `olevba`, CyberChef)

### **Stage 2: Incident Investigation & Forensics**
Develop SIEM/EDR incident response and memory/PCAP forensic capabilities.

- **Project 3:** [Local Home-Lab SIEM & EDR Incident Response](templates/Project-3-Template.md) (Home Lab — Splunk Free / Wazuh + Sysmon, SPL & KQL)
- **Project 4:** [Local Home-Lab Ransomware & Memory/PCAP Forensics](templates/Project-4-Template.md) (Home Lab — Volatility 3, Wireshark, `.evtx`)

### **Stage 3: Threat Hunting & Detection Engineering**
Proactive threat hunting and detection rule creation.

- **Project 5:** [Threat Hunting with SIEM](templates/Project-5-Template.md) (TryHackMe + Optional Home Lab)
- **Project 6:** [Detection Engineering - Writing SIEM Rules](templates/Project-6-Template.md) (Home Lab + Elastic/Splunk Free)

---

## Skills Matrix

| Project | Alert Triage | Log Analysis | Incident Response | SIEM Tools | EDR Tools | Threat Hunting | Detection Rules |
|---------|--------------|--------------|-------------------|------------|-----------|----------------|-----------------|
| Project 1 | ✅✅✅ | ✅✅ | ✅ | ✅ | - | - | - |
| Project 2 | ✅✅ | ✅✅✅ | ✅ | - | - | - | - |
| Project 3 | ✅ | ✅✅✅ | ✅✅✅ | ✅✅ | ✅✅ | ✅ | - |
| Project 4 | ✅ | ✅✅✅ | ✅✅✅ | ✅ | ✅✅✅ | ✅✅ | - |
| Project 5 | - | ✅✅ | ✅ | ✅✅✅ | ✅ | ✅✅✅ | ✅ |
| Project 6 | ✅ | ✅✅ | ✅ | ✅✅✅ | - | ✅✅ | ✅✅✅ |

---

## Portfolio Structure

Organize your projects in this directory structure:

```
soc-roadmap/
├── SOC-Analyst-Roadmap.md (this file)
├── projects/
│   ├── 01-Local-SOC-Alert-Monitoring/
│   │   ├── README.md
│   │   ├── screenshots/ (redacted)
│   │   ├── triage-log.md
│   │   └── lessons-learned.md
│   ├── 02-Phishing-Analysis/
│   │   ├── README.md
│   │   ├── evidence/
│   │   ├── iocs.csv
│   │   └── analysis-report.md
│   ├── 03-Incident-Response-Sim/
│   ├── 04-Ransomware-Investigation/
│   ├── 05-Threat-Hunting-SIEM/
│   └── 06-Detection-Engineering/
└── templates/
    ├── Project-1-Template.md
    ├── Project-2-Template.md
    └── ... (20 templates total — see README.md)
```

---

## Next Steps

1. **Review each project template** in the `templates/` folder
2. **Start with Project 1** — Local Home-Lab SOC Alert Monitoring (`templates/Project-1-Template.md`)
3. **Document as you go** — capture redacted screenshots, queries, and findings
4. **Build your portfolio** - complete 2-3 projects before applying to jobs
5. **Refine resume bullets** using the provided templates

---

## Job Application Strategy

**Minimum for Applications:**
- Complete Projects 1, 2, and 3 (foundation + 1 incident response)
- Create a GitHub repo showcasing your work
- Add 6-8 resume bullets from these projects

**Competitive Portfolio:**
- Complete all 6 projects
- Contribute detection rules to public repos (Sigma, Suricata)
- Maintain a blog/Medium with 2-3 project write-ups

---

## Platform Access Requirements

- **Projects 1–4 & 6 (100% Free Local Home Lab):** Windows Event Viewer + Sysmon, Ubuntu VM, Wazuh, Splunk Free, `oletools`, Volatility 3, and Wireshark (`$0 / ₹0`)
- **Project 5:** TryHackMe (free rooms available; optional subscription) or local Splunk Free / Elastic Stack
- **Optional Extra Practice:** LetsDefend and CyberDefenders free tiers for additional browser-based challenges

---

## Additional Resources

- **MITRE ATT&CK Framework:** https://attack.mitre.org/
- **Cyber Kill Chain:** Lockheed Martin model
- **NIST Incident Response:** SP 800-61
- **SOC Interview Prep:** Common questions + STAR method answers in each template

---

**Ready to start? Open `templates/Project-1-Template.md` for your first project!**
