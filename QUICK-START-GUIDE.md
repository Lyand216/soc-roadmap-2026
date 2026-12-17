# 🚀 Quick Start Guide — SOC Analyst 2027 (India & Global)

Welcome to the **SOC Analyst 2027 — Job-Ready Roadmap** quick-start guide! Whether you are preparing for Indian MSSPs/IT services/GCCs or global SOC/MDR teams, this guide gets you executing in 30 minutes without skipping fundamentals.

---

## 📋 What You Have

1. **Master 2027 Curriculum:** [`2027-Job-Ready-Roadmap.md`](2027-Job-Ready-Roadmap.md) — 10 Technical Phases + Capstone (**600 hours** total, ~6.9 months at 20 hrs/week), 10-project portfolio tracker, India & Global hiring benchmarks, and 16 job-readiness competencies.
2. **20 Step-by-Step Templates:** [`templates/`](templates/) — Day-by-day labs, commands, redacted evidence rules, 3 resume bullet versions, and STAR interview answers mapped directly to the 2027 phases.
3. **Training Split (Recommended):** **50% Practical Labs** · **30% Technical Theory** · **15% Portfolio Projects** · **5% Interview Practice**.

---

## 🎯 Choose Your Competency Track

> *We follow **competency-based milestones**, not a rigid 30-day calendar. Start applying once you can independently handle common L1 investigations.*

### Path A: "L1 Job-Ready Core" (~14–16 weeks at 20 hrs/week)
**Goal:** Entry-level SOC Analyst L1 / Junior Cybersecurity Analyst / MDR Analyst (India & Global)

- **Focus Phases:** Phases 1–6 (Networking, SOC Fundamentals, Windows/Linux/AD, Splunk & Sentinel, EDR/Network, Threat Intel & IR)
- **Templates to Execute:**
  1. ✅ [Project 1: Local Home-Lab SOC Monitoring](templates/Project-1-Template.md) (Home Lab — Windows/Linux logs + Wazuh/Splunk Free)
  2. ✅ [Project 2: Local Phishing & BEC Forensics](templates/Project-2-Template.md) (Home Lab — `.eml` headers, `SPF`/`DKIM`/`DMARC`, `olevba`, IOCs)
  3. ✅ [Project 3: Local SIEM & EDR Incident Response](templates/Project-3-Template.md) (Home Lab — Splunk Free/Wazuh + Sysmon, SPL/KQL & MITRE ATT&CK)
  4. ✅ [Project 11: AD Attack & Defense Lab](templates/Project-11-Template.md) *(Recommended core scenarios for Windows/AD compromise)*
- **Outcome:** 3–5 documented case studies, strong SPL/KQL basics, Windows Event ID mastery (`4624`, `4625`, `4688`, `4720`, `4740`, `4768`, `1102`), ready for L1 applications.

---

### Path B: "Complete SOC Professional" (~20–24 weeks at 20 hrs/week)
**Goal:** SOC Analyst L1.5 / L2, Incident Response Analyst, Detection Analyst

- **Focus Phases:** Phases 1–8 (adds Cloud Security Operations + Threat Hunting & Detection Engineering)
- **Templates to Execute:** All from Path A + [Project 4 (Ransomware Forensics)](templates/Project-4-Template.md), [Project 5 (Threat Hunting)](templates/Project-5-Template.md), [Project 6 (Sigma Detection Engineering)](templates/Project-6-Template.md), [Project 12 (Cloud Security — AWS/Azure)](templates/Project-12-Template.md), [Project 19 (Velociraptor Threat Hunting Lab)](templates/Project-19-Template.md), [Project 20 (Suricata IDS + Wazuh Monitoring)](templates/Project-20-Template.md)
- **Outcome:** Cloud identity forensics (Entra ID / CloudTrail), GitHub Sigma detection rule repo (10 documented rules), deep PCAP/endpoint investigations.

---

### Path C: "AI-Powered SOC Specialist" (~30 weeks / Full 600 hours at 20 hrs/week)
**Goal:** AI-Powered SOC Analyst, Security Automation Engineer, Detection Engineer

- **Focus Phases:** All **10 Phases** + **Capstone & Interview Prep** (600 hours total)
- **Templates to Execute:** Core Path B + [Project 7 (SOAR Automation)](templates/Project-7-Template.md), [Project 9 (AI-Assisted Threat Hunting)](templates/Project-9-Template.md), [Project 16 (AI Incident Response Pipeline)](templates/Project-16-Template.md), [Project 18 (Micro-SOAR Enrichment)](templates/Project-18-Template.md)
- **Outcome:** All **10/10 Portfolio Projects**, Python IOC enrichment + n8n/Shuffle SOAR workflows, human-in-the-loop AI SOC copilot, and 16/16 job-readiness competencies.

---

## 📅 Week 1 Action Plan (Start Today)

### Day 1: Accounts & Workspace Setup (2 hours)
- [ ] Read [`2027-Job-Ready-Roadmap.md`](2027-Job-Ready-Roadmap.md) Sections 1–3
- [ ] Create free learning accounts (Projects 1–4 run 100% locally without paid accounts; external platforms below are optional or for free KQL/SPL study):
  - **Microsoft Learn (SC-200 KQL Path — 100% Free):** https://learn.microsoft.com/en-us/training/paths/sc-200-utilize-kql-for-azure-sentinel/
  - **Splunk Education (Free courses + Splunk Free):** https://www.splunk.com/en_us/training.html
  - **TryHackMe *(Optional / Project 5)*:** https://tryhackme.com/
  - **LetsDefend *(Optional browser practice)*:** https://letsdefend.io/
  - **CyberDefenders *(Optional browser practice)*:** https://cyberdefenders.org/
- [ ] Set up your portfolio folder structure:
  ```text
  soc-portfolio-2027/
  ├── 01-home-lab/
  ├── 02-network-traffic-investigation/
  ├── 03-windows-account-compromise/
  └── ... (all 10 portfolio projects)
  ```

### Day 2–4: Phase 1 Packet & OS Baseline (6–8 hours)
- [ ] Install **Wireshark** and **Nmap** (or use TryHackMe browser labs if on 8 GB RAM)
- [ ] Capture and inspect DNS, TCP 3-way handshake, and HTTP traffic
- [ ] Complete Phase 1 Mastery Test: explain step-by-step what happens at the network level when visiting a website and identify the packets

### Day 5–7: Phase 2 First 20 Alerts (6–8 hours)
- [ ] Open [`templates/Project-1-Template.md`](templates/Project-1-Template.md)
- [ ] Triage and classify your first **20 simulated local security alerts** inside your Home Lab (Windows Event Logs/Sysmon, Linux `auth.log`, Wazuh/Splunk Free — TP vs. FP, severity, escalation rationale)
- [ ] Save **redacted** screenshots and write investigation notes in `triage-log.md`

---

## 🛠️ Platforms, Hardware & Budget Options (India & Global)

### Free / Zero-Cost Stack ($0 / ₹0)
- **Learning & Labs:** Microsoft Learn (`$0`), CyberDefenders (`$0` free tier), LetsDefend (`$0` starter tier), TryHackMe (`$0` free rooms), Splunk Education (`$0` foundational courses)
- **Home Lab SIEM:** **Wazuh** (open-source), **Splunk Free** (local lab), **Microsoft Sentinel** (Azure free trial / sandbox)
- **Networking & Endpoint Tools:** Wireshark, Nmap, Sysmon, Process Explorer, Autoruns, CyberChef, VirusTotal / AbuseIPDB / URLhaus free APIs

### Optional Paid Upgrades (Only If Budget Fits)
- **TryHackMe Premium:** Helpful for structured SOC Level 1 & SIEM rooms
- **Certifications (Priority Order):** CompTIA Security+ → BTL1 → Microsoft SC-200 → *(optional later: Splunk Power User, CySA+, HTB CDSA)*

### Hardware Reality Check
- **Recommended:** 16 GB RAM min (32 GB preferred), 150–250 GB free SSD, 4–8 CPU cores, VirtualBox/VMware, Windows + Ubuntu + Wazuh
- **8 GB RAM Machine:** Projects 1–4 run locally on 8 GB RAM (one lightweight VM at a time, Windows Event Viewer/Sysmon, local `.eml`/`.evtx` files); optionally supplement with browser-based labs (TryHackMe, LetsDefend, CyberDefenders, cloud trials) — do not let hardware stop you from starting.

---

## 📈 Progress Tracker Template

Copy this into your personal notes to track Phases 1–10 and Portfolio 0/10:

```markdown
# SOC Analyst 2027 Progress Tracker

## Curriculum Phases (600 Hours Target)
- [ ] Phase 1: IT & Networking Foundations (60h)
- [ ] Phase 2: Cybersecurity & SOC Fundamentals (35h)
- [ ] Phase 3: Windows, Linux & Identity Security (55h)
- [ ] Phase 4: SIEM & Log Investigation — SPL & KQL (80h)
- [ ] Phase 5: Endpoint & Network Detection (55h)
- [ ] Phase 6: Threat Intel & Incident Response (60h)
- [ ] Phase 7: Cloud Security Operations — Entra ID & AWS (45h)
- [ ] Phase 8: Threat Hunting & Detection Engineering — Sigma/YARA (45h)
- [ ] Phase 9: Python & SOC Automation — SOAR/n8n/Shuffle (45h)
- [ ] Phase 10: AI-Powered SOC & AI Security (55h)
- [ ] Stage 11: Capstone & Interview Preparation (65h)

## Portfolio Projects (0/10)
- [ ] 1. Enterprise SOC home lab
- [ ] 2. Network traffic investigation
- [ ] 3. Windows account compromise investigation
- [ ] 4. Splunk detection dashboard
- [ ] 5. Phishing email investigation
- [ ] 6. Endpoint malware alert investigation
- [ ] 7. Cloud identity incident investigation
- [ ] 8. Sigma detection rule repository
- [ ] 9. Python IOC enrichment and SOAR workflow
- [ ] 10. AI-powered SOC copilot
```

---

## 🚨 Common Mistakes to Avoid (2027 Edition)

1. ❌ **Skipping fundamentals to rush into AI** → AI tools fail when you cannot verify TCP/IP, DNS, Windows Event IDs, or SPL/KQL yourself.
2. ❌ **Watching videos without labs** → Follow the **50% practical labs** allocation.
3. ❌ **Publishing unredacted data** → Never upload real organizational logs, API keys, passwords, or PII to GitHub.
4. ❌ **Collecting random certifications** → Build the portfolio first; prioritize high-ROI certs (`Security+`, `BTL1`, `SC-200`) based on budget and target market.
5. ❌ **Waiting for 100% completion before applying** → Apply as soon as you can pass L1 triage/investigation scenarios cleanly.

---

## ✅ Minimum Viable Portfolio for L1 Applications

Before applying to **SOC Analyst L1 / Junior Cybersecurity Analyst / MDR Analyst** roles:
- ✅ Solid Phase 1–6 command (networking, Windows/Linux logs, SPL/KQL basics, phishing & endpoint triage)
- ✅ 3–5 detailed GitHub project write-ups (redacted screenshots, queries, MITRE ATT&CK mapping, findings)
- ✅ Updated resume with metric-driven SOC bullets & LinkedIn profile
- ✅ Ability to pass the core L1 items in the [16-Competency Checklist](2027-Job-Ready-Roadmap.md#9-when-will-you-actually-be-job-ready-16-competencies)

**Ready? Open [`2027-Job-Ready-Roadmap.md`](2027-Job-Ready-Roadmap.md) and start Phase 1 + [`templates/Project-1-Template.md`](templates/Project-1-Template.md) today!**
