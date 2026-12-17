# Project 3: Local Home-Lab SIEM & EDR Incident Response

> **Legal & Ethical Notice:** Replay attack logs and execute adversary simulations strictly inside your own isolated local lab VMs. Never scan, exploit, or ingest unauthorized telemetry from external networks.

---

## Project Overview

Conduct full-cycle incident investigations inside a **100% free local SIEM & EDR home lab**. Using **Splunk Free** or **Wazuh / Elastic Stack** paired with **Windows Security + Sysmon telemetry** (and optionally **Velociraptor** from [Project 19](Project-19-Template.md) and **Suricata** from [Project 20](Project-20-Template.md)), you will write **SPL** and **KQL** investigation queries, correlate multi-stage attacks, trace parent-child process trees, author custom detection rules, and produce formal incident response reports.

This project maps directly to **Phase 4 (SIEM & Log Analysis)** and **Phase 6 (Threat Intelligence & Incident Response)** of the [2027 Job-Ready Roadmap](../2027-Job-Ready-Roadmap.md).

---

## Learning Objectives

- Ingest and normalize Windows Security, Sysmon, and authentication logs in a local SIEM (`Splunk Free` or `Wazuh`/`Elastic`)
- Write independent **Splunk SPL** and **KQL** (Microsoft Sentinel / Elastic) investigation queries
- Reconstruct multi-stage attacks across authentication, process creation (`4688`/Sysmon `1`), network (`Sysmon 3`), and persistence (`4698`/Sysmon `13`) logs
- Trace parent-child process trees and decode obfuscated PowerShell commands
- Author and validate 3–5 custom SIEM detection rules against your local lab dataset
- Write formal NIST SP 800-61 incident response reports with containment, eradication, and recovery plans

---

## Local Lab Environment & Free Tools ($0 / ₹0)

- **SIEM Options (pick one):**
  - **Splunk Free** (local VM/host, up to 500 MB/day indexing — ideal for practicing SPL + dashboards)
  - **Wazuh / Elastic Stack** (open-source SIEM/XDR in local VM)
  - **Microsoft Sentinel KQL Practice:** Practice KQL syntax via [Microsoft Learn SC-200](https://learn.microsoft.com/en-us/training/paths/sc-200-utilize-kql-for-azure-sentinel/) or Azure free trial alongside local SPL
- **Telemetry Sources:**
  - Windows 10/11 lab VM with **Security Auditing** + **Sysmon** (Event IDs `1`, `3`, `7`, `10`, `11`, `13`)
  - Optional open-source benign attack replay datasets (e.g., Splunk Attack Data / EVTX-ATTACK-SAMPLES imported offline into your local Splunk Free instance)
  - Ubuntu lab VM (`/var/log/auth.log` + optional Suricata `eve.json` from [Project 20](Project-20-Template.md))
- **Frameworks:** NIST SP 800-61 IR Lifecycle, MITRE ATT&CK, Cyber Kill Chain

---

## Competency-Based Execution Plan

> *Progress by **demonstrated skill**, not a fixed calendar. Advance only after validating each query and timeline against your local SIEM data.*

### Milestone 1: Local SIEM Ingestion & Core SPL/KQL Fluency

1. Install **Splunk Free** (or **Wazuh/Elastic**) in your local home lab and ingest Windows Security + Sysmon logs (plus any open-source `.evtx` attack sample datasets if running an 8 GB RAM host).
2. Master core **Splunk SPL** patterns and build a personal `spl-kql-cheatsheet.md`:
   ```spl
   # Successful logons
   index=windows sourcetype=WinEventLog:Security EventCode=4624
   | table _time, user, src_ip, Logon_Type, ComputerName

   # Failed logon aggregation
   index=windows EventCode=4625
   | stats count by user, src_ip
   | where count > 5
   | sort - count

   # Timeline visualization for a target user
   index=windows user="labuser"
   | timechart count by EventCode
   ```
3. Practice parallel **Microsoft Sentinel KQL** equivalents (note exact table/column names depend on your connector):
   ```kql
   SecurityEvent
   | where EventID == 4625
   | summarize FailedAttempts=count() by TargetUserName, IpAddress, bin(TimeGenerated, 15m)
   | where FailedAttempts > 5
   | sort by FailedAttempts desc
   ```

---

### Milestone 2: Scenario #1 — Brute Force & Account Compromise

Simulate or replay failed RDP/SMB/SSH login bursts followed by a successful authentication and discovery commands inside your isolated lab VM.

1. **Initial Scope:**
   ```spl
   index=windows (EventCode=4624 OR EventCode=4625)
   | stats count by EventCode, user, src_ip, Logon_Type
   | sort - count
   ```
2. **Pivot on Suspect IP & Check Success:**
   ```spl
   index=windows src_ip="192.168.56.30" (EventCode=4625 OR EventCode=4624)
   | table _time, EventCode, user, Logon_Type, ComputerName
   | sort _time
   ```
   Verify: how many failures occurred before success, which account succeeded, and what `Logon_Type` (`3` network vs. `10` RDP) was used?
3. **Post-Compromise Discovery Commands (`4688` / Sysmon `1`):**
   ```spl
   index=sysmon EventCode=1 user="compromised_user"
   | table _time, Image, CommandLine, ParentImage
   ```
   Look for reconnaissance (`whoami`, `net user`, `ipconfig`, `nltest`) and lateral movement tools.
4. **Map to MITRE ATT&CK:** `T1110.001` (Brute Force), `T1078` (Valid Accounts), `T1087` (Account Discovery), `T1033` (System Owner/User Discovery).

---

### Milestone 3: Scenario #2 — Encoded PowerShell & Persistence Tree

Focus on **Sysmon Event IDs**: `1` (Process Creation), `3` (Network Connection), `7` (Image Load), `11` (File Create), and `13` (Registry Modification).

1. **Locate Encoded Execution:**
   ```spl
   index=sysmon EventCode=1 Image="*powershell.exe" CommandLine="*EncodedCommand*"
   | table _time, User, ParentImage, CommandLine
   ```
2. **Decode Payload:** Extract the Base64 string and decode as UTF-16LE in **CyberChef** or PowerShell (`[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("<b64>"))`).
3. **Correlate Outbound Network & Persistence:**
   ```spl
   # Network connections from PowerShell
   index=sysmon EventCode=3 Image="*powershell.exe"
   | table _time, DestinationIp, DestinationPort, ComputerName

   # Registry Run keys & Scheduled Tasks
   index=sysmon EventCode=13 TargetObject="*\\CurrentVersion\\Run*"
   index=windows EventCode=4698
   ```
4. **Draw the Process Tree:**
   ```text
   explorer.exe / cmd.exe
     └─> powershell.exe -NoProfile -EncodedCommand ...
           └─> schtasks.exe /create ... (persistence)
   ```

---

### Milestone 4: Scenario #3 — Lateral Movement Simulation & Custom SIEM Detections

1. **Investigate Simulated Lateral Movement & Staging Logs** (using safe authorized lab simulations or public EVTX replay datasets):
   ```spl
   # SMB admin share access (C$ / ADMIN$)
   index=windows EventCode=5145 ShareName="\\\\*\\C$"

   # Suspicious PsExec / WMIC / service creation
   index=windows EventCode=7045 OR (index=sysmon EventCode=1 (Image="*psexec*" OR Image="*wmic*"))

   # Unusual access to LSASS (validate against baseline!)
   index=sysmon EventCode=10 TargetImage="*lsass.exe"
   | where SourceImage!="C:\\Windows\\System32\\svchost.exe"
   ```
2. **Author & Test 3–5 Custom Detection Rules in Local SIEM:**
   - Rule 1: Failed-logon burst (`> 10` failures in 5 minutes from a single source IP)
   - Rule 2: Office / browser spawning `cmd.exe` or `powershell.exe`
   - Rule 3: Encoded PowerShell followed by `4698` scheduled task creation
   - Rule 4: Non-standard `Sysmon 10` access to `lsass.exe`
   - Rule 5: Suspicious Run key modification (`Sysmon 13`)

   **Elastic / KQL Alert Equivalent Example:**
   ```kql
   event.code: "10" and winlog.event_data.TargetImage: "*lsass.exe" and not winlog.event_data.SourceImage: "C:\\Windows\\System32\\svchost.exe"
   ```
   *(Field names vary by Winlogbeat/Elastic/Sentinel schema — inspect one sample document first!)*

---

## Evidence to Capture

### Portfolio Artifacts Checklist
- [ ] Redacted Splunk/Wazuh/Elastic query screenshots showing brute-force, PowerShell, and persistence detections
- [ ] `spl-kql-cheatsheet.md` with tested SPL and KQL queries
- [ ] **3 complete Incident Response Reports** (using the template below)
- [ ] Visual process tree diagram & MITRE ATT&CK mapping table
- [ ] **3–5 documented custom SIEM rules** (logic, required telemetry, false positives observed in lab)

---

## Incident Report Template

Create: `03-Incident-Response-Sim/incident-report-IR-2027-001.md`

```markdown
# Incident Response Report: RDP Brute Force & Post-Compromise Activity

## Incident Metadata
- **Incident ID:** IR-2027-001
- **Date Detected:** 2027-01-XX 14:30 UTC
- **Analyst:** [Your Name]
- **Severity:** High
- **Status:** Contained & Remediated (Lab Simulation)

---

## Executive Summary
An isolated lab endpoint (`WORKSTATION-05`) experienced rapid failed authentication attempts from `192.168.56.30`, followed by a successful logon and local discovery commands. Correlation across Windows Security and Sysmon logs reconstructed the full timeline, confirmed scope was confined to one host, and verified containment steps.

---

## Timeline of Events (UTC)
| Time | Phase | Event Description | Evidence Source |
|---|---|---|---|
| 14:23:05 | Credential Access | Rapid failed logon burst (`18` attempts) | Security `4625` |
| 14:28:42 | Initial Access | Successful logon (`LogonType 10`) | Security `4624` |
| 14:29:15 | Discovery | Executed `whoami` and `net user` | Sysmon `1` / Security `4688` |
| 14:32:10 | Persistence | Test scheduled task registered | Security `4698` |
| 14:40:00 | Containment | Account disabled, task deleted, firewall rule applied | Lab response log |

---

## MITRE ATT&CK Mapping
- **T1110.001:** Brute Force — Password Guessing (`EventCode 4625`)
- **T1078:** Valid Accounts (`EventCode 4624`)
- **T1033 / T1087:** Discovery (`whoami`, `net user`)
- **T1053.005:** Scheduled Task (`EventCode 4698`)

---

## Containment, Eradication & Recovery
1. Isolated `WORKSTATION-05` on the lab host-only segment and blocked source IP `192.168.56.30`.
2. Disabled affected test account, forced password reset, and verified MFA / lockout policy.
3. Removed test persistence artifacts (`4698` task) and verified no further anomalous processes (`Sysmon 1`) or outbound sockets (`Sysmon 3`).

---

## Root Cause & Recommendations
- **Root Cause:** Exposed remote logon service without account lockout or MFA.
- **Immediate Actions:** Restrict remote administration to VPN/jump host, enforce MFA, enable 5-attempt lockout policy, and deploy Sysmon + PowerShell Script Block Logging across endpoints.
```

---

## Resume Bullets

### Version 1: SIEM & EDR Investigation
> **Local SIEM & EDR Incident Response Home Lab**  
> - Ingested Windows Security and Sysmon telemetry into local Splunk Free / Wazuh to investigate simulated brute-force, encoded PowerShell, persistence, and lateral movement scenarios  
> - Authored SPL and KQL correlation queries linking authentication bursts (`4624`/`4625`), process trees (`4688`/Sysmon `1`), network sockets (Sysmon `3`), and scheduled tasks (`4698`)  
> - Produced full NIST SP 800-61 incident response reports mapping multi-stage timelines to MITRE ATT&CK (`T1110`, `T1078`, `T1059.001`, `T1053.005`)  

### Version 2: Detection Engineering & Tuning
> **SIEM Query & Detection Rule Development**  
> - Built and documented an SPL/KQL investigation cheatsheet and authored 5 custom behavioral detection rules covering credential bursts, suspicious Office child processes, and LSASS access  
> - Validated custom rules against local benign baselines and replay datasets to reduce false-positive noise and document telemetry prerequisites  

### Version 3: Incident Response Lifecycle
> **Full-Cycle SOC Incident Handling Lab**  
> - Executed end-to-end incident response workflows (detection → scoping → timeline reconstruction → containment → root cause analysis) across multi-host lab simulations  
> - Recommended layered hardening controls (MFA, account lockout, PowerShell logging, network segmentation) tied directly to observed attack paths  

---

## Interview Talking Points

### Question: "Describe how you correlate multiple log sources to investigate an incident in a SIEM."

**STAR Method Answer:**

**Situation:**  
"In my local Splunk/Sysmon incident response lab, an alert fired for a burst of failed RDP authentication events followed by a successful logon on a test workstation."

**Task:**  
"I needed to verify whether a compromise occurred, identify any post-login execution or persistence, determine lateral scope, and document containment."

**Action:**  
"I pivoted across three telemetry layers in SPL: first, I checked Windows Security `4625` and `4624` (`Logon_Type=10`) to isolate the source IP and exact compromise timestamp. Second, I queried Sysmon Event ID `1` around that timestamp for the affected user to trace parent-child processes, discovering discovery commands and an encoded PowerShell launch. Third, I correlated Sysmon Event ID `3` for outbound connections, Security `4698` for scheduled tasks, and `5145` for any admin share lateral movement, mapping each step to MITRE ATT&CK."

**Result:**  
"By pivoting across authentication, process, persistence, and network logs instead of stopping at the login alert, I produced a complete chronological timeline, verified scope stayed on a single host, and documented both immediate containment and a new detection rule."

---

### Question: "How do you use MITRE ATT&CK during an investigation?"

**Strong Answer:**  
"I use MITRE ATT&CK in three practical ways:
1. **Pivoting / Hypothesis generation:** When I confirm Execution (`T1059.001`), I immediately check Persistence (`T1053`), Credential Access (`T1003`), and Lateral Movement (`T1021`).
2. **Standardized reporting:** Tagging exact technique IDs keeps incident timelines consistent across analysts and shifts.
3. **Detection gap analysis:** After closing a case, mapping techniques highlights which stages lacked telemetry or alerts so we can author targeted detection rules."

---

## Skills Developed Checklist

**Technical Skills:**
- [ ] Splunk SPL & KQL query authoring (`stats`, `timechart`, `table`, `where`, `summarize`)
- [ ] Windows Security (`4624`, `4625`, `4688`, `4698`, `5145`, `7045`) & Sysmon (`1`, `3`, `10`, `11`, `13`) analysis
- [ ] Parent-child process tree reconstruction & PowerShell UTF-16LE decoding
- [ ] Custom SIEM detection rule authoring & baseline validation
- [ ] Chronological timeline reconstruction & NIST SP 800-61 reporting

**Frameworks:**
- [ ] MITRE ATT&CK technique mapping
- [ ] Cyber Kill Chain & NIST Incident Response Lifecycle

---

## Common Mistakes to Avoid

1. **Tunnel vision on the initial alert:** Always check +/- 15 minutes around an anomalous login or process event.
2. **Hardcoding unverified schema field names:** Field names (`EventCode` vs `EventID`, `user` vs `TargetUserName`) vary across Splunk, Sentinel, Elastic, and Wazuh — always inspect one sample event first.
3. **Ignoring "boring" DNS and network logs:** Outbound C2 signals frequently show up in DNS/proxy/Suricata logs even when endpoint binaries evade basic signatures.
4. **Skipping baseline validation on custom rules:** Always test rules against normal administrative activity before enabling high-severity alerts.

---

## Next Steps

1. **Move to Project 4:** Open [`Project-4-Template.md`](Project-4-Template.md) for memory and PCAP digital forensics.
2. **Deepen Detection Rules:** Formalize your custom queries into Sigma rules in [`Project-6-Template.md`](Project-6-Template.md).
3. **Practice Live NIDS Telemetry:** Combine this SIEM workflow with [`Project-20-Template.md`](Project-20-Template.md) (Suricata IDS + Wazuh Monitoring).

---

[⬅️ Back to Main Roadmap](../README.md) • [🎯 2027 Master Curriculum](../2027-Job-Ready-Roadmap.md) • [📄 MIT License](../LICENSE)
