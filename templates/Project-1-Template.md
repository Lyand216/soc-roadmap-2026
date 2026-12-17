# Project 1: Local Home-Lab SOC Alert Monitoring & Triage

> **Legal & Ethical Notice:** Generate simulated attack telemetry strictly inside your own isolated local home lab VMs. Never scan, probe, or trigger security alerts on networks or systems you do not own or have explicit written authorization to test.

---

## Project Overview

Build core Tier-1 SOC analyst investigation muscle inside a **100% free local home lab** — without relying on paid SaaS training subscriptions. Using local **Windows Event Logs + Sysmon**, **Linux authentication logs**, and an open-source or free SIEM (**Wazuh** or **Splunk Free**), you will generate safe benign test events, run structured alert triage, separate true positives from false positives, enrich indicators, and write escalation-ready incident case studies.

This project builds the foundational investigation baseline for **Phase 2 (Cybersecurity & SOC Fundamentals)** and **Phase 3/4 (Logs & SIEM)** of the [2027 Job-Ready Roadmap](../2027-Job-Ready-Roadmap.md).

---

## Learning Objectives

- Master the Tier-1 alert triage workflow (True Positive, False Positive, Benign Positive)
- Inspect and correlate local Windows Security / Sysmon logs and Linux `/var/log/auth.log`
- Query authentication, process-creation, and persistence events in a local SIEM (Wazuh or Splunk Free)
- Enrich suspicious indicators (IPs, domains, file hashes) safely using VirusTotal, AbuseIPDB, and CyberChef
- Map observed host/network activity to MITRE ATT&CK and write structured escalation reports

---

## Lab Environment & Free Tools ($0 / ₹0)

Choose the option that matches your machine's RAM:

| Lab Option | Hardware Fit | Local Components |
|---|---|---|
| **Full Home-Lab SIEM** *(Recommended)* | 16 GB+ RAM | VirtualBox/VMware · **Wazuh** (or **Splunk Free**) + 1 Windows 10 VM + 1 Ubuntu VM |
| **Lightweight Single-VM / Host Lab** | 8 GB RAM | Single Windows VM (Event Viewer + Sysmon) **or** single Ubuntu VM + local Splunk Free / log files |

**Core Free Utilities:**
- **Log & Endpoint Visibility:** Windows Event Viewer, Sysmon (with community config such as SwiftOnSecurity `sysmonconfig-export.xml`), PowerShell `Get-WinEvent`, Linux `journalctl` / `/var/log/auth.log`
- **Local SIEM (Optional/Recommended):** Wazuh (all-in-one VM or container) or Splunk Free
- **Enrichment & Decoding:** CyberChef (local or web), VirusTotal, AbuseIPDB, URLhaus
- **Frameworks:** MITRE ATT&CK, Cyber Kill Chain, NIST SP 800-61

---

## Competency-Based Execution Plan

> *Progress by **demonstrated skill**, not a fixed calendar. Move to the next milestone only after completing the practical verification checks.*

### Milestone 1: Local Telemetry Setup & Baseline

#### 1.1 Enable High-Value Local Logs
On your **Windows lab VM** (Administrator PowerShell):
1. Verify Security auditing for Logon/Logoff, Process Creation, and Account Management is enabled (`auditpol /get /category:*`).
2. Install **Sysmon** (`Sysmon64.exe -accepteula -i sysmonconfig.xml`) so you capture full command lines and parent-child process trees (Event ID `1`), network connections (Event ID `3`), and file creation (Event ID `11`).
3. Verify events are recording:
   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4688} -MaxEvents 10 |
     Format-List TimeCreated, Id, Message
   Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 5 |
     Format-List TimeCreated, Message
   ```

On your **Ubuntu lab VM**:
```bash
sudo tail -n 20 /var/log/auth.log
sudo journalctl -u ssh -n 20 --no-pager
```

*(If running Wazuh or Splunk Free locally, enroll this VM as an agent/forwarder so events stream into your local SIEM dashboard.)*

#### 1.2 Document Your "Known-Good" Baseline
Before investigating anomalies, write down what normal looks like on your lab VM:
- Normal interactive logon types (`LogonType 2` interactive, `3` network, `10` RDP)
- Normal background processes (`explorer.exe`, `svchost.exe`, browser updates)
- Normal local admin usernames and scheduled tasks

---

### Milestone 2: Safe Telemetry Generation & 5-Step Triage SOP

Generate **20+ realistic local alerts/events** across four SOC categories safely inside your isolated VM (then clean up every test artifact).

#### Scenario A: Brute-Force vs. User Mistype (`Event ID 4625` / Linux `Failed password`)
1. From a second lab VM (or localhost SSH test), deliberately fail 6–10 login attempts against a test account (`labuser`) — simulate one scenario as 2 typos followed by a successful `4624`, and another as 12 rapid failures within 60 seconds.
2. Inspect in PowerShell / Linux / SIEM:
   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 15 |
     Select-Object TimeCreated, Id, @{N='Summary';E={($_.Message -split "`n")[0]}}
   ```
   ```bash
   sudo grep -i "Failed password" /var/log/auth.log | tail -n 15
   ```
   ```spl
   # Equivalent local Splunk SPL starter query
   index=windows EventCode=4625 | stats count by user, src_ip | where count > 5 | sort - count
   ```
3. **Triage distinction:** Compare the 2-typo event (Benign Positive / user error) vs. rapid automated failures (True Positive simulation requiring IP block & account lockout review).

#### Scenario B: Encoded PowerShell Execution (`Event ID 4688` / Sysmon `1`)
1. Run a **harmless** encoded command on your Windows VM (`Write-Output 'SOC Lab Test'`):
   ```powershell
   powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAFMATwBDACAATABhAGIAIABUAGUAcwB0ACcA
   ```
2. Pivot into **Sysmon Event ID `1`** (or Security `4688`):
   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 10 |
     Where-Object { $_.Message -match 'EncodedCommand' } | Format-List TimeCreated, Message
   ```
3. Copy the Base64 string, decode it in **CyberChef** (`From Base64` → `Decode text: UTF-16LE`), and verify the parent process (`ParentImage`), user context, and whether it spawned any outbound network connections (Sysmon Event ID `3`).

#### Scenario C: Scheduled Task Persistence & Account Creation (`Event ID 4698` / `4720`)
1. Create a benign test scheduled task and immediately inspect the audit log, then remove it:
   ```powershell
   schtasks /create /tn "SOCLabTestTask" /tr "cmd.exe /c echo test" /sc once /st 23:59
   Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4698} -MaxEvents 5 | Format-List TimeCreated, Message
   schtasks /delete /tn "SOCLabTestTask" /f
   ```
2. Practice verifying change context: was this scheduled task tied to a known maintenance task or created right after suspicious shell activity?

#### Scenario D: Local Phishing Header & IOC Inspection
1. Export or create sanitized sample `.eml` header test files in your lab folder (using RFC 5737 documentation IPs like `203.0.113.x` and safe dummy/defanged domains like `example[.]com`).
2. Inspect `From:`, `Return-Path:`, `Reply-To:`, `Received:` hops, and `Authentication-Results:` (`SPF`, `DKIM`, `DMARC`).
3. Practice defanging IOCs (`hxxp://`, `[.]`) and checking how you would query indicators against VirusTotal, AbuseIPDB, and URLhaus.

#### Mandatory 5-Step Triage SOP (Apply to Every Alert)
1. **Alert Review (2 min):** Title, timestamp, source IP/host, target user/asset, raw event ID.
2. **Initial Hypothesis (1 min):** Ask *"Could this match expected admin/user behavior?"*
3. **Evidence Pivot (5–10 min):** Correlate **Authentication** (`4624`/`4625`/`4740`) + **Process Tree** (`Sysmon 1` / `4688`) + **Network** (`Sysmon 3` / firewall/proxy) + **Threat Intel** enrichment.
4. **Classification & Severity (2 min):**
   - **True Positive (Malicious):** Confirmed unauthorized/malicious behavior → escalate & contain.
   - **False Positive:** Benign activity misidentified due to overly broad rule → close & document tuning note.
   - **Benign Positive:** Authorized admin test / lab simulation → close with verification reference.
5. **Documentation (3 min):** Record every alert in `triage-log.md`.

---

### Milestone 3: Multi-Stage Attack Chain Reconstruction & Case Reports

Link related local events into a complete kill-chain timeline rather than treating alerts in isolation:

1. **Chronological Timeline:** Reconstruct `Initial Trigger` → `Execution (PowerShell/Shell)` → `Persistence (Scheduled Task/User)` → `Discovery/Outbound Attempt`.
2. **MITRE ATT&CK Mapping:** Tag exact techniques (e.g., `T1110` Brute Force, `T1059.001` PowerShell, `T1053.005` Scheduled Task, `T1566` Phishing, `T1078` Valid Accounts).
3. **Containment Recommendations:** Specify host isolation, credential reset, session/token revocation, scheduled task removal, and firewall/IOC blocking.
4. **Top 3 Portfolio Case Write-Ups:** Produce polished, redacted case studies covering:
   - 1 Brute-force / Account compromise triage
   - 1 Suspicious encoded PowerShell + persistence investigation
   - 1 Phishing `.eml` header & IOC investigation

---

## Evidence to Capture

### Portfolio Artifacts Checklist
- [ ] Screenshot of local SIEM dashboard or Windows Event Viewer / Sysmon filtered query results (redacted)
- [ ] `triage-log.md` containing **20+ documented local alert investigations** (mix of TP, FP, Benign Positive)
- [ ] **3 complete Incident Case Write-Ups** (brute force, encoded PowerShell/persistence, phishing header analysis)
- [ ] CyberChef Base64 decode proof + MITRE ATT&CK mapping table
- [ ] IOC summary table (defanged domains, documentation/lab IPs, SHA256 hashes)

### Sensitive Data Handling
**ALWAYS REDACT BEFORE PUBLISHING TO GITHUB:**
- Real hostnames, usernames, or email addresses (replace with `lab-win10`, `analyst@example.com`)
- Real public/home IPs (replace with RFC 5737 test ranges `192.0.2.x`, `198.51.100.x`, `203.0.113.x`, or private `192.168.56.x`)
- Any API keys, passwords, or SIEM enrollment tokens

---

## Triage Log Template

Save as `01-Local-SOC-Alert-Monitoring/triage-log.md`:

```markdown
# Local SOC Alert Triage Log

## Alert #1
**Date:** 2027-01-10
**Alert Title:** Multiple Failed SSH / Windows Logon Attempts (Event ID 4625)
**Severity:** High
**Source IP:** 192.168.56.30 (isolated lab attacker VM)
**Target:** labuser@lab-win10

**Hypothesis:** Automated password-guessing attempt against lab host.

**Evidence:**
- 18 failed logon events (`EventCode=4625`, LogonType 3) within 45 seconds
- Followed by 0 successful logons (`4624`)
- No scheduled maintenance or authorized testing logged for source IP

**Classification:** True Positive (Simulated Attack)
**MITRE ATT&CK:** T1110 (Brute Force)
**Action Taken:** Documented escalation, verified account lockout status, recommended rate-limiting / MFA / firewall rule
**Time to Triage:** 8 minutes

---

## Alert #2
[Repeat for 20+ triaged local alerts...]
```

---

## Case Write-Up Template

For your top 3 investigations, create standalone incident reports:

```markdown
# Case: Encoded PowerShell Execution & Scheduled Task Persistence

## Executive Summary
Investigated suspicious PowerShell execution using `-EncodedCommand` on `lab-win10`, followed by creation of an unauthorized scheduled task. Reconstructed the process tree from Sysmon telemetry, decoded the payload, confirmed scope was isolated to one endpoint, and verified complete remediation.

## Timeline
- **10:12:04 UTC:** `cmd.exe` spawned `powershell.exe -EncodedCommand ...` (Sysmon Event ID 1)
- **10:12:09 UTC:** Scheduled task `SOCLabTestTask` registered (`Security Event ID 4698`)
- **10:14:30 UTC:** Local SIEM / Event Log triage initiated
- **10:25:00 UTC:** Payload decoded, scope verified, persistence artifact removed

## Investigation Steps
1. Queried Sysmon Event ID `1` and Security Event ID `4688` to inspect parent-child process chain (`explorer.exe` → `cmd.exe` → `powershell.exe`).
2. Extracted Base64 payload and decoded UTF-16LE text in CyberChef.
3. Checked Security Event ID `4698` for newly created scheduled tasks within +/- 5 minutes.
4. Inspected Sysmon Event ID `3` for unexpected outbound network connections.
5. Correlated authentication logs (`4624`/`4625`) to verify whether lateral movement or privilege abuse occurred.

## Indicators & Artifacts
| Type | Value | Description |
|------|-------|-------------|
| Process | `powershell.exe -NoProfile -EncodedCommand ...` | Obfuscated command execution |
| Persistence | `SOCLabTestTask` | Scheduled task created immediately after shell launch |
| Source Host | `lab-win10` (`192.168.56.12`) | Affected isolated lab endpoint |

## MITRE ATT&CK Mapping
- **T1059.001:** Command and Scripting Interpreter: PowerShell
- **T1027:** Obfuscated Files or Information (Base64 encoded command)
- **T1053.005:** Scheduled Task/Job: Scheduled Task

## Containment & Remediation
- Terminated unauthorized child process if active
- Deleted persistence task (`schtasks /delete /tn "SOCLabTestTask" /f`)
- Verified no secondary user accounts (`4720`) or outbound C2 sockets remained

## Lessons Learned & Detection Tuning
- Alerting on `-EncodedCommand` combined with `4698` scheduled task creation within a 5-minute window produces high-confidence behavioral detection with low false positives.
```

---

## Resume Bullets

Copy and customize with your exact verified lab metrics:

### Version 1: Hands-On Alert Triage & Log Analysis
> **Local SOC Alert Monitoring & Triage Home Lab**  
> - Built a local SOC monitoring lab using Windows Security Event Logs, Sysmon telemetry, Linux `auth.log`, and local SIEM queries (Wazuh/Splunk Free) to triage 20+ simulated brute-force, PowerShell, persistence, and phishing alerts  
> - Reconstructed multi-stage attack timelines across authentication (`4624`/`4625`), process-creation (`4688`/Sysmon `1`), and scheduled task (`4698`) logs, decoding obfuscated payloads with CyberChef and mapping behaviors to MITRE ATT&CK  
> - Authored structured escalation reports and a standardized 5-step triage SOP separating true positives from benign administrative activity  

### Version 2: Endpoint & SIEM Investigation Focus
> **Tier-1 SOC Investigation & Incident Documentation Project**  
> - Investigated host-level security incidents using PowerShell `Get-WinEvent`, Sysmon parent-child process correlation, and email header analysis (`SPF`/`DKIM`/`DMARC`)  
> - Enriched suspicious indicators via VirusTotal and AbuseIPDB while documenting root cause, blast radius, and containment actions in repeatable incident reports  

### Version 3: Operations & Tuning Mindset
> **Security Operations Triage & False-Positive Analysis Lab**  
> - Evaluated authentication, PowerShell, and persistence telemetry against documented system baselines to reduce false-positive escalations across simulated alert queues  
> - Identified behavioral correlation opportunities (encoded PowerShell paired with scheduled task creation) to improve detection precision and triage consistency  

---

## Interview Talking Points

### Question: "Walk me through how you investigate a suspicious PowerShell alert."

**STAR Method Answer:**

**Situation:**  
"In my local SOC home lab, I monitored Windows Security and Sysmon logs for suspicious command-line activity and flagged an execution of `powershell.exe` using the `-EncodedCommand` parameter."

**Task:**  
"My goal was to verify whether the command was benign administrative automation or unauthorized malicious execution, check for persistence or network activity, and document containment steps."

**Action:**  
"First, I inspected Sysmon Event ID `1` and Security Event ID `4688` to examine the full command line, user context, and parent process (`ParentImage`). Next, I decoded the UTF-16LE Base64 payload in CyberChef to determine exact intent. I then pivoted across a +/- 10-minute window into Sysmon Event ID `3` for outbound network connections, Security Event ID `4698` for scheduled task creation, and `4624`/`4625` for suspicious logons, mapping each finding to MITRE ATT&CK (`T1059.001`, `T1027`, `T1053.005`)."

**Result:**  
"By combining parent-process context, payload decoding, and persistence correlation rather than guessing from the alert title alone, I confirmed the full execution chain, documented cleanup steps, and wrote an incident report with a detection-tuning note."

---

### Question: "How do you prioritize alerts in a busy SOC?"

**Strong Answer:**  
"I combine initial severity with **context, asset criticality, and kill-chain stage**:
1. **Verify vs. trust blindly:** Check whether the alert shows genuine malicious behavior or a noisy signature.
2. **Context & correlation:** Two failed logons (`4625`) followed by a normal interactive logon (`4624`) is usually a user mistype; 20 rapid `4625` events from an unfamiliar IP or `4688` encoded PowerShell spawning from Office/Word jumps immediately in priority.
3. **Asset criticality:** Domain controllers, identity servers, and privileged accounts take precedence over isolated test hosts.
4. **Kill-chain progression:** Active execution, credential access, or lateral movement outranks initial low-level reconnaissance."

---

### Question: "How do you distinguish a true positive from a false positive or benign positive?"

**Strong Answer:**  
"A **true positive** confirms unauthorized or malicious activity; a **false positive** fires on completely normal behavior due to an overly broad rule; and a **benign positive** reflects authorized activity (such as a scheduled admin script or authorized security test) that legitimately matched the rule condition. I validate by checking parent-child process trees, user identity/role, change-ticket or baseline history, and external threat intelligence before closing or escalating."

---

## Skills Developed Checklist

**Technical Skills:**
- [ ] Windows Security Event IDs (`4624`, `4625`, `4688`, `4698`, `4720`, `4740`) & Sysmon (`1`, `3`, `11`)
- [ ] Linux authentication log inspection (`/var/log/auth.log`, `journalctl`)
- [ ] PowerShell `Get-WinEvent` & basic local SIEM log pivoting (Wazuh / Splunk Free)
- [ ] Base64 decoding with CyberChef & IOC defanging/enrichment
- [ ] Email header triage (`SPF`, `DKIM`, `DMARC`, `Received` hops)
- [ ] Incident timeline reconstruction & structured report writing

**Frameworks & Methodologies:**
- [ ] 5-step alert triage SOP (TP / FP / Benign Positive classification)
- [ ] MITRE ATT&CK technique mapping
- [ ] Cyber Kill Chain & NIST SP 800-61 incident handling lifecycle

---

## Common Mistakes to Avoid

1. **Jumping to conclusions from the alert title alone:** Always inspect the raw event, parent process, and surrounding +/- 5–10 minute window.
2. **Skipping a baseline:** Without knowing normal processes and logon types on your lab VM, everything looks suspicious.
3. **Leaving test artifacts behind:** Clean up any benign test scheduled tasks, test accounts, or scripts after capturing evidence.
4. **Publishing unredacted logs or real IPs:** Always sanitize usernames, hostnames, and external IPs before pushing write-ups to GitHub.
5. **Overlooking benign positives:** Learn to distinguish authorized admin scripts from attacks rather than classifying everything as a binary TP/FP.

---

## Next Steps

1. **Deepen Email Forensics:** Move to [`Project-2-Template.md`](Project-2-Template.md) for dedicated phishing & BEC header/payload investigations.
2. **Scale Local SIEM & NIDS:** Combine this triage workflow with [`Project-3-Template.md`](Project-3-Template.md) (SIEM Incident Response) and [`Project-20-Template.md`](Project-20-Template.md) (Suricata IDS + Wazuh Monitoring).
3. **Add Velociraptor Endpoint Hunting:** Try [`Project-19-Template.md`](Project-19-Template.md) to query live processes and sockets across Windows and Linux endpoints.

---

[⬅️ Back to Main Roadmap](../README.md) • [🎯 2027 Master Curriculum](../2027-Job-Ready-Roadmap.md) • [📄 MIT License](../LICENSE)
