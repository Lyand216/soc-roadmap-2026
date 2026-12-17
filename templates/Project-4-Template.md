# Project 4: Local Home-Lab Ransomware & Memory/PCAP Forensics

> **Legal & Ethical Notice:** Conduct forensic analysis strictly on benign simulated telemetry, public sanitized DFIR datasets, or isolated air-gapped lab VMs that you own. **Never** run live ransomware binaries on a host OS or connected network.

---

## Project Overview

Conduct multi-source digital forensics and incident response (DFIR) inside a **100% free local analysis VM**. Using **Volatility 3** (memory forensics), **Wireshark / `tshark`** (network PCAP analysis), and **Windows Event Log (`.evtx`)** parsing tools, you will preserve evidence integrity with cryptographic hashes, inspect process/network/command-line artifacts in RAM, reconstruct an attack timeline, extract IOCs, and write a comprehensive DFIR report.

This project supports **Phase 5 (EDR & Network Security Monitoring)** and **Phase 6 (Threat Intelligence & Incident Response)** of the [2027 Job-Ready Roadmap](../2027-Job-Ready-Roadmap.md).

---

## Learning Objectives

- Preserve digital evidence integrity using SHA256 verification and read-only working copies
- Analyze Windows memory images using **Volatility 3** (`windows.info`, `windows.pslist`, `windows.pstree`, `windows.netscan`, `windows.cmdline`, `windows.dumpfiles`)
- Parse exported Windows Event Logs (`.evtx`) for initial access, persistence (`4698`, `7045`), and evasion (`1102`, `4719`)
- Inspect PCAP captures in **Wireshark** and **`tshark`** for HTTP/DNS C2 beacons, suspicious TLS SNI, and large outbound transfers
- Correlate memory, event-log, and network artifacts into a single master timeline mapped to MITRE ATT&CK

---

## Local Lab Environment & Free Tools ($0 / ₹0)

### 1. Offline Analysis VM
Set up an **Ubuntu 22.04** analysis VM (or SANS SIFT Workstation) with 4–8 GB RAM and install:

```bash
# Volatility 3 (memory forensics)
git clone https://github.com/volatilityfoundation/volatility3.git
cd volatility3
pip3 install -r requirements.txt
python3 vol.py -h

# Wireshark / tshark (PCAP analysis)
sudo apt update && sudo apt install -y wireshark tshark
```

Additional free analysis utilities:
- **Log & Artifact Parsing:** Windows Event Viewer / PowerShell `Get-WinEvent -Path ...`, or open-source **Chainsaw** / `python-evtx`
- **File & String Inspection:** `sha256sum`, `strings`, Mandiant **FLOSS** (in an isolated analysis VM)

### 2. Where to Obtain Safe Local Forensic Artifacts (No Paid Subscriptions)
Choose either approach:
1. **Self-Generated Benign Lab Artifacts (Recommended):**
   - On an isolated Windows/Linux lab VM (Host-only network), run a **harmless** simulated attack chain (e.g., benign scheduled task creation, benign HTTP beacon script to a local Python listener, dummy test file renames in `C:\LabTest\` — never real ransomware!).
   - Capture network traffic (`tcpdump` / Wireshark → `lab-capture.pcap`), export `.evtx` logs (`wevtutil epl Security Security.evtx`), and acquire a local RAM dump (e.g., via VirtualBox `VBoxManage debugvm <VMName> dumpvmcore --filename=memory.elf` or WinPMEM in your test VM).
2. **Public Open-Source DFIR Datasets:**
   - Download public sanitized PCAPs (such as Malware-Traffic-Analysis PCAP exercises) or public `.evtx` attack logs (such as EVTX-ATTACK-SAMPLES) into an isolated analysis VM.

---

## Competency-Based Execution Plan

> *Progress by **demonstrated skill**, not a fixed calendar. Verify each evidence artifact before moving to the next phase.*

### Milestone 1: Evidence Preservation & Chain of Custody

1. Compute and record cryptographic hashes before touching any artifact:
   ```bash
   sha256sum memory.dmp network.pcap Security.evtx > evidence-hashes.sha256
   ```
2. Work strictly on **copied files** inside a working folder — keep originals read-only (`chmod 444 originals/*`).
3. Create an Evidence Log:
   ```markdown
   ## Evidence Chain of Custody
   - **Evidence ID:** EVID-2027-001 (`memory.dmp`)
   - **Source:** Isolated Lab VM / Sanitized Public Dataset
   - **Acquired:** 2027-01-15 10:00 UTC
   - **SHA256:** <recorded hash>
   - **Custodian:** [Your Name]
   ```

---

### Milestone 2: Memory Forensics with Volatility 3

> *Note: Always verify downloaded Volatility 3 symbol tables/ISFs or internet symbol access as documented in `volatility3.readthedocs.io`.*

1. **Identify OS Build & Kernel Info:**
   ```bash
   python3 vol.py -f memory.dmp windows.info
   ```
2. **Enumerate Processes & Parent-Child Trees:**
   ```bash
   python3 vol.py -f memory.dmp windows.pslist
   python3 vol.py -f memory.dmp windows.pstree
   ```
   Look for binaries running from `Temp`, `AppData`, or `Users\Public`, misspelled system processes, or unexpected parents (e.g., `winword.exe` or `excel.exe` spawning `powershell.exe`).
3. **Inspect Memory Network Sockets:**
   ```bash
   python3 vol.py -f memory.dmp windows.netscan
   ```
   Flag `ESTABLISHED` connections to unusual external/lab IPs, non-standard ports, or unexpected processes making outbound sockets.
4. **Extract Process Command Lines:**
   ```bash
   python3 vol.py -f memory.dmp windows.cmdline
   ```
   Hunt for `-EncodedCommand`, download cradles, shadow-copy tampering (`vssadmin delete shadows`), recovery-mode tampering (`bcdedit`), or suspicious archive/staging commands.
5. **Inspect DLLs & Dump Process Files for Hashing:**
   ```bash
   python3 vol.py -f memory.dmp windows.dlllist --pid <SUSPICIOUS_PID>
   python3 vol.py -f memory.dmp windows.dumpfiles --pid <SUSPICIOUS_PID>
   ```
   Compute SHA256 hashes of extracted artifacts and run `strings` / **FLOSS** inside your isolated analysis VM to recover embedded URLs, IPs, or mutex strings (check known hashes on VirusTotal).

---

### Milestone 3: Windows Event Log (`.evtx`) Forensics

Analyze exported `.evtx` files (`Security.evtx`, `System.evtx`, `Microsoft-Windows-Sysmon%4Operational.evtx`) on a Windows analysis VM or via Linux EVTX tools:

```powershell
# Inspect successful logons (Event ID 4624) from an exported .evtx file
Get-WinEvent -Path .\Security.evtx -FilterXPath "*[System[(EventID=4624)]]" -MaxEvents 25 |
  Format-List TimeCreated, Message

# Inspect process creation (4688), scheduled tasks (4698), audit log clearing (1102)
Get-WinEvent -Path .\Security.evtx -FilterXPath "*[System[(EventID=4688 or EventID=4698 or EventID=1102)]]"
```

**High-Priority Ransomware / Intrusion Event IDs:**
- `4624` / `4625` — Successful / failed logons (`LogonType 10` RDP, `LogonType 3` network)
- `4688` / `Sysmon 1` — Process creation (`vssadmin`, `powershell`, `cmd`, `wmic`)
- `4698` & `7045` — Scheduled task created & Windows service installed (persistence / mass deployment)
- `5140` / `5145` — SMB share enumeration (`\\*\C$`, `ADMIN$`)
- `1102` & `4719` — Security audit log cleared & audit policy modified (defense evasion)
- `Sysmon 11` — Rapid file creation / renamed extensions or ransom note filenames (`README*`, `DECRYPT*`)

---

### Milestone 4: PCAP Network Forensics & Master Timeline Synthesis

1. **CLI Summary & Top Talkers (`tshark`):**
   ```bash
   tshark -r network.pcap -q -z endpoints,ip
   tshark -r network.pcap -q -z conv,tcp
   ```
2. **Wireshark Display Filters (verify protocol filters for your Wireshark version):**
   ```text
   # HTTP POST requests (potential C2 check-ins or uploads)
   http.request.method == "POST"

   # Long DNS queries (potential DNS tunneling / DGA investigation)
   dns && dns.qry.name.len > 50

   # TLS Client Hello / Server Name Indication (SNI)
   tls.handshake.type == 1
   ```
3. **Export Transferred Objects (HTTP):** In Wireshark: **File → Export Objects → HTTP** — hash exported payloads (`sha256sum`) and check against threat intelligence without executing them.
4. **Synthesize Master Timeline:** Combine Memory + `.evtx` + PCAP timestamps (normalized to **UTC**) into one chronological table from Initial Access → C2 → Credential Access → Lateral Movement → Impact.

---

## Evidence to Capture

### Portfolio Artifacts Checklist
- [ ] `evidence-hashes.sha256` & Chain of Custody log
- [ ] Volatility 3 screenshots/outputs (`windows.info`, `windows.pslist`/`pstree`, `windows.netscan`, `windows.cmdline`)
- [ ] `.evtx` Event ID findings (`4624`, `4688`, `4698`, `1102`, `5145`, or `7045`)
- [ ] Wireshark / `tshark` PCAP findings (conversations, HTTP/TLS/DNS filters, exported artifact hashes)
- [ ] **Master Multi-Source Forensic Report** with unified UTC timeline, IOC list, MITRE ATT&CK table, and prioritized recommendations

---

## Full Forensic Report Template

Create: `04-Ransomware-Investigation/forensic-report-DFIR-2027-001.md`

```markdown
# Ransomware & Multi-Source DFIR Investigation Report

## Investigation Metadata
- **Case ID:** DFIR-2027-001
- **Incident Date:** 2027-01-XX
- **Analysis Date:** 2027-01-XX
- **Analyst:** [Your Name]
- **Evidence Sources:** Memory image (`memory.dmp`), Event logs (`Security.evtx`), Packet capture (`network.pcap`)

---

## Executive Summary
Conducted a multi-source forensic investigation of a simulated intrusion and ransomware staging incident inside an isolated lab environment. Correlating volatile memory artifacts, Windows event logs, and network PCAP captures identified the initial execution path, C2 communication intervals, persistence mechanisms, and recovery-inhibition commands, producing a verified UTC timeline and prioritized remediation controls.

---

## Evidence Summary & Integrity
| Evidence ID | Artifact | Source | SHA256 (Prefix) |
|---|---|---|---|
| EVID-001 | `memory.dmp` | Isolated Lab Host `WS-05` | `a1b2c3d4...` |
| EVID-002 | `Security.evtx` | Exported Security Log | `e5f6a7b8...` |
| EVID-003 | `network.pcap` | Host-only `tcpdump` capture | `c9d0e1f2...` |

---

## Master Attack Timeline (UTC)
| Timestamp (UTC) | Source | Event | Evidence | ATT&CK Technique |
|---|---|---|---|---|
| 2027-01-14 09:47 | `Security.evtx` | Suspicious shell spawned | Event `4688` | `T1059.001` |
| 2027-01-14 09:48 | `memory.dmp` | Staging binary active in RAM | `windows.pslist` (`update.exe`) | `T1204.002` |
| 2027-01-14 09:50 | `network.pcap` | Periodic HTTP POST C2 beacon | `tshark` / `windows.netscan` | `T1071.001` |
| 2027-01-14 10:12 | `Security.evtx` | Scheduled task persistence | Event `4698` | `T1053.005` |
| 2027-01-14 10:25 | `memory.dmp` | Recovery-inhibition command | `windows.cmdline` | `T1490` |

---

## Technical Deep Dive
- **Memory Findings (Volatility 3):** `windows.pslist` and `windows.cmdline` flagged `update.exe` executing from a user-writable `Temp` path; `windows.netscan` confirmed an active outbound TCP socket matching PCAP timestamps.
- **Event Log Findings:** `Security.evtx` correlated the execution window with scheduled task registration (`4698`) and audit tampering attempts (`1102`).
- **Network Findings (PCAP):** Wireshark conversations revealed periodic HTTP POST beacons and DNS lookups to unverified infrastructure.

---

## Indicators of Compromise (Defanged)
- **Process / File:** `update.exe` (`SHA256: <verified hash>`)
- **Network:** `203.0.113.45:8080`, `hxxp://update-check[.]example/api`
- **Persistence:** Scheduled Task `LabPersistenceTask` (`Event 4698`)

---

## Prioritized Containment & Hardening Recommendations
- **P0 (Immediate):** Isolate affected hosts, block C2 IPs/domains at perimeter, disable compromised credentials, and validate immutable offline backups before restoration.
- **P1 (Short-Term):** Enforce least privilege, block execution from user-writable `Temp`/`AppData` folders via application control (AppLocker/WDAC), and forward Sysmon + Security logs to SIEM.
- **P2 (Long-Term):** Enable phishing-resistant MFA, segment server VLANs from user workstations, and run recurring backup-restoration drills.
```

---

## Resume Bullets

### Version 1: Digital Forensics Focus
> **Multi-Source Ransomware & Memory/PCAP Forensics Lab**  
> - Conducted end-to-end forensic analysis across RAM captures (`Volatility 3`), Windows `.evtx` logs, and network packet captures (`Wireshark`/`tshark`) to reconstruct simulated intrusion timelines in UTC  
> - Extracted suspicious process trees, command-line arguments (`windows.cmdline`), and socket-to-PID mappings (`windows.netscan`), hashing dumped artifacts for threat intelligence validation  
> - Mapped multi-stage adversary behavior to MITRE ATT&CK (`T1059.001`, `T1053.005`, `T1071.001`, `T1490`) and authored a complete DFIR report with chain-of-custody verification  

### Version 2: Network & Endpoint Correlation
> **DFIR Evidence Correlation & Timeline Reconstruction Project**  
> - Analyzed PCAP traffic with `tshark` and Wireshark (`http.request.method`, `tls.handshake.type`, `dns.qry.name`) to identify C2 beacons, suspicious TLS SNIs, and transferred payloads  
> - Correlated network timestamps with Windows Security Event IDs (`4624`, `4688`, `4698`, `1102`) and volatile memory artifacts to verify blast radius and persistence mechanisms  

### Version 3: Incident Response & Hardening Impact
> **Enterprise Ransomware Containment & Hardening Analysis**  
> - Developed prioritized P0/P1/P2 remediation controls addressing initial execution, shadow-copy deletion risks (`T1490`), lateral SMB access, and immutable backup verification  
> - Enforced strict forensic evidence handling including SHA256 verification and read-only working copies across all lab artifacts  

---

## Interview Talking Points

### Question: "Walk me through how you correlate memory, disk/event logs, and PCAP during an incident investigation."

**STAR Method Answer:**

**Situation:**  
"In my local DFIR home lab, I investigated a simulated intrusion dataset containing a Windows memory image, exported `.evtx` Security logs, and a network PCAP capture."

**Task:**  
"My objectives were to preserve evidence integrity, identify the suspicious process and C2 infrastructure, verify persistence or recovery tampering, and build a single verified timeline."

**Action:**  
"I started by recording SHA256 hashes and working on read-only copies. In Volatility 3, I ran `windows.info`, `windows.pslist`, `windows.cmdline`, and `windows.netscan` to find an unexpected executable running out of a user `Temp` folder with an outbound socket. I dumped the file with `windows.dumpfiles` for hashing, then pivoted to the `.evtx` logs (`4688`, `4698`, `1102`) to confirm when the binary ran and whether persistence was created. Finally, I normalized timestamps to UTC and inspected the PCAP in Wireshark/`tshark` to confirm HTTP/DNS beacon intervals to the remote IP."

**Result:**  
"Combining all three sources prevented blind spots — memory revealed volatile command-line and socket context, `.evtx` established persistence timing, and PCAP confirmed external C2 traffic — allowing me to document a verified MITRE ATT&CK timeline and prioritized containment steps."

---

### Question: "Why do you hash evidence and work on copies before running forensic tools?"

**Strong Answer:**  
"First, hashing (`sha256sum`) establishes **integrity and chain of custody** so you can prove the memory dump, PCAP, or `.evtx` file was never altered after acquisition. Second, forensic tools or accidental writes can modify file timestamps or corrupt artifacts — working strictly on copies preserves the original evidence if findings ever need audit or legal review."

---

## Skills Developed Checklist

**Technical Skills:**
- [ ] Evidence preservation & SHA256 chain-of-custody logging
- [ ] Memory forensics with **Volatility 3** (`windows.info`, `pslist`, `pstree`, `netscan`, `cmdline`, `dumpfiles`)
- [ ] Offline Windows Event Log (`.evtx`) analysis (`4624`, `4688`, `4698`, `5145`, `7045`, `1102`)
- [ ] PCAP analysis in **Wireshark** & **`tshark`** (`endpoints,ip`, `http`, `dns`, `tls.handshake.type`)
- [ ] Multi-source UTC timeline synthesis & MITRE ATT&CK mapping

**Operational & Forensic Discipline:**
- [ ] Safe handling of forensic artifacts (never detonating real malware on host OS)
- [ ] Structured P0/P1/P2 remediation reporting

---

## Common Mistakes to Avoid

1. **Analyzing original evidence files directly:** Always verify SHA256 and analyze working copies.
2. **Mixing local timezones across tools:** Normalize every timestamp (`.evtx`, memory, PCAP) to **UTC** before building the timeline.
3. **Detonating real ransomware samples:** Stick to benign lab telemetry or public sanitized datasets inside strictly isolated offline VMs.
4. **Relying on memory OR PCAP alone:** Each source captures artifacts the other misses — always cross-correlate.

---

## Next Steps

1. **Move to Project 5:** Open [`Project-5-Template.md`](Project-5-Template.md) for proactive threat hunting.
2. **Live Endpoint Memory & Process Sweeps:** Pair these forensics fundamentals with [`Project-19-Template.md`](Project-19-Template.md) (Velociraptor live DFIR home lab).
3. **Deepen Malware Analysis:** Later in Phase 5, practice static/dynamic analysis and YARA authoring in [`Project-14-Template.md`](Project-14-Template.md).

---

[⬅️ Back to Main Roadmap](../README.md) • [🎯 2027 Master Curriculum](../2027-Job-Ready-Roadmap.md) • [📄 MIT License](../LICENSE)
