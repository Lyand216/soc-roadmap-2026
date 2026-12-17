#!/bin/bash
# DFIR Analyst Toolkit
# Usage: dfir.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
DFIR Analyst Toolkit

Commands:
  timeline    Build or assist with timeline creation
  artifacts   Parse and analyze specific artifacts
  report      Generate forensic report template
  memory      Memory forensics analysis commands
  locations   Artifact locations reference

Examples:
  dfir.sh timeline --evidence /case/disk.E01 --output timeline.csv
  dfir.sh artifacts --type browser --evidence /case/
  dfir.sh report --case CASE-2024-001
  dfir.sh memory --image memory.raw --profile Win10x64
  dfir.sh locations --os windows --artifact prefetch
EOF
}

build_timeline() {
    local evidence="" output=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --evidence) evidence="$2"; shift 2 ;;
            --output) output="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
TIMELINE BUILDING GUIDE
Evidence: ${evidence:-/path/to/evidence}
Output: ${output:-timeline.csv}
═══════════════════════════════════════════════════════════════

## Plaso (log2timeline) - Recommended

### Create super timeline
\`\`\`bash
# Process disk image
log2timeline.py --storage-file timeline.plaso ${evidence:-disk.E01}

# With specific parsers
log2timeline.py --parsers "win7,webhist" --storage-file timeline.plaso disk.E01

# Process mounted filesystem
log2timeline.py --storage-file timeline.plaso /mnt/evidence/

# Filter and export to CSV
psort.py -o l2tcsv -w ${output:-timeline.csv} timeline.plaso "date > '2024-01-01' AND date < '2024-01-31'"

# Export with specific fields
psort.py -o dynamic -w timeline.csv timeline.plaso --fields datetime,timestamp_desc,source,sourcetype,message
\`\`\`

### Common Plaso Parsers
\`\`\`
win7          - Windows 7+ artifacts
winxp         - Windows XP artifacts
webhist       - Web browser history
winreg        - Windows Registry
winevt        - Windows Event Logs
winevtx       - Windows Event Logs (EVTX)
prefetch      - Prefetch files
mft           - NTFS MFT
usnjrnl       - NTFS USN Journal
\`\`\`

## Timeline Explorer (Windows)

### Import CSV
1. Download: https://ericzimmerman.github.io/#!index.md
2. File > Load CSV
3. Use filters for analysis

## Manual Timeline Building

### PowerShell - File Timeline
\`\`\`powershell
# Get all file timestamps
Get-ChildItem -Recurse -Path C:\\ |
  Select-Object FullName,
    @{N='Created';E={$_.CreationTime}},
    @{N='Modified';E={$_.LastWriteTime}},
    @{N='Accessed';E={$_.LastAccessTime}} |
  Export-Csv -Path file_timeline.csv
\`\`\`

### Event Log Timeline
\`\`\`powershell
# Extract and combine event logs
$events = @()
$logs = "Security", "System", "Application"

foreach (\$log in \$logs) {
    \$events += Get-WinEvent -LogName \$log -MaxEvents 10000 |
      Select-Object TimeCreated, LogName, Id, Message
}

\$events | Sort-Object TimeCreated | Export-Csv event_timeline.csv
\`\`\`

## Timeline Analysis Tips

### Key Questions
1. When was the system first compromised?
2. What was the first malicious file?
3. What persistence was established?
4. What lateral movement occurred?
5. What data was accessed/exfiltrated?

### Pivot Points
- First known bad file creation
- Unusual process execution
- Failed authentication followed by success
- Large data transfers
- After-hours activity

### Timeline Format (CSV)
\`\`\`
datetime,timestamp_desc,source,source_type,type,user,host,message,filename,extra
2024-01-15T14:30:22,File Created,FILE,NTFS MFT,Created,SYSTEM,WORKSTATION,evil.exe created,C:\\Users\\victim\\evil.exe,
\`\`\`

EOF
}

parse_artifacts() {
    local artifact_type="" evidence=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) artifact_type="$2"; shift 2 ;;
            --evidence) evidence="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$artifact_type" ]] && artifact_type="all"

    cat << EOF
═══════════════════════════════════════════════════════════════
ARTIFACT PARSING: ${artifact_type^^}
═══════════════════════════════════════════════════════════════

## Eric Zimmerman Tools (Windows)

### KAPE - Automated Collection & Processing
\`\`\`cmd
# Collect artifacts
kape.exe --tsource C: --target BasicCollection --tdest D:\\Evidence\\

# Process artifacts
kape.exe --msource D:\\Evidence\\ --module !EZParser --mdest D:\\Parsed\\
\`\`\`

### Individual Parsers

#### MFTECmd (NTFS MFT)
\`\`\`bash
MFTECmd.exe -f "\$MFT" --csv output/ --csvf mft_parsed.csv
\`\`\`

#### PECmd (Prefetch)
\`\`\`bash
PECmd.exe -d "C:\\Windows\\Prefetch" --csv output/ --csvf prefetch.csv
\`\`\`

#### JLECmd (Jump Lists)
\`\`\`bash
JLECmd.exe -d "C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations" --csv output/
\`\`\`

#### LECmd (LNK Files)
\`\`\`bash
LECmd.exe -d "C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Recent" --csv output/
\`\`\`

#### SBECmd (ShellBags)
\`\`\`bash
SBECmd.exe --hive UsrClass.dat --csv output/
\`\`\`

#### AppCompatCacheParser
\`\`\`bash
AppCompatCacheParser.exe -f SYSTEM --csv output/
\`\`\`

#### AmcacheParser
\`\`\`bash
AmcacheParser.exe -f Amcache.hve --csv output/
\`\`\`

#### EvtxECmd (Event Logs)
\`\`\`bash
EvtxECmd.exe -d "C:\\Windows\\System32\\winevt\\Logs\\" --csv output/
\`\`\`

#### RECmd (Registry)
\`\`\`bash
RECmd.exe --bn BatchExamples\\UserActivity.reb -d "C:\\Users" --csv output/
\`\`\`

## Browser Artifacts

### Browser History (Hindsight - Chrome/Edge)
\`\`\`bash
python hindsight.py -i "C:\\Users\\*\\AppData\\Local\\Google\\Chrome\\User Data\\Default" -o chrome_analysis

# Or use DB Browser for SQLite directly on History file
\`\`\`

### Firefox (places.sqlite)
\`\`\`sql
-- History
SELECT datetime(moz_historyvisits.visit_date/1000000,'unixepoch') as visit_date,
       moz_places.url, moz_places.title
FROM moz_places, moz_historyvisits
WHERE moz_places.id = moz_historyvisits.place_id
ORDER BY visit_date DESC;

-- Downloads
SELECT datetime(startTime/1000000,'unixepoch'), source, target
FROM moz_downloads;
\`\`\`

## Linux Artifacts

### Auth Logs
\`\`\`bash
# Parse auth.log
grep -E "(sshd|sudo|su)" /var/log/auth.log

# Failed logins
grep "Failed password" /var/log/auth.log

# Successful logins
grep "Accepted" /var/log/auth.log
\`\`\`

### Bash History
\`\`\`bash
# All users
for user in /home/*; do
  echo "=== \$user ==="
  cat "\$user/.bash_history" 2>/dev/null
done
\`\`\`

### Systemd Journal
\`\`\`bash
journalctl --since "2024-01-01" --until "2024-01-31" > journal_export.txt
\`\`\`

## macOS Artifacts

### Unified Logs
\`\`\`bash
log show --predicate 'eventMessage contains "ssh"' --last 24h
log collect --output macos_logs.logarchive
\`\`\`

### FSEvents
\`\`\`bash
# Use mac_apt or FSEventsParser
python fseparser.py -i /.fseventsd -o fsevents_output
\`\`\`

## Key Artifacts by Investigation Type

### Malware Execution
- Prefetch, Amcache, AppCompatCache
- MFT (file creation)
- Event logs (process creation)
- NTFS USN Journal

### Data Exfiltration
- Browser history/downloads
- USB device history
- Cloud sync artifacts
- Email artifacts
- Network shares accessed

### User Activity
- Recent files (LNK, Jump Lists)
- ShellBags (folder access)
- UserAssist (program execution counts)
- SRUM (application resource usage)

EOF
}

generate_report() {
    local case_id=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --case) case_id="$2"; shift 2 ;;
            --template) shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$case_id" ]] && case_id="CASE-$(date +%Y%m%d)-001"

    cat << EOF
═══════════════════════════════════════════════════════════════
FORENSIC REPORT TEMPLATE
Case: $case_id
═══════════════════════════════════════════════════════════════

# Digital Forensic Investigation Report

**Case Number:** $case_id
**Date:** $(date +%Y-%m-%d)
**Examiner:** [Your Name]
**Agency/Organization:** [Organization]

---

## 1. Executive Summary

[Brief summary of findings for non-technical stakeholders]

---

## 2. Case Information

### 2.1 Authorization
- **Authorizing Person:** [Name, Title]
- **Date Authorized:** [Date]
- **Scope of Authorization:** [What was authorized]

### 2.2 Objectives
1. [Primary objective]
2. [Secondary objective]

### 2.3 Evidence Items

| Item # | Description | Serial/ID | Acquisition Date | Hash (MD5/SHA256) |
|--------|-------------|-----------|------------------|-------------------|
| 001 | Dell Laptop | S/N: XXX | YYYY-MM-DD | sha256:abc... |
| 002 | USB Drive | 16GB Sandisk | YYYY-MM-DD | sha256:def... |

---

## 3. Evidence Handling

### 3.1 Chain of Custody

| Date/Time | Action | Person | Location | Notes |
|-----------|--------|--------|----------|-------|
| | Seized | | | |
| | Transported | | | |
| | Acquired | | | |
| | Analyzed | | | |

### 3.2 Forensic Acquisition

**Imaging Tool:** [FTK Imager / dd / etc.]
**Method:** [Physical / Logical]
**Write Blocker:** [Model used]

| Item | Source | Image File | Hash Verified |
|------|--------|------------|---------------|
| 001 | /dev/sda | 001.E01 | ✓ Verified |

### 3.3 Analysis Environment
- **Workstation:** [Description]
- **Software Used:**
  - [Tool 1 - Version]
  - [Tool 2 - Version]

---

## 4. Findings

### 4.1 System Information

| Property | Value |
|----------|-------|
| Computer Name | |
| OS Version | |
| Install Date | |
| Time Zone | |
| Last Shutdown | |

### 4.2 User Accounts

| Username | SID | Last Login | Account Type |
|----------|-----|------------|--------------|
| | | | |

### 4.3 Timeline of Significant Events

| Date/Time (UTC) | Event | Source | Significance |
|-----------------|-------|--------|--------------|
| | | | |

### 4.4 Malware/Suspicious Files

| File Path | Hash | First Seen | Classification |
|-----------|------|------------|----------------|
| | | | |

### 4.5 Network Activity

| Timestamp | Source IP | Dest IP | Port | Protocol | Notes |
|-----------|-----------|---------|------|----------|-------|
| | | | | | |

### 4.6 Data of Interest

[Description of relevant data found]

---

## 5. Analysis Methodology

### 5.1 Tools Used
| Tool | Version | Purpose |
|------|---------|---------|
| | | |

### 5.2 Analysis Steps
1. [Step 1]
2. [Step 2]

---

## 6. Conclusions

### 6.1 Summary of Findings
1.
2.
3.

### 6.2 Opinions
[Expert opinions based on evidence]

### 6.3 Limitations
- [Any limitations encountered]

---

## 7. Appendices

### Appendix A: Hash Values
\`\`\`
[Complete list of evidence hashes]
\`\`\`

### Appendix B: Timeline (Complete)
[Attached separately or embedded]

### Appendix C: Tool Output
[Relevant tool outputs]

---

## Examiner Certification

I certify that this report accurately reflects the findings of my examination of the digital evidence described herein.

**Examiner:** ________________________
**Date:** ________________________
**Signature:** ________________________

EOF
}

memory_forensics() {
    local image="" profile=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --image) image="$2"; shift 2 ;;
            --profile) profile="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$image" ]] && image="memory.raw"
    [[ -z "$profile" ]] && profile="Win10x64_19041"

    cat << EOF
═══════════════════════════════════════════════════════════════
MEMORY FORENSICS COMMANDS
Image: $image
Profile: $profile
═══════════════════════════════════════════════════════════════

## Volatility 3 Commands (Recommended)

### System Information
\`\`\`bash
# Windows info
vol -f $image windows.info

# Linux info
vol -f $image linux.bash
\`\`\`

### Process Analysis
\`\`\`bash
# List processes
vol -f $image windows.pslist
vol -f $image windows.pstree

# Process with command line
vol -f $image windows.cmdline

# Hidden processes
vol -f $image windows.psscan

# Process hollowing detection
vol -f $image windows.malfind
\`\`\`

### Network Connections
\`\`\`bash
# Active connections
vol -f $image windows.netstat
vol -f $image windows.netscan
\`\`\`

### DLLs and Handles
\`\`\`bash
# DLLs for a process
vol -f $image windows.dlllist --pid 1234

# Open handles
vol -f $image windows.handles --pid 1234
\`\`\`

### Registry
\`\`\`bash
# Hive list
vol -f $image windows.registry.hivelist

# Print key
vol -f $image windows.registry.printkey --key "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
\`\`\`

### Malware Hunting
\`\`\`bash
# Suspicious memory sections
vol -f $image windows.malfind

# Dump suspicious process
vol -f $image windows.memmap --pid 1234 --dump

# YARA scan
vol -f $image windows.vadyarascan --yara-rules /path/to/rules.yar
\`\`\`

### File Extraction
\`\`\`bash
# List files
vol -f $image windows.filescan

# Dump file by offset
vol -f $image windows.dumpfiles --virtaddr 0xXXXXXXXX
\`\`\`

## Volatility 2 Commands (Legacy)

### Basic Info
\`\`\`bash
vol.py -f $image imageinfo
vol.py -f $image --profile=$profile kdbgscan
\`\`\`

### Process Analysis
\`\`\`bash
vol.py -f $image --profile=$profile pslist
vol.py -f $image --profile=$profile pstree
vol.py -f $image --profile=$profile psxview
vol.py -f $image --profile=$profile cmdline
\`\`\`

### Network
\`\`\`bash
vol.py -f $image --profile=$profile netscan
vol.py -f $image --profile=$profile connscan
\`\`\`

### Malware
\`\`\`bash
vol.py -f $image --profile=$profile malfind
vol.py -f $image --profile=$profile svcscan
vol.py -f $image --profile=$profile dlllist -p 1234
\`\`\`

### Extraction
\`\`\`bash
vol.py -f $image --profile=$profile procdump -p 1234 -D output/
vol.py -f $image --profile=$profile memdump -p 1234 -D output/
vol.py -f $image --profile=$profile dumpfiles -Q 0xXXXX -D output/
\`\`\`

## MemProcFS (Fast Memory Analysis)

\`\`\`bash
# Mount memory as filesystem
./memprocfs -device $image -mount /mnt/memory/

# Browse like filesystem
ls /mnt/memory/pid/
ls /mnt/memory/registry/
cat /mnt/memory/sys/proc/proc.txt
\`\`\`

## Common Memory Artifacts

### Malware Indicators
- Processes with no parent
- Processes with suspicious paths
- Hollow processes (malfind hits)
- Injected code
- Suspicious network connections

### Key Process Checks
| Process | Normal Parent | Suspicious If |
|---------|---------------|---------------|
| smss.exe | System | Multiple instances |
| csrss.exe | smss.exe | Wrong parent |
| wininit.exe | smss.exe | Wrong parent |
| services.exe | wininit.exe | Wrong parent |
| svchost.exe | services.exe | Wrong parent, no -k flag |
| lsass.exe | wininit.exe | Multiple instances |

EOF
}

artifact_locations() {
    local os="" artifact=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --os) os="$2"; shift 2 ;;
            --artifact) artifact="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$os" ]] && os="windows"

    cat << EOF
═══════════════════════════════════════════════════════════════
ARTIFACT LOCATIONS: ${os^^}
═══════════════════════════════════════════════════════════════

## Windows Forensic Artifacts

### Execution Evidence
| Artifact | Location | Tool |
|----------|----------|------|
| Prefetch | C:\\Windows\\Prefetch\\*.pf | PECmd |
| Amcache | C:\\Windows\\AppCompat\\Programs\\Amcache.hve | AmcacheParser |
| ShimCache | SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache | AppCompatCacheParser |
| UserAssist | NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist | RECmd |
| BAM/DAM | SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings | RECmd |
| SRUM | C:\\Windows\\System32\\sru\\SRUDB.dat | SrumECmd |

### Persistence
| Artifact | Location | Tool |
|----------|----------|------|
| Run Keys | HKLM/HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run | RECmd |
| Services | SYSTEM\\CurrentControlSet\\Services | RECmd |
| Scheduled Tasks | C:\\Windows\\System32\\Tasks\\ | TaskScheduler |
| Startup Folder | C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup | - |
| WMI Subscriptions | C:\\Windows\\System32\\wbem\\Repository\\ | PyWMIPersistenceFinder |

### File System
| Artifact | Location | Tool |
|----------|----------|------|
| MFT | \\$MFT (root) | MFTECmd |
| USN Journal | \\$Extend\\$UsnJrnl:\\$J | MFTECmd |
| LogFile | \\$LogFile | - |
| I30 Index | Directory\\$I30 | MFTECmd |

### User Activity
| Artifact | Location | Tool |
|----------|----------|------|
| Recent Files | C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\*.lnk | LECmd |
| Jump Lists | C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\AutomaticDestinations\\*.automaticDestinations-ms | JLECmd |
| ShellBags | USRCLASS.DAT\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU | SBECmd |
| Typed URLs | NTUSER.DAT\\Software\\Microsoft\\Internet Explorer\\TypedURLs | RECmd |
| Last Visited MRU | NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\LastVisitedPidlMRU | RECmd |

### Network
| Artifact | Location | Tool |
|----------|----------|------|
| Network Profiles | SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles | RECmd |
| WLAN Profiles | C:\\ProgramData\\Microsoft\\Wlansvc\\Profiles\\Interfaces\\* | - |
| Browser History | Various per browser | Hindsight, DB Browser |

### Event Logs
| Log | Location | Key Events |
|-----|----------|------------|
| Security | C:\\Windows\\System32\\winevt\\Logs\\Security.evtx | 4624 (logon), 4625 (failed), 4688 (process) |
| System | ...\\System.evtx | 7045 (service install), 7036 (service state) |
| PowerShell | ...\\Microsoft-Windows-PowerShell%4Operational.evtx | 4104 (script block) |
| Sysmon | ...\\Microsoft-Windows-Sysmon%4Operational.evtx | 1 (process), 3 (network), 11 (file create) |
| WMI | ...\\Microsoft-Windows-WMI-Activity%4Operational.evtx | 5857, 5858, 5859 |

### USB Evidence
| Artifact | Location |
|----------|----------|
| SetupAPI | C:\\Windows\\inf\\setupapi.dev.log |
| USB Devices | SYSTEM\\CurrentControlSet\\Enum\\USBSTOR |
| MountPoints2 | NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2 |

## Linux Forensic Artifacts

### Logs
| Artifact | Location |
|----------|----------|
| Auth Log | /var/log/auth.log or /var/log/secure |
| Syslog | /var/log/syslog or /var/log/messages |
| Audit Log | /var/log/audit/audit.log |
| Journal | /var/log/journal/ |

### User Activity
| Artifact | Location |
|----------|----------|
| Bash History | ~/.bash_history |
| Zsh History | ~/.zsh_history |
| SSH Known Hosts | ~/.ssh/known_hosts |
| SSH Auth Keys | ~/.ssh/authorized_keys |
| Recent Files | ~/.local/share/recently-used.xbel |

### Persistence
| Artifact | Location |
|----------|----------|
| Cron (user) | /var/spool/cron/crontabs/* |
| Cron (system) | /etc/cron.* |
| Systemd | /etc/systemd/system/, ~/.config/systemd/user/ |
| Init Scripts | /etc/init.d/ |
| RC Local | /etc/rc.local |
| Profile Scripts | /etc/profile.d/, ~/.bashrc, ~/.bash_profile |

### System
| Artifact | Location |
|----------|----------|
| Passwd | /etc/passwd |
| Shadow | /etc/shadow |
| Group | /etc/group |
| Sudoers | /etc/sudoers, /etc/sudoers.d/ |
| SSH Config | /etc/ssh/sshd_config |

## macOS Forensic Artifacts

### System
| Artifact | Location |
|----------|----------|
| Unified Log | /var/db/diagnostics/ |
| Install Log | /var/log/install.log |
| System Log | /var/log/system.log |
| FSEvents | /.fseventsd/ |

### User Activity
| Artifact | Location |
|----------|----------|
| Quarantine Events | ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 |
| Download History | ~/Library/Preferences/com.apple.finder.plist |
| Recent Items | ~/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentApplications.sfl2 |
| Spotlight | /.Spotlight-V100/ |

### Persistence
| Artifact | Location |
|----------|----------|
| Launch Agents | ~/Library/LaunchAgents/, /Library/LaunchAgents/ |
| Launch Daemons | /Library/LaunchDaemons/, /System/Library/LaunchDaemons/ |
| Login Items | ~/Library/Preferences/com.apple.loginitems.plist |
| Startup Items | /Library/StartupItems/ |

EOF
}

case "${1:-}" in
    timeline) shift; build_timeline "$@" ;;
    artifacts) shift; parse_artifacts "$@" ;;
    report) shift; generate_report "$@" ;;
    memory) shift; memory_forensics "$@" ;;
    locations) shift; artifact_locations "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
