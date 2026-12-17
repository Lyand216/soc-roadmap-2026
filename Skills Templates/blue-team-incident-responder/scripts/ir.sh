#!/bin/bash
# Incident Response Toolkit
# Usage: ir.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
Incident Response Toolkit

Commands:
  checklist   Generate incident response checklist
  contain     Create containment script/commands
  collect     Generate evidence collection commands
  report      Create incident report template
  comms       Generate communication templates

Examples:
  ir.sh checklist --type ransomware
  ir.sh contain --action isolate-host --target server01
  ir.sh collect --type memory --host 192.168.1.50
  ir.sh report --incident INC-2024-001
  ir.sh comms --type executive-brief --severity critical
EOF
}

generate_checklist() {
    local incident_type=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) incident_type="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$incident_type" ]] && incident_type="general"

    cat << EOF
═══════════════════════════════════════════════════════════════
INCIDENT RESPONSE CHECKLIST: ${incident_type^^}
Generated: $(date +"%Y-%m-%d %H:%M")
═══════════════════════════════════════════════════════════════

## Phase 1: Detection & Analysis (0-1 hour)

### Initial Triage
- [ ] Incident identified and logged
- [ ] Severity level assigned: [ ] Critical [ ] High [ ] Medium [ ] Low
- [ ] Initial scope assessment completed
- [ ] IR team activated/notified

### Information Gathering
- [ ] What triggered the alert/report?
- [ ] When was it first detected?
- [ ] What systems are affected?
- [ ] What data may be at risk?
- [ ] Who reported/detected it?

### Initial Indicators
| IOC Type | Value | Source |
|----------|-------|--------|
| IP | | |
| Domain | | |
| Hash | | |
| User | | |
| Host | | |

## Phase 2: Containment (1-4 hours)

### Short-Term Containment
- [ ] Affected systems identified and isolated
- [ ] Compromised accounts disabled
- [ ] Malicious IPs/domains blocked
- [ ] Network segments isolated if needed

### Evidence Preservation
- [ ] Memory images captured (before shutdown)
- [ ] Disk images created
- [ ] Logs exported and secured
- [ ] Screenshots taken
- [ ] Chain of custody documented

### Containment Actions Taken
| Time | Action | System | Performed By |
|------|--------|--------|--------------|
| | | | |

## Phase 3: Eradication (4-24 hours)

### Threat Removal
- [ ] Malware identified and removed
- [ ] Persistence mechanisms removed
- [ ] Backdoors identified and removed
- [ ] Compromised credentials reset
- [ ] Vulnerabilities patched

### Root Cause Analysis
- [ ] Initial access vector identified
- [ ] Attack timeline documented
- [ ] All affected systems identified
- [ ] All compromised accounts identified

## Phase 4: Recovery (24-72 hours)

### System Restoration
- [ ] Clean systems verified
- [ ] Systems restored from backup (if needed)
- [ ] Security tools reinstalled/verified
- [ ] Enhanced monitoring enabled
- [ ] Systems returned to production

### Validation
- [ ] No reinfection detected
- [ ] Business operations restored
- [ ] Users notified of restoration

## Phase 5: Post-Incident (72+ hours)

### Documentation
- [ ] Full incident timeline created
- [ ] Technical report completed
- [ ] Executive summary completed
- [ ] Evidence archived

### Lessons Learned
- [ ] Post-incident review meeting scheduled
- [ ] Detection gaps identified
- [ ] Prevention recommendations documented
- [ ] Playbooks updated

## Incident-Specific: ${incident_type^^}

EOF

    case "$incident_type" in
        ransomware)
            cat << 'RANSOMWARE_EOF'
### Ransomware-Specific Actions

#### Immediate
- [ ] DO NOT PAY - contact legal/leadership first
- [ ] Identify ransomware variant (ransom note, encrypted file extension)
- [ ] Check for available decryptors (nomoreransom.org)
- [ ] Isolate ALL potentially affected systems
- [ ] Disable shared drives/network shares
- [ ] Check backup integrity (air-gapped backups safe?)

#### Investigation
- [ ] Patient zero identified
- [ ] Encryption start time determined
- [ ] Lateral movement path traced
- [ ] Data exfiltration assessed (double extortion?)

#### Recovery
- [ ] Backup restoration timeline estimated
- [ ] Critical systems prioritized for recovery
- [ ] Clean rebuild vs restore decision made
- [ ] Recovery validation process defined
RANSOMWARE_EOF
            ;;
        phishing)
            cat << 'PHISHING_EOF'
### Phishing-Specific Actions

#### Immediate
- [ ] Identify all recipients of phishing email
- [ ] Block sender address/domain
- [ ] Remove email from all mailboxes (if possible)
- [ ] Identify who clicked/opened

#### For Each Victim
- [ ] Credentials entered? → Force password reset
- [ ] Attachment opened? → Full forensics
- [ ] Link clicked? → Check for malware download
- [ ] Sensitive data entered? → Assess data exposure

#### Containment
- [ ] Add URL to proxy blocklist
- [ ] Add hash to EDR blocklist
- [ ] Search for similar emails
- [ ] Alert users who received but didn't click
PHISHING_EOF
            ;;
        data-breach)
            cat << 'BREACH_EOF'
### Data Breach-Specific Actions

#### Data Assessment
- [ ] What data was accessed/exfiltrated?
- [ ] How many records affected?
- [ ] PII involved? (names, SSN, financial)
- [ ] PHI involved? (health records)
- [ ] Payment data involved?

#### Legal/Compliance
- [ ] Legal team notified
- [ ] Notification requirements assessed (GDPR, state laws)
- [ ] Notification timeline determined
- [ ] PR/Communications team engaged
- [ ] Regulatory bodies notified (if required)

#### Customer Impact
- [ ] Affected customers identified
- [ ] Notification letter drafted
- [ ] Credit monitoring considered
- [ ] Customer support prepared
BREACH_EOF
            ;;
        malware)
            cat << 'MALWARE_EOF'
### Malware-Specific Actions

#### Analysis
- [ ] Malware sample collected (safely)
- [ ] Hash extracted and checked (VT, sandbox)
- [ ] Malware family identified
- [ ] C2 infrastructure identified
- [ ] Capabilities assessed (keylogger, stealer, RAT, etc.)

#### Containment
- [ ] Block C2 IPs/domains
- [ ] Add hash to EDR blocklist
- [ ] Hunt for indicators across environment
- [ ] Check for persistence mechanisms

#### Cleanup
- [ ] Remove malware from all systems
- [ ] Remove persistence (registry, scheduled tasks)
- [ ] Verify removal with full scan
MALWARE_EOF
            ;;
    esac

    cat << 'EOF'

## Contact List

| Role | Name | Phone | Email |
|------|------|-------|-------|
| IR Lead | | | |
| SOC Manager | | | |
| IT Director | | | |
| CISO | | | |
| Legal | | | |
| HR | | | |
| PR/Comms | | | |

## External Resources

- US-CERT: https://us-cert.cisa.gov
- FBI IC3: https://ic3.gov
- MITRE ATT&CK: https://attack.mitre.org
- No More Ransom: https://nomoreransom.org

EOF
}

generate_contain() {
    local action="" target=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --action) action="$2"; shift 2 ;;
            --target) target="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$action" ]] && action="isolate-host"
    [[ -z "$target" ]] && target="TARGET_HOST"

    cat << EOF
═══════════════════════════════════════════════════════════════
CONTAINMENT COMMANDS: $action
Target: $target
═══════════════════════════════════════════════════════════════

## Network Isolation

### EDR-Based Isolation

#### CrowdStrike Falcon
\`\`\`bash
# Via API
curl -X POST "https://api.crowdstrike.com/devices/entities/devices-actions/v2" \\
  -H "Authorization: Bearer \$TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"ids": ["DEVICE_ID"], "action_parameters": [{"name": "contain"}]}'

# Via Falcon UI: Hosts > Find host > Network Contain
\`\`\`

#### Microsoft Defender
\`\`\`powershell
# Via API
Invoke-WebRequest -Uri "https://api.securitycenter.microsoft.com/api/machines/MACHINE_ID/isolate" \\
  -Method Post -Headers @{Authorization = "Bearer \$Token"} \\
  -Body '{"Comment": "IR Containment", "IsolationType": "Full"}'
\`\`\`

#### SentinelOne
\`\`\`bash
curl -X POST "https://CONSOLE.sentinelone.net/web/api/v2.1/agents/actions/disconnect" \\
  -H "Authorization: ApiToken \$TOKEN" \\
  -d '{"filter": {"ids": ["AGENT_ID"]}}'
\`\`\`

### Network-Based Isolation

#### Firewall Block (Palo Alto)
\`\`\`bash
# Block all traffic to/from host
ssh admin@firewall "set address blocked_$target ip-netmask $target/32"
ssh admin@firewall "set security policy deny_compromised from any to any source blocked_$target action deny"
ssh admin@firewall "commit"
\`\`\`

#### Switch Port Disable (Cisco)
\`\`\`bash
ssh admin@switch
configure terminal
interface GigabitEthernet0/X  # Find correct port
shutdown
exit
write memory
\`\`\`

#### VLAN Isolation
\`\`\`bash
# Move host to quarantine VLAN
ssh admin@switch
configure terminal
interface GigabitEthernet0/X
switchport access vlan 999  # Quarantine VLAN
exit
write memory
\`\`\`

## Account Containment

### Active Directory
\`\`\`powershell
# Disable account
Disable-ADAccount -Identity "compromised_user"

# Reset password
Set-ADAccountPassword -Identity "compromised_user" -Reset -NewPassword (ConvertTo-SecureString "TempP@ss123!" -AsPlainText -Force)

# Force logoff (all sessions)
query user /server:$target
logoff SESSION_ID /server:$target

# Disable computer account
Disable-ADAccount -Identity "$target\$"
\`\`\`

### Azure AD
\`\`\`powershell
# Revoke all sessions
Revoke-AzureADUserAllRefreshToken -ObjectId USER_ID

# Block sign-in
Set-AzureADUser -ObjectId USER_ID -AccountEnabled \$false

# Revoke all OAuth tokens
Get-AzureADUserOAuth2PermissionGrant -ObjectId USER_ID | Remove-AzureADOAuth2PermissionGrant
\`\`\`

### Okta
\`\`\`bash
# Suspend user
curl -X POST "https://ORG.okta.com/api/v1/users/USER_ID/lifecycle/suspend" \\
  -H "Authorization: SSWS \$API_TOKEN"

# Clear sessions
curl -X DELETE "https://ORG.okta.com/api/v1/users/USER_ID/sessions" \\
  -H "Authorization: SSWS \$API_TOKEN"
\`\`\`

## Service Containment

### Stop Services
\`\`\`powershell
# Windows - Stop suspicious service
Stop-Service -Name "SuspiciousService" -Force
Set-Service -Name "SuspiciousService" -StartupType Disabled

# Linux
systemctl stop suspicious.service
systemctl disable suspicious.service
\`\`\`

### Kill Processes
\`\`\`powershell
# Windows - Kill by name
Stop-Process -Name "malware" -Force

# Kill by PID
Stop-Process -Id 1234 -Force

# Linux
kill -9 PID
pkill -f "malware_pattern"
\`\`\`

## Validation

\`\`\`bash
# Verify network isolation
ping $target  # Should fail
nmap -sP $target  # Should show host down

# Verify account disabled
Get-ADUser compromised_user | Select Enabled  # Should be False

# Verify process killed
Get-Process | Where Name -like "*malware*"  # Should be empty
\`\`\`

⚠️ DOCUMENT ALL CONTAINMENT ACTIONS WITH TIMESTAMPS ⚠️

EOF
}

generate_collect() {
    local collect_type="" host=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) collect_type="$2"; shift 2 ;;
            --host) host="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$collect_type" ]] && collect_type="all"
    [[ -z "$host" ]] && host="TARGET"

    cat << EOF
═══════════════════════════════════════════════════════════════
EVIDENCE COLLECTION COMMANDS
Type: $collect_type | Target: $host
═══════════════════════════════════════════════════════════════

## Order of Volatility (Collect in this order!)

1. Memory (RAM)
2. Running processes
3. Network connections
4. Open files
5. System time
6. Disk images
7. Logs

## Memory Collection

### Windows - WinPMEM
\`\`\`powershell
# Download WinPMEM from https://github.com/Velocidex/WinPmem
.\\winpmem_mini_x64.exe $host_memory_$(Get-Date -Format "yyyyMMdd_HHmmss").raw
\`\`\`

### Windows - DumpIt
\`\`\`powershell
# Simple memory dump
DumpIt.exe /O $host_memory.raw
\`\`\`

### Linux - LiME
\`\`\`bash
# Load LiME kernel module
sudo insmod lime-$(uname -r).ko "path=/evidence/${host}_memory.lime format=lime"
\`\`\`

### macOS - osxpmem
\`\`\`bash
sudo ./osxpmem -o /evidence/${host}_memory.aff4
\`\`\`

## Live Triage (Before Imaging)

### Windows Live Collection
\`\`\`powershell
# System info
systeminfo > $host_systeminfo.txt
hostname >> $host_systeminfo.txt
whoami /all >> $host_systeminfo.txt

# Running processes
Get-Process | Select-Object Name, Id, Path, StartTime | Export-Csv $host_processes.csv
tasklist /v > $host_tasklist.txt
wmic process list full > $host_wmic_process.txt

# Network connections
netstat -naob > $host_netstat.txt
Get-NetTCPConnection | Export-Csv $host_tcpconnections.csv

# Scheduled tasks
schtasks /query /fo CSV /v > $host_scheduledtasks.csv

# Services
Get-Service | Export-Csv $host_services.csv
sc query > $host_sc_query.txt

# Users and groups
net user > $host_users.txt
net localgroup administrators > $host_admins.txt

# Recent files
Get-ChildItem -Path C:\\Users -Recurse -File | Where LastWriteTime -gt (Get-Date).AddDays(-7) | Select FullName, LastWriteTime > $host_recent_files.txt

# Registry autoruns
reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run > $host_autoruns.txt
reg query HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run >> $host_autoruns.txt

# Prefetch files
Copy-Item C:\\Windows\\Prefetch\\* .\\$host_prefetch\\

# Event logs export
wevtutil epl Security $host_Security.evtx
wevtutil epl System $host_System.evtx
wevtutil epl Application $host_Application.evtx
wevtutil epl "Microsoft-Windows-PowerShell/Operational" $host_PowerShell.evtx
\`\`\`

### Linux Live Collection
\`\`\`bash
# Create evidence directory
mkdir -p /evidence/$host

# System info
date > /evidence/$host/collection_time.txt
uname -a > /evidence/$host/system_info.txt
hostname >> /evidence/$host/system_info.txt
uptime >> /evidence/$host/system_info.txt

# Running processes
ps auxwww > /evidence/$host/processes.txt
ps -ef --forest > /evidence/$host/process_tree.txt
lsof > /evidence/$host/open_files.txt

# Network
netstat -tulpn > /evidence/$host/netstat.txt
ss -tulpn > /evidence/$host/ss.txt
ip addr > /evidence/$host/ip_addr.txt
ip route > /evidence/$host/ip_route.txt
iptables -L -n > /evidence/$host/iptables.txt

# Users
cat /etc/passwd > /evidence/$host/passwd.txt
cat /etc/shadow > /evidence/$host/shadow.txt  # Need root
last > /evidence/$host/last_logins.txt
lastlog > /evidence/$host/lastlog.txt
who > /evidence/$host/who.txt

# Cron jobs
crontab -l > /evidence/$host/crontab_root.txt
ls -la /etc/cron.* > /evidence/$host/cron_dirs.txt
cat /etc/crontab > /evidence/$host/etc_crontab.txt

# Persistence locations
cat /etc/rc.local > /evidence/$host/rc_local.txt
systemctl list-unit-files > /evidence/$host/systemd_units.txt

# Logs
tar -czf /evidence/$host/var_log.tar.gz /var/log/

# Hash collection
find /evidence/$host -type f -exec sha256sum {} \\; > /evidence/$host/hashes.txt
\`\`\`

## Disk Imaging

### Windows - FTK Imager (GUI)
\`\`\`
File > Create Disk Image > Select Source > Physical Drive
Output: E01 format with compression
Verify image after creation
\`\`\`

### Linux - dd with progress
\`\`\`bash
# Full disk image
sudo dd if=/dev/sda bs=4M status=progress | gzip > $host_disk.img.gz

# With hashing
sudo dc3dd if=/dev/sda of=$host_disk.img hash=sha256 log=$host_disk.log

# Verify
sha256sum $host_disk.img
\`\`\`

### Remote Imaging
\`\`\`bash
# Via netcat (insecure - use only on isolated network)
# On evidence server:
nc -l -p 9000 | gzip -d > $host_disk.img

# On target:
dd if=/dev/sda bs=4M | gzip | nc EVIDENCE_SERVER 9000
\`\`\`

## Hash Everything!

\`\`\`bash
# Create hashes of all collected evidence
find ./evidence -type f -exec sha256sum {} \\; > evidence_hashes.txt
date >> evidence_hashes.txt
\`\`\`

## Chain of Custody

| Item | Description | Collected By | Date/Time | Hash (SHA256) |
|------|-------------|--------------|-----------|---------------|
| | Memory image | | | |
| | Disk image | | | |
| | Log exports | | | |

EOF
}

generate_report() {
    local incident=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --incident) incident="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$incident" ]] && incident="INC-$(date +%Y%m%d)-001"

    cat << EOF
═══════════════════════════════════════════════════════════════
INCIDENT REPORT: $incident
═══════════════════════════════════════════════════════════════

# Incident Report

**Incident ID:** $incident
**Report Date:** $(date +%Y-%m-%d)
**Classification:** [CONFIDENTIAL/INTERNAL/PUBLIC]
**Author:** [Your Name]
**Version:** 1.0

---

## Executive Summary

[2-3 paragraph summary for leadership]

- What happened?
- What was the impact?
- What was done to respond?
- What are the key recommendations?

---

## Incident Details

### Timeline

| Date/Time (UTC) | Event | Source |
|-----------------|-------|--------|
| YYYY-MM-DD HH:MM | Initial compromise | |
| | | |
| | | |
| $(date -u +"%Y-%m-%d %H:%M") | Incident reported complete | |

### Affected Systems

| Hostname | IP Address | Role | Status |
|----------|------------|------|--------|
| | | | Compromised/Contained/Restored |

### Affected Users

| Username | Role | Impact |
|----------|------|--------|
| | | |

### Indicators of Compromise

| Type | Value | Description |
|------|-------|-------------|
| IP | | C2 server |
| Domain | | Phishing domain |
| Hash (SHA256) | | Malware |
| File Path | | Malware location |

---

## Attack Analysis

### Initial Access
[How did the attacker gain initial access?]

### Execution
[What was executed? How?]

### Persistence
[Were any persistence mechanisms installed?]

### Privilege Escalation
[How did the attacker elevate privileges?]

### Defense Evasion
[What techniques were used to avoid detection?]

### Credential Access
[Were credentials compromised? How?]

### Discovery
[What reconnaissance did the attacker perform?]

### Lateral Movement
[How did the attacker spread?]

### Collection/Exfiltration
[Was data staged or exfiltrated?]

### Impact
[What was the ultimate impact?]

---

## Response Actions

### Containment
| Action | Time | Performed By | Result |
|--------|------|--------------|--------|
| | | | |

### Eradication
| Action | Time | Performed By | Result |
|--------|------|--------------|--------|
| | | | |

### Recovery
| Action | Time | Performed By | Result |
|--------|------|--------------|--------|
| | | | |

---

## Root Cause Analysis

### Contributing Factors
1.
2.
3.

### Root Cause
[Single sentence describing the fundamental cause]

---

## Recommendations

### Immediate (0-30 days)
1. [ ]
2. [ ]

### Short-term (30-90 days)
1. [ ]
2. [ ]

### Long-term (90+ days)
1. [ ]
2. [ ]

---

## Lessons Learned

### What Worked Well
-
-

### What Could Improve
-
-

### Detection Gap Analysis
| Gap | Current State | Recommendation |
|-----|---------------|----------------|
| | | |

---

## Appendices

### A. Evidence Inventory
[List of all collected evidence with hashes]

### B. Communication Log
[Record of all incident communications]

### C. Technical Details
[Detailed technical findings]

---

**Document Control**
| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | $(date +%Y-%m-%d) | | Initial report |

EOF
}

generate_comms() {
    local comms_type="" severity=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) comms_type="$2"; shift 2 ;;
            --severity) severity="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$comms_type" ]] && comms_type="executive-brief"
    [[ -z "$severity" ]] && severity="high"

    cat << EOF
═══════════════════════════════════════════════════════════════
COMMUNICATION TEMPLATE: $comms_type
Severity: $severity
═══════════════════════════════════════════════════════════════

## Executive Brief Template

**TO:** Executive Leadership
**FROM:** Security Team
**DATE:** $(date +"%B %d, %Y")
**RE:** Security Incident Update - [BRIEF TITLE]

### Situation Summary
[1-2 sentences: What happened at a high level]

### Current Status
- **Severity Level:** ${severity^^}
- **Status:** [Investigating/Contained/Resolved]
- **Business Impact:** [Minimal/Moderate/Significant/Severe]

### Key Facts
- [Bullet point 1]
- [Bullet point 2]
- [Bullet point 3]

### Actions Taken
- [Action 1]
- [Action 2]

### Next Steps
- [Next step 1]
- [Next step 2]

### Required Decisions
- [ ] [Decision needed from leadership]

### Questions?
Contact: [IR Lead] at [phone/email]

---

## User Notification Template

**Subject:** Important Security Notice - Action Required

Dear [User/Team],

Our security team has identified a security incident that may affect your account/system.

**What Happened:**
[Brief, non-technical description]

**What We're Doing:**
[Actions being taken]

**What You Need to Do:**
1. [Action item 1]
2. [Action item 2]

**What You Should Watch For:**
- Unexpected password reset emails
- Unusual account activity
- Suspicious emails

If you notice anything suspicious, please contact the Security Team immediately at [contact info].

Thank you for your cooperation.

Security Team

---

## IT Team Technical Brief

**INCIDENT BRIEF: [ID]**
**Time:** $(date -u +"%Y-%m-%d %H:%M UTC")
**Priority:** ${severity^^}

**Affected Systems:**
- [System 1]
- [System 2]

**Technical Details:**
[Technical description appropriate for IT staff]

**IOCs to Block/Watch:**
\`\`\`
IP: x.x.x.x
Domain: evil.com
Hash: abc123...
\`\`\`

**Required Actions:**
1. [ ] Block IOCs at firewall/proxy
2. [ ] Check affected systems for IOCs
3. [ ] Report any findings to IR team

**IR Team Contact:** [Name] at [contact]

---

## Status Update Template (Regular Cadence)

**INCIDENT STATUS UPDATE #X**
**Incident ID:** [ID]
**Update Time:** $(date -u +"%Y-%m-%d %H:%M UTC")

**Overall Status:** 🔴 Active / 🟡 Contained / 🟢 Resolved

**Since Last Update:**
- [What changed]
- [What was discovered]

**Current Phase:** [Detection/Containment/Eradication/Recovery]

**Open Actions:**
| Action | Owner | ETA |
|--------|-------|-----|
| | | |

**Next Update:** [Time]

---

## Regulatory/Legal Notification

**[DRAFT - REQUIRES LEGAL REVIEW]**

[Date]

[Regulatory Body/Individual]
[Address]

Re: Data Security Incident Notification

Dear [Recipient]:

We are writing to notify you of a data security incident that [brief description].

**What Happened:**
On [date], we discovered [description]. Our investigation determined that [scope].

**What Information Was Involved:**
[Types of data affected]

**What We Are Doing:**
[Remediation steps]

**What You Can Do:**
[Recommended protective actions]

**For More Information:**
[Contact information]

[Signature]

EOF
}

case "${1:-}" in
    checklist) shift; generate_checklist "$@" ;;
    contain) shift; generate_contain "$@" ;;
    collect) shift; generate_collect "$@" ;;
    report) shift; generate_report "$@" ;;
    comms) shift; generate_comms "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
