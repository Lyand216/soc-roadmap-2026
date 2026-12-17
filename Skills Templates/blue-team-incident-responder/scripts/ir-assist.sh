#!/bin/bash
# Incident Response Assistant
set -euo pipefail

usage() {
    cat << EOF
Incident Response Assistant

Usage: ir-assist <command> [options]

Commands:
    checklist <type>    Get IR checklist (ransomware, phishing, malware, data-breach)
    contain [options]   Generate containment commands
    collect [options]   Evidence collection guidance
    doc <subcommand>    Incident documentation

Examples:
    ir-assist checklist ransomware
    ir-assist contain --platform windows --action isolate-host
    ir-assist collect --platform windows
EOF
}

cmd_checklist() {
    local type="${1:-generic}"
    
    case "$type" in
        ransomware)
            cat << 'EOF'
# RANSOMWARE INCIDENT CHECKLIST

## IMMEDIATE (0-15 min)
- [ ] Isolate affected systems from network
- [ ] Preserve ransom note (screenshot, copy)
- [ ] Identify ransomware variant (ID Ransomware: https://id-ransomware.malwarehunterteam.com/)
- [ ] Check for active encryption (stop if possible)
- [ ] Notify incident commander / management

## SHORT-TERM (15-60 min)
- [ ] Identify patient zero (first infected system)
- [ ] Determine spread mechanism (SMB, RDP, phishing)
- [ ] Check backup integrity (DO NOT connect to network)
- [ ] Preserve logs (SIEM, firewall, proxy, EDR)
- [ ] Collect IOCs (hashes, IPs, domains)

## CONTAINMENT
- [ ] Block C2 domains/IPs at firewall
- [ ] Disable compromised accounts
- [ ] Reset passwords for affected scope
- [ ] Patch exploitation vector if known
- [ ] Enable enhanced logging

## ERADICATION
- [ ] Reimage affected systems (do not decrypt in place)
- [ ] Restore from clean backups
- [ ] Validate restored systems are clean
- [ ] Monitor for reinfection

## RECOVERY
- [ ] Gradual reconnection with monitoring
- [ ] Verify business operations restored
- [ ] Document lessons learned

## DO NOT
- Do NOT pay ransom without legal/exec approval
- Do NOT connect backups to infected network
- Do NOT reboot encrypted systems (may lose keys)
EOF
            ;;
        phishing)
            cat << 'EOF'
# PHISHING INCIDENT CHECKLIST

## IMMEDIATE
- [ ] Identify all recipients of phishing email
- [ ] Check who clicked/opened (proxy logs, email gateway)
- [ ] Quarantine email from all mailboxes
- [ ] Block sender domain/IP

## ASSESSMENT
- [ ] Analyze phishing email headers
- [ ] Extract IOCs (URLs, attachments, sender)
- [ ] Check attachment in sandbox
- [ ] Determine if credentials were harvested

## IF CREDENTIALS COMPROMISED
- [ ] Force password reset for affected users
- [ ] Check for suspicious logins (impossible travel, new devices)
- [ ] Review email forwarding rules
- [ ] Check OAuth app grants
- [ ] Enable MFA if not already

## IF MALWARE DELIVERED
- [ ] Isolate affected endpoints
- [ ] Run EDR scan
- [ ] Collect forensic artifacts
- [ ] Follow malware playbook

## COMMUNICATION
- [ ] Alert affected users
- [ ] Send awareness reminder to org
- [ ] Report to anti-phishing (reportphishing@apwg.org)
EOF
            ;;
        malware)
            cat << 'EOF'
# MALWARE INCIDENT CHECKLIST

## DETECTION & IDENTIFICATION
- [ ] Identify malware type/family
- [ ] Collect file hash (MD5, SHA256)
- [ ] Check VirusTotal for analysis
- [ ] Determine infection vector

## CONTAINMENT
- [ ] Isolate infected systems
- [ ] Block known C2 infrastructure
- [ ] Disable auto-run mechanisms
- [ ] Quarantine malware sample

## ANALYSIS
- [ ] Submit to sandbox (Any.Run, Hybrid Analysis)
- [ ] Extract IOCs (C2, mutexes, registry keys)
- [ ] Identify persistence mechanisms
- [ ] Document capabilities

## ERADICATION
- [ ] Remove malware files
- [ ] Clean registry keys
- [ ] Remove scheduled tasks
- [ ] Delete malicious services
- [ ] Consider reimaging

## VALIDATION
- [ ] Verify removal complete
- [ ] Monitor for reinfection
- [ ] Update detection rules
EOF
            ;;
        *)
            echo "Available checklists: ransomware, phishing, malware, data-breach, insider-threat"
            ;;
    esac
}

cmd_contain() {
    local platform="" action="" target=""
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --platform) platform="$2"; shift 2 ;;
            --action) action="$2"; shift 2 ;;
            --ip) target="$2"; shift 2 ;;
            --user) target="$2"; shift 2 ;;
            --host) target="$2"; shift 2 ;;
            --pid) target="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    echo "=== Containment Commands ==="
    echo "Platform: $platform | Action: $action | Target: $target"
    echo ""
    
    case "$platform-$action" in
        windows-isolate-host)
            cat << 'EOF'
# Windows Host Isolation

# Disable network adapters (PowerShell as Admin)
Get-NetAdapter | Disable-NetAdapter -Confirm:$false

# Or via firewall (block all except management)
netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound
netsh advfirewall firewall add rule name="Allow Management" dir=in action=allow remoteip=<MGMT_IP>

# CrowdStrike Falcon isolation
# Use Falcon console or API to network contain host

# Carbon Black isolation
# Use CB console to isolate endpoint
EOF
            ;;
        windows-kill-process)
            echo "# Kill process by PID"
            echo "taskkill /F /PID $target"
            echo ""
            echo "# Kill by name"
            echo "taskkill /F /IM malware.exe"
            echo ""
            echo "# PowerShell"
            echo "Stop-Process -Id $target -Force"
            ;;
        linux-kill-process)
            echo "# Kill process"
            echo "kill -9 $target"
            echo ""
            echo "# Find and kill by name"
            echo "pkill -9 -f 'malware'"
            ;;
        network-block-ip)
            cat << EOF
# Block IP at firewall

# iptables (Linux)
iptables -A INPUT -s $target -j DROP
iptables -A OUTPUT -d $target -j DROP

# Windows Firewall
netsh advfirewall firewall add rule name="Block $target" dir=in action=block remoteip=$target
netsh advfirewall firewall add rule name="Block $target Out" dir=out action=block remoteip=$target

# Palo Alto (API)
# Add to EDL or create block rule

# CrowdStrike IOC
# Add to custom IOC with block action
EOF
            ;;
        *-disable-user)
            cat << EOF
# Disable user account: $target

# Active Directory (PowerShell)
Disable-ADAccount -Identity "$target"

# Force logoff
# Query sessions
query user /server:<hostname>
# Logoff
logoff <session_id> /server:<hostname>

# Azure AD
# Revoke sessions in Azure portal or:
Revoke-AzureADUserAllRefreshToken -ObjectId <user-object-id>
EOF
            ;;
        *)
            echo "Usage: ir-assist contain --platform <win/linux/network> --action <action>"
            echo "Actions: isolate-host, kill-process, block-ip, disable-user, quarantine-file"
            ;;
    esac
}

cmd_collect() {
    local platform="" output="./evidence"
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --platform) platform="$2"; shift 2 ;;
            --output) output="$2"; shift 2 ;;
            --type) type="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    case "$platform" in
        windows)
            cat << 'EOF'
# Windows Evidence Collection

# Create evidence folder
mkdir C:\Evidence

# System info
systeminfo > C:\Evidence\systeminfo.txt
hostname > C:\Evidence\hostname.txt
whoami /all > C:\Evidence\whoami.txt

# Network
ipconfig /all > C:\Evidence\ipconfig.txt
netstat -ano > C:\Evidence\netstat.txt
arp -a > C:\Evidence\arp.txt
route print > C:\Evidence\routes.txt

# Processes
tasklist /v > C:\Evidence\tasklist.txt
wmic process list full > C:\Evidence\wmic_process.txt

# Services
sc query > C:\Evidence\services.txt

# Users & Sessions
net user > C:\Evidence\users.txt
net localgroup administrators > C:\Evidence\admins.txt
query user > C:\Evidence\sessions.txt

# Scheduled Tasks
schtasks /query /fo CSV > C:\Evidence\schtasks.csv

# Startup
wmic startup list full > C:\Evidence\startup.txt

# Recent files (PowerShell)
Get-ChildItem -Path C:\Users -Recurse -ErrorAction SilentlyContinue | 
    Where-Object {$_.LastWriteTime -gt (Get-Date).AddDays(-7)} > C:\Evidence\recent_files.txt

# Event logs (export)
wevtutil epl Security C:\Evidence\Security.evtx
wevtutil epl System C:\Evidence\System.evtx
wevtutil epl Application C:\Evidence\Application.evtx

# Prefetch
copy C:\Windows\Prefetch\*.pf C:\Evidence\Prefetch\

# Browser history (manual collection recommended)
EOF
            ;;
        linux)
            cat << 'EOF'
# Linux Evidence Collection

# Create evidence folder
mkdir -p /tmp/evidence

# System info
uname -a > /tmp/evidence/uname.txt
hostname > /tmp/evidence/hostname.txt
cat /etc/os-release > /tmp/evidence/os-release.txt
uptime > /tmp/evidence/uptime.txt

# Users
cat /etc/passwd > /tmp/evidence/passwd.txt
cat /etc/shadow > /tmp/evidence/shadow.txt  # if root
last > /tmp/evidence/last.txt
w > /tmp/evidence/w.txt
who > /tmp/evidence/who.txt

# Network
ip addr > /tmp/evidence/ip_addr.txt
netstat -tulpn > /tmp/evidence/netstat.txt
ss -tulpn > /tmp/evidence/ss.txt
cat /etc/hosts > /tmp/evidence/hosts.txt

# Processes
ps auxf > /tmp/evidence/ps.txt
top -bn1 > /tmp/evidence/top.txt
lsof -i > /tmp/evidence/lsof_network.txt

# Persistence
crontab -l > /tmp/evidence/crontab.txt 2>/dev/null
ls -la /etc/cron.* > /tmp/evidence/cron_dirs.txt
systemctl list-units --type=service > /tmp/evidence/services.txt

# Logs
cp /var/log/auth.log /tmp/evidence/
cp /var/log/syslog /tmp/evidence/
cp /var/log/secure /tmp/evidence/ 2>/dev/null

# History
cp ~/.bash_history /tmp/evidence/bash_history.txt 2>/dev/null

# Hash evidence
find /tmp/evidence -type f -exec sha256sum {} \; > /tmp/evidence/hashes.txt
EOF
            ;;
        *)
            echo "Usage: ir-assist collect --platform <windows|linux> --output <path>"
            ;;
    esac
}

# Main
case "${1:-}" in
    checklist) shift; cmd_checklist "$@" ;;
    contain) shift; cmd_contain "$@" ;;
    collect) shift; cmd_collect "$@" ;;
    doc) echo "Documentation: ir-assist doc new|add|report" ;;
    workflow) echo "Interactive workflow: ir-assist workflow --type <incident-type>" ;;
    -h|--help|help|"") usage ;;
    *) echo "Unknown command: $1"; usage; exit 1 ;;
esac
