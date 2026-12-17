#!/bin/bash
# Security Engineer Toolkit
# Usage: seceng.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
Security Engineer Toolkit

Commands:
  deployment-check   Check security tool deployment status
  config-validate    Validate configuration against baseline
  harden            Generate hardening scripts/commands
  coverage-audit    Audit security tool coverage across assets
  change-request    Generate change request documentation

Examples:
  seceng.sh deployment-check --tool crowdstrike
  seceng.sh config-validate --type firewall --baseline cis
  seceng.sh harden --os windows-server-2022 --baseline cis-l1
  seceng.sh coverage-audit --scope servers
  seceng.sh change-request --change "Deploy SIEM agent to DMZ"
EOF
}

deployment_check() {
    local tool=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --tool) tool="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
DEPLOYMENT STATUS CHECK: ${tool:-ALL TOOLS}
Generated: $(date +"%Y-%m-%d %H:%M")
═══════════════════════════════════════════════════════════════

## Agent Verification Commands

### CrowdStrike Falcon
\`\`\`bash
# Windows
sc query csagent
Get-Service -Name CSFalconService

# Linux
systemctl status falcon-sensor
/opt/CrowdStrike/falconctl -g --aid

# macOS
sudo /Applications/Falcon.app/Contents/Resources/falconctl stats
\`\`\`

### Microsoft Defender for Endpoint
\`\`\`bash
# Windows
Get-MpComputerStatus
sc query sense

# Linux
mdatp health

# macOS
mdatp health
\`\`\`

### SentinelOne
\`\`\`bash
# Windows
sc query SentinelAgent
"C:\Program Files\SentinelOne\Sentinel Agent\SentinelCtl.exe" status

# Linux
sentinelctl status

# macOS
sentinelctl status
\`\`\`

### Splunk Universal Forwarder
\`\`\`bash
# All platforms
/opt/splunkforwarder/bin/splunk status
/opt/splunkforwarder/bin/splunk list forward-server

# Windows
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" status
\`\`\`

### Elastic Agent
\`\`\`bash
# Linux/macOS
elastic-agent status

# Windows
& "C:\Program Files\Elastic\Agent\elastic-agent.exe" status
\`\`\`

## Fleet-Wide Verification Queries

### Splunk - Check agent heartbeats
\`\`\`spl
| tstats count where index=* by host
| search count > 0
| stats dc(host) as active_hosts
\`\`\`

### Elastic - Check agent enrollment
\`\`\`
GET .fleet-agents/_search
{ "size": 0, "aggs": { "status": { "terms": { "field": "status" }}}}
\`\`\`

### CrowdStrike API - Host coverage
\`\`\`bash
curl -X GET "https://api.crowdstrike.com/devices/queries/devices/v1" \
  -H "Authorization: Bearer \$TOKEN"
\`\`\`

## Coverage Report Template

| Asset Type | Total | Protected | Gap | % Coverage |
|------------|-------|-----------|-----|------------|
| Workstations | | | | |
| Servers | | | | |
| Virtual Machines | | | | |
| Cloud Instances | | | | |
| Containers | | | | |

## Remediation Actions

### Missing Agent Installation
\`\`\`bash
# Remote install via PsExec (Windows)
psexec \\\\hostname -s msiexec /i \\\\share\agent.msi /qn

# Remote install via SSH (Linux)
ssh root@hostname "curl -sL https://agent-url | bash"

# Ansible playbook
ansible-playbook -i inventory deploy_edr.yml
\`\`\`

## Health Check Items

- [ ] Agent version current
- [ ] Agent communicating with console
- [ ] Policies applied correctly
- [ ] Real-time protection enabled
- [ ] Last scan completed successfully

EOF
}

config_validate() {
    local config_type="" baseline="cis"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) config_type="$2"; shift 2 ;;
            --baseline) baseline="$2"; shift 2 ;;
            --config) shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
CONFIGURATION VALIDATION
Type: ${config_type:-general}
Baseline: $baseline
═══════════════════════════════════════════════════════════════

## Validation Tools

### CIS-CAT Pro (CIS Benchmarks)
\`\`\`bash
# Run assessment
./CIS-CAT.sh -a -b benchmarks/CIS_Ubuntu_Linux_20.04_LTS_Benchmark.xml

# Export results
./CIS-CAT.sh -a -b benchmark.xml -r /output/
\`\`\`

### OpenSCAP (RHEL/CentOS)
\`\`\`bash
# Scan system
oscap xccdf eval --profile cis --results results.xml /usr/share/xml/scap/ssg/content/ssg-rhel8-ds.xml

# Generate report
oscap xccdf generate report results.xml > report.html
\`\`\`

### Microsoft Security Compliance Toolkit
\`\`\`powershell
# Compare current config to baseline
Import-Module PolicyAnalyzer
Compare-GPOBaseline -PolicyGPO "Current" -BaselineGPO "CIS L1"
\`\`\`

## Firewall Configuration Checks

### iptables/nftables
\`\`\`bash
# List rules
iptables -L -n -v
nft list ruleset

# Verify expected rules exist
iptables -C INPUT -p tcp --dport 22 -j ACCEPT

# Check default policies
iptables -L INPUT | head -1  # Should be DROP/REJECT
\`\`\`

### Windows Firewall
\`\`\`powershell
# Export configuration
netsh advfirewall export "firewall-config.wfw"

# Check profiles
Get-NetFirewallProfile | Select Name, Enabled, DefaultInboundAction

# List rules
Get-NetFirewallRule | Where-Object {$_.Enabled -eq 'True'} | Format-Table
\`\`\`

## Common Configuration Checks

### Password Policy
\`\`\`bash
# Linux
grep -E "^PASS_MAX_DAYS|^PASS_MIN_DAYS|^PASS_MIN_LEN|^PASS_WARN_AGE" /etc/login.defs
\`\`\`

\`\`\`powershell
# Windows
net accounts
secedit /export /cfg c:\secpol.cfg
\`\`\`

### SSH Configuration
\`\`\`bash
# Check secure settings
grep -E "^PermitRootLogin|^PasswordAuthentication|^PubkeyAuthentication|^Protocol" /etc/ssh/sshd_config

# Expected secure values:
# PermitRootLogin no
# PasswordAuthentication no
# PubkeyAuthentication yes
# Protocol 2
\`\`\`

### Audit Logging
\`\`\`bash
# Linux - auditd
auditctl -l
systemctl status auditd

# Windows
auditpol /get /category:*
\`\`\`

## Validation Checklist

| Control | Expected | Actual | Status |
|---------|----------|--------|--------|
| Firewall enabled | Yes | | ✅/❌ |
| Default deny inbound | Yes | | ✅/❌ |
| SSH root login disabled | Yes | | ✅/❌ |
| Password complexity | Enabled | | ✅/❌ |
| Audit logging | Enabled | | ✅/❌ |
| Auto-updates | Enabled | | ✅/❌ |

EOF
}

generate_hardening() {
    local os="" baseline="cis-l1"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --os) os="$2"; shift 2 ;;
            --baseline) baseline="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
HARDENING GUIDE: ${os:-linux}
Baseline: $baseline
═══════════════════════════════════════════════════════════════

## Linux Hardening Script

\`\`\`bash
#!/bin/bash
# Linux Hardening Script - CIS Benchmark Aligned
# WARNING: Test in non-production first!

set -e

echo "[*] Starting hardening..."

# 1. Filesystem Configuration
echo "[*] Configuring filesystem..."
# Disable unused filesystems
cat >> /etc/modprobe.d/CIS.conf << MODPROBE
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install udf /bin/true
MODPROBE

# 2. Secure Boot Settings
echo "[*] Securing bootloader..."
chmod 600 /boot/grub2/grub.cfg 2>/dev/null || chmod 600 /boot/grub/grub.cfg

# 3. Process Hardening
echo "[*] Enabling process hardening..."
cat >> /etc/sysctl.conf << SYSCTL
# Kernel hardening
kernel.randomize_va_space = 2
kernel.exec-shield = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1

# Network hardening
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.tcp_syncookies = 1
SYSCTL
sysctl -p

# 4. User Accounts
echo "[*] Securing user accounts..."
# Set password policies
sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs
sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/' /etc/login.defs
sed -i 's/^PASS_MIN_LEN.*/PASS_MIN_LEN    14/' /etc/login.defs
sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   7/' /etc/login.defs

# Lock inactive accounts
useradd -D -f 30

# 5. SSH Hardening
echo "[*] Hardening SSH..."
cat > /etc/ssh/sshd_config.d/hardening.conf << SSH
Protocol 2
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
X11Forwarding no
MaxAuthTries 4
ClientAliveInterval 300
ClientAliveCountMax 0
LoginGraceTime 60
AllowTcpForwarding no
Banner /etc/issue.net
SSH
systemctl restart sshd

# 6. Firewall
echo "[*] Configuring firewall..."
systemctl enable firewalld
systemctl start firewalld
firewall-cmd --set-default-zone=drop
firewall-cmd --permanent --add-service=ssh
firewall-cmd --reload

echo "[+] Hardening complete. REBOOT REQUIRED."
\`\`\`

## Windows Hardening Script

\`\`\`powershell
# Windows Server Hardening - CIS Aligned
# Run as Administrator

Write-Host "[*] Starting Windows hardening..."

# 1. Password Policy
Write-Host "[*] Setting password policy..."
net accounts /minpwlen:14 /maxpwage:90 /minpwage:1 /uniquepw:24

# 2. Account Lockout Policy
net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30

# 3. Audit Policy
Write-Host "[*] Configuring audit policy..."
auditpol /set /category:"Account Logon" /success:enable /failure:enable
auditpol /set /category:"Account Management" /success:enable /failure:enable
auditpol /set /category:"Logon/Logoff" /success:enable /failure:enable
auditpol /set /category:"Object Access" /success:enable /failure:enable
auditpol /set /category:"Policy Change" /success:enable /failure:enable
auditpol /set /category:"Privilege Use" /success:enable /failure:enable
auditpol /set /category:"System" /success:enable /failure:enable

# 4. Disable unnecessary services
Write-Host "[*] Disabling unnecessary services..."
\$ServicesToDisable = @(
    'RemoteRegistry',
    'Spooler',  # If not needed
    'SNMP',
    'TelnetClient'
)
foreach (\$svc in \$ServicesToDisable) {
    Set-Service -Name \$svc -StartupType Disabled -ErrorAction SilentlyContinue
}

# 5. Enable Windows Firewall
Write-Host "[*] Enabling Windows Firewall..."
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultInboundAction Block
Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Allow

# 6. Disable SMBv1
Write-Host "[*] Disabling SMBv1..."
Disable-WindowsOptionalFeature -Online -FeatureName smb1protocol -NoRestart

# 7. Enable PowerShell logging
Write-Host "[*] Enabling PowerShell logging..."
New-Item -Path "HKLM:\SOFTWARE\Wow6432Node\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Wow6432Node\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1

Write-Host "[+] Hardening complete. REBOOT RECOMMENDED."
\`\`\`

## Post-Hardening Verification

\`\`\`bash
# Run CIS-CAT or similar after hardening
# Compare before/after scores
# Document exceptions

# Linux
lynis audit system

# Windows
# Use Microsoft Security Compliance Toolkit
\`\`\`

EOF
}

coverage_audit() {
    local scope="all"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --scope) scope="$2"; shift 2 ;;
            --assets) shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
SECURITY TOOL COVERAGE AUDIT
Scope: $scope
═══════════════════════════════════════════════════════════════

## Data Collection Queries

### Asset Inventory (from CMDB/AD)
\`\`\`powershell
# Get all computers from AD
Get-ADComputer -Filter * -Properties OperatingSystem | 
  Export-Csv -Path ad_computers.csv
\`\`\`

### EDR Coverage Check
\`\`\`bash
# CrowdStrike API
curl -X GET "https://api.crowdstrike.com/devices/queries/devices/v1" \\
  -H "Authorization: Bearer \$TOKEN" | jq '.resources'

# Compare against AD inventory
\`\`\`

### SIEM Agent Coverage
\`\`\`spl
| tstats latest(_time) as last_seen where index=* by host
| eval age_hours=round((now()-last_seen)/3600,1)
| where age_hours < 24
| stats dc(host) as active_hosts
\`\`\`

## Coverage Matrix

| Tool | Workstations | Servers | Cloud | Containers |
|------|-------------|---------|-------|------------|
| EDR | __ / __ | __ / __ | __ / __ | __ / __ |
| SIEM Agent | __ / __ | __ / __ | __ / __ | N/A |
| Vuln Scanner | __ / __ | __ / __ | __ / __ | __ / __ |
| DLP | __ / __ | __ / __ | __ / __ | N/A |
| Backup | __ / __ | __ / __ | __ / __ | N/A |

## Gap Identification

### Missing EDR
| Hostname | IP | OS | Owner | Reason |
|----------|----|----|-------|--------|
| | | | | |

### Missing SIEM Logging
| Hostname | IP | OS | Owner | Reason |
|----------|----|----|-------|--------|
| | | | | |

## Remediation Tracking

| Gap | Count | Owner | Due Date | Status |
|-----|-------|-------|----------|--------|
| EDR missing | | | | |
| SIEM agent missing | | | | |
| Outdated agents | | | | |

EOF
}

change_request() {
    local change=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --change) change="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$change" ]] && { echo "Error: --change required"; exit 1; }

    cat << EOF
═══════════════════════════════════════════════════════════════
CHANGE REQUEST DOCUMENT
═══════════════════════════════════════════════════════════════

## Change Details

**Change Title:** $change
**Requested By:** $(whoami)
**Date Submitted:** $(date +%Y-%m-%d)
**Target Implementation:** [Date]

## Description

[Detailed description of the change]

## Business Justification

[Why is this change needed? What problem does it solve?]

## Technical Details

### Scope
- Systems affected:
- Users affected:
- Services affected:

### Implementation Steps
1. [ ] Pre-change backup/snapshot
2. [ ] [Step 2]
3. [ ] [Step 3]
4. [ ] Verification testing
5. [ ] Documentation update

### Rollback Plan
1. [ ] [Rollback step 1]
2. [ ] [Rollback step 2]
3. [ ] Verify rollback successful

## Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| Service disruption | Low/Med/High | Low/Med/High | |
| Security exposure | Low/Med/High | Low/Med/High | |
| Data loss | Low/Med/High | Low/Med/High | |

**Overall Risk Level:** [Low/Medium/High]

## Testing Plan

### Pre-Implementation Testing
- [ ] Lab environment test
- [ ] Security review

### Post-Implementation Verification
- [ ] Service availability
- [ ] Security controls functioning
- [ ] Logging working

## Approvals Required

| Role | Name | Approval | Date |
|------|------|----------|------|
| Security Manager | | ☐ | |
| Change Manager | | ☐ | |
| System Owner | | ☐ | |

## Communication Plan

- Pre-change notification:
- Stakeholders to notify:
- Post-change communication:

EOF
}

case "${1:-}" in
    deployment-check) shift; deployment_check "$@" ;;
    config-validate) shift; config_validate "$@" ;;
    harden) shift; generate_hardening "$@" ;;
    coverage-audit) shift; coverage_audit "$@" ;;
    change-request) shift; change_request "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
