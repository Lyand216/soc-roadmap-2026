#!/bin/bash
# SOC L3 Hunt Lead / Advanced Analysis
# Usage: hunt-lead.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
SOC L3 Hunt Lead / Advanced Analysis

Commands:
  hunt           Generate advanced threat hunt plan
  malware-triage Quick malware triage before sandbox
  mentor         Generate training notes for junior analysts
  gap-analysis   Analyze detection coverage gaps
  runbook        Create incident runbook for new threat

Examples:
  hunt-lead.sh hunt --technique T1055 --scope enterprise
  hunt-lead.sh malware-triage --file suspicious.exe
  hunt-lead.sh mentor --topic "c2_investigation"
  hunt-lead.sh gap-analysis --attack-layer endpoint
  hunt-lead.sh runbook --threat "BlackCat Ransomware"
EOF
}

generate_hunt() {
    local technique="" scope="enterprise"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --technique) technique="$2"; shift 2 ;;
            --scope) scope="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$technique" ]] && { echo "Error: --technique required (e.g., T1055)"; exit 1; }

    cat << EOF
═══════════════════════════════════════════════════════════════
ADVANCED THREAT HUNT: $technique
Scope: $scope
Lead: $(whoami)
Date: $(date +%Y-%m-%d)
═══════════════════════════════════════════════════════════════

## Hunt Hypothesis

Based on MITRE ATT&CK technique $technique, adversaries may be [description].
If this technique is being used, we expect to observe [observable].

## Data Sources Required

| Source | Index/Table | Retention | Status |
|--------|-------------|-----------|--------|
| EDR Process Events | edr-* | 90 days | [ ] Available |
| Windows Security | win-security-* | 30 days | [ ] Available |
| Network Flow | netflow-* | 14 days | [ ] Available |
| DNS | dns-* | 30 days | [ ] Available |

## Hunt Queries (Advanced)

### Splunk - Statistical Anomaly Detection
index=edr sourcetype=process_creation
| eventstats avg(process_count) as avg_proc stdev(process_count) as stdev_proc by parent_process
| where process_count > (avg_proc + 3*stdev_proc)
| table _time, host, parent_process, process, process_count, avg_proc

### Elastic - Rare Parent-Child Relationships
GET edr-*/_search
{
  "size": 0,
  "query": { "range": { "@timestamp": { "gte": "now-7d" }}},
  "aggs": {
    "parent_child": {
      "composite": {
        "sources": [
          { "parent": { "terms": { "field": "process.parent.name" }}},
          { "child": { "terms": { "field": "process.name" }}}
        ]
      },
      "aggs": {
        "host_count": { "cardinality": { "field": "host.name" }}
      }
    }
  }
}

### KQL (Defender/Sentinel) - Unusual Process Tree
DeviceProcessEvents
| where Timestamp > ago(7d)
| summarize ProcessCount=count(), HostCount=dcount(DeviceName) by InitiatingProcessFileName, FileName
| where HostCount < 3 and ProcessCount < 10

## Analysis Steps

1. [ ] Validate data source availability
2. [ ] Run baseline queries (what's normal?)
3. [ ] Run anomaly detection queries
4. [ ] Stack results (rare = suspicious)
5. [ ] Investigate top anomalies
6. [ ] Document findings
7. [ ] Create detection rules for confirmed gaps

## Expected False Positives

- Administrative tools (psexec, wmic for sysadmins)
- Software deployment tools
- Legitimate automation scripts
- Developer environments

## Hunt Findings Template

| Finding | Host | User | Verdict | Action |
|---------|------|------|---------|--------|
| | | | TP/FP/Suspicious | |

## Escalation Criteria

Escalate to IR if:
- Confirmed malicious process execution
- C2 communication detected
- Lateral movement observed
- Data staging/exfiltration indicators

EOF
}

malware_triage() {
    local file=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --file) file="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$file" ]] && { echo "Error: --file required"; exit 1; }

    cat << EOF
═══════════════════════════════════════════════════════════════
MALWARE TRIAGE: $file
═══════════════════════════════════════════════════════════════

## Quick Triage Commands (DO ON ISOLATED VM)

### 1. File Identification
file "$file"
sha256sum "$file"
sha1sum "$file"
md5sum "$file"

### 2. String Analysis
strings -a "$file" | head -100
strings -a "$file" | grep -iE "(http|https|ftp|\\\\\\\\|cmd|powershell|eval|exec)"
strings -a "$file" | grep -E "([0-9]{1,3}\\.){3}[0-9]{1,3}"

### 3. PE Analysis (Windows executables)
# Using objdump (cross-platform)
objdump -x "$file" | head -50

# Or with pe-tools
pehash "$file"
peframe "$file"

### 4. Check for Packers/Obfuscation
# Entropy check (high entropy = packed/encrypted)
ent "$file"

# DIE (Detect It Easy) if available
die "$file"

### 5. YARA Scan
yara -r /path/to/rules/ "$file"

## Automated Sandbox Submission

### VirusTotal
curl -X POST "https://www.virustotal.com/api/v3/files" \\
  -H "x-apikey: \$VT_API_KEY" \\
  --form file=@"$file"

### Hybrid Analysis
curl -X POST "https://www.hybrid-analysis.com/api/v2/submit/file" \\
  -H "api-key: \$HA_API_KEY" \\
  -F "file=@$file" -F "environment_id=120"

### Any.Run (manual)
# Upload at: https://any.run/

## Quick Verdict Indicators

### MALICIOUS Indicators
- [ ] High entropy (>7.5) - likely packed
- [ ] Suspicious strings (cmd, powershell, encoded)
- [ ] Network indicators (IPs, domains)
- [ ] Known packer signatures
- [ ] Anti-VM/Anti-debug strings

### SUSPICIOUS Indicators
- [ ] UPX or other packing
- [ ] No version info
- [ ] Unusual section names
- [ ] Self-modifying code patterns

### LIKELY BENIGN Indicators
- [ ] Valid digital signature
- [ ] Known software vendor
- [ ] Normal entropy
- [ ] Standard imports

## Triage Decision

| Factor | Value | Risk |
|--------|-------|------|
| File type | | |
| Size | | |
| Entropy | | |
| Strings | | |
| VirusTotal | /70 | |
| Verdict | | |

## Next Steps

- [ ] MALICIOUS → Full sandbox analysis, IOC extraction, detection rules
- [ ] SUSPICIOUS → Deeper static analysis, controlled detonation
- [ ] BENIGN → Document and close

EOF
}

mentor_notes() {
    local topic=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --topic) topic="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$topic" ]] && topic="general_investigation"

    cat << EOF
═══════════════════════════════════════════════════════════════
MENTOR NOTES: $topic
For: L1/L2 Analysts
Author: $(whoami) (L3)
Date: $(date +%Y-%m-%d)
═══════════════════════════════════════════════════════════════

## Training Module: ${topic//_/ }

### Key Concepts

1. **Always start with context**
   - What triggered the alert?
   - What is the baseline for this environment?
   - Is this expected behavior for this user/system?

2. **Follow the evidence trail**
   - Don't tunnel vision on one indicator
   - Pivot to related events (same host, user, timeframe)
   - Build a timeline before making conclusions

3. **Document everything**
   - Your notes are evidence
   - Future you (and others) need to understand your logic
   - Screenshots > descriptions

### Common Mistakes to Avoid

❌ Closing alerts without investigation
❌ Only checking one log source
❌ Ignoring context (time of day, user role)
❌ Not asking for help when stuck
❌ Forgetting to document false positives

### Investigation Framework

\`\`\`
OBSERVE → What exactly happened?
ORIENT  → Is this normal? What's the context?
DECIDE  → Benign, suspicious, or malicious?
ACT     → Close, investigate further, or escalate
\`\`\`

### When to Escalate to L3

- You've spent 30+ minutes without progress
- Multiple systems affected
- Confirmed malicious activity
- Unfamiliar attack technique
- High-value target involved

### Recommended Learning

- [ ] MITRE ATT&CK Navigator exercises
- [ ] Blue Team Labs Online
- [ ] CyberDefenders challenges
- [ ] LetsDefend practice alerts

### Today's Coaching Challenge

Take your next 3 alerts and:
1. Write a 3-sentence summary BEFORE investigating
2. Create a hypothesis of what happened
3. List 3 log sources you'll check
4. Time yourself - aim for 15min initial triage

### Questions for Reflection

1. What's the difference between suspicious and malicious?
2. How do you determine if an IP is truly malicious?
3. What makes a good investigation timeline?
4. When should you NOT close an alert as false positive?

EOF
}

gap_analysis() {
    local layer="endpoint"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --attack-layer) layer="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
DETECTION GAP ANALYSIS: $layer Layer
═══════════════════════════════════════════════════════════════

## Coverage Matrix (MITRE ATT&CK)

### Initial Access (TA0001)
| Technique | ID | Detection Rule | Coverage |
|-----------|-----|----------------|----------|
| Phishing | T1566 | | [ ] None [ ] Partial [ ] Full |
| Valid Accounts | T1078 | | [ ] None [ ] Partial [ ] Full |
| External Services | T1133 | | [ ] None [ ] Partial [ ] Full |

### Execution (TA0002)
| Technique | ID | Detection Rule | Coverage |
|-----------|-----|----------------|----------|
| PowerShell | T1059.001 | | [ ] None [ ] Partial [ ] Full |
| Command Shell | T1059.003 | | [ ] None [ ] Partial [ ] Full |
| Scheduled Task | T1053 | | [ ] None [ ] Partial [ ] Full |

### Persistence (TA0003)
| Technique | ID | Detection Rule | Coverage |
|-----------|-----|----------------|----------|
| Registry Run Keys | T1547.001 | | [ ] None [ ] Partial [ ] Full |
| Scheduled Task | T1053.005 | | [ ] None [ ] Partial [ ] Full |
| Create Account | T1136 | | [ ] None [ ] Partial [ ] Full |

### Privilege Escalation (TA0004)
| Technique | ID | Detection Rule | Coverage |
|-----------|-----|----------------|----------|
| Token Manipulation | T1134 | | [ ] None [ ] Partial [ ] Full |
| UAC Bypass | T1548.002 | | [ ] None [ ] Partial [ ] Full |

## Gap Prioritization

### HIGH Priority (exploit commonly used)
1. [ ] Gap:
2. [ ] Gap:

### MEDIUM Priority (occasional use)
1. [ ] Gap:
2. [ ] Gap:

### LOW Priority (rarely seen)
1. [ ] Gap:

## Remediation Plan

| Gap | Required Data Source | Estimated Effort | Owner |
|-----|---------------------|------------------|-------|
| | | | |

## Tools for Detection Development

\`\`\`bash
# Clone Sigma rules
git clone https://github.com/SigmaHQ/sigma.git

# Find existing rules for technique
grep -r "T1055" sigma/rules/

# Convert Sigma to Splunk
sigma convert -t splunk rules/windows/process_creation/

# Test rule with sample data
\`\`\`

EOF
}

create_runbook() {
    local threat=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --threat) threat="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$threat" ]] && { echo "Error: --threat required"; exit 1; }

    cat << EOF
═══════════════════════════════════════════════════════════════
INCIDENT RUNBOOK: $threat
Version: 1.0
Last Updated: $(date +%Y-%m-%d)
═══════════════════════════════════════════════════════════════

## Threat Overview

**Threat Name:** $threat
**Type:** [Ransomware/APT/Botnet/Other]
**Severity:** [Critical/High/Medium/Low]
**First Seen:** [Date]
**Primary Targets:** [Industry/Geography]

## Known TTPs (MITRE ATT&CK)

| Tactic | Technique | ID | Detection Method |
|--------|-----------|-----|-----------------|
| Initial Access | | | |
| Execution | | | |
| Persistence | | | |
| C2 | | | |

## IOCs

### Network
| Type | Value | Confidence | Last Seen |
|------|-------|------------|-----------|
| Domain | | | |
| IP | | | |

### File
| Type | Value | Filename |
|------|-------|----------|
| SHA256 | | |
| SHA1 | | |

## Detection Queries

### Splunk
\`\`\`spl
index=* (ioc1 OR ioc2 OR ioc3)
| stats count by index, sourcetype, src_ip, dest_ip
\`\`\`

### Elastic KQL
\`\`\`
destination.domain: ("malicious.com") OR file.hash.sha256: ("abc123")
\`\`\`

## Response Playbook

### Phase 1: Detection & Validation (0-15 min)
1. [ ] Confirm alert is not false positive
2. [ ] Identify affected host(s)
3. [ ] Check for lateral movement indicators
4. [ ] Notify SOC Manager

### Phase 2: Containment (15-60 min)
1. [ ] Isolate affected endpoint(s) via EDR
2. [ ] Block IOCs at firewall/proxy
3. [ ] Disable compromised user accounts
4. [ ] Preserve evidence (memory dump, logs)

### Phase 3: Eradication (1-4 hours)
1. [ ] Remove malware artifacts
2. [ ] Remove persistence mechanisms
3. [ ] Patch exploited vulnerabilities
4. [ ] Reset affected credentials

### Phase 4: Recovery (4-24 hours)
1. [ ] Restore from clean backup
2. [ ] Verify system integrity
3. [ ] Monitor for re-infection
4. [ ] Gradual reconnection to network

### Phase 5: Lessons Learned (24-72 hours)
1. [ ] Complete incident report
2. [ ] Update detection rules
3. [ ] Improve response procedures
4. [ ] Brief stakeholders

## Escalation Contacts

| Role | Name | Contact |
|------|------|---------|
| SOC Manager | | |
| IR Lead | | |
| CISO | | |
| Legal | | |

## References

- Vendor report:
- CISA advisory:
- MITRE ATT&CK:

EOF
}

case "${1:-}" in
    hunt) shift; generate_hunt "$@" ;;
    malware-triage) shift; malware_triage "$@" ;;
    mentor) shift; mentor_notes "$@" ;;
    gap-analysis) shift; gap_analysis "$@" ;;
    runbook) shift; create_runbook "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
