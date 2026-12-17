#!/bin/bash
# Threat Hunting Hypothesis Generator

set -euo pipefail

usage() {
    cat << EOF
Threat Hunting Hypothesis Generator

Usage: hunt-gen <command> [options]

Commands:
    hypothesis [options]     Generate hunting hypotheses
    query --platform <p>     Build hunt queries for SIEM
    playbook <name>          Generate full hunt playbook
    doc <subcommand>         Document hunt findings
    coverage-gaps            Show MITRE techniques with low coverage
    coverage-improve         Suggest hunts for better coverage

Examples:
    hunt-gen hypothesis --mitre T1059
    hunt-gen query --platform splunk "Detect beaconing"
    hunt-gen playbook "Ransomware precursor hunt"
EOF
}

# Generate hypotheses
cmd_hypothesis() {
    local mitre="" industry="" threats=""
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --mitre) mitre="$2"; shift 2 ;;
            --industry) industry="$2"; shift 2 ;;
            --threats) threats="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    echo "=== Threat Hunting Hypotheses ==="
    echo ""
    
    if [[ -n "$mitre" ]]; then
        echo "Based on MITRE ATT&CK: $mitre"
        echo ""
        case "$mitre" in
            T1059*)
                cat << 'EOF'
Hypothesis 1: Command and Scripting Interpreter Abuse
"Adversaries are using PowerShell/cmd to execute malicious commands that evade our current detections."

Data Sources:
- Windows Event 4688 (Process Creation)
- PowerShell ScriptBlock Logging (4104)
- Sysmon Event 1

Hunt Queries:
- Encoded command line arguments (Base64)
- PowerShell download cradles (IEX, Invoke-WebRequest)
- Unusual parent-child process relationships

Hypothesis 2: Living Off the Land
"Attackers are using legitimate Windows utilities (certutil, bitsadmin, mshta) to download and execute payloads."

Indicators:
- certutil -urlcache
- bitsadmin /transfer
- mshta http://
- rundll32 javascript:
EOF
                ;;
            T1003*)
                cat << 'EOF'
Hypothesis: Credential Dumping Activity
"An adversary has compromised a system and is attempting to dump credentials from memory or registry."

Data Sources:
- Sysmon Event 10 (Process Access to LSASS)
- Windows Security 4656, 4663 (SAM access)
- Process creation for known tools

Hunt Queries:
- Process accessing lsass.exe
- mimikatz, procdump, comsvcs.dll usage
- Registry access to SAM, SECURITY, SYSTEM hives
- Volume shadow copy access

Red Flags:
- Non-security tools accessing LSASS
- Task Manager/Process Hacker accessing LSASS
- Unsigned binaries reading credentials
EOF
                ;;
            *)
                cat << EOF
Hypothesis for $mitre:
"Adversaries may be using techniques mapped to $mitre in our environment without detection."

Reference: https://attack.mitre.org/techniques/${mitre//.//}/

Steps:
1. Review technique description and sub-techniques
2. Identify data sources that would reveal this activity
3. Build queries to find anomalies
4. Document baseline vs suspicious activity
EOF
                ;;
        esac
    else
        # Generic hypotheses
        cat << 'EOF'
=== Top Threat Hunting Hypotheses ===

1. PERSISTENCE MECHANISMS
"Unknown persistence mechanisms exist that allow adversary access to survive reboots."
- Hunt: Scheduled tasks, services, registry run keys, startup folders
- Data: Event 7045, Task Scheduler logs, Registry changes

2. LATERAL MOVEMENT
"Adversaries have moved laterally using legitimate credentials."
- Hunt: Unusual RDP, SMB, WMI, PsExec activity
- Data: Event 4624 (Type 3,10), SMB session logs, WMI events

3. DATA STAGING
"Data is being collected and staged for exfiltration."
- Hunt: Unusual archive creation, file copies to temp/share
- Data: File creation events, process command lines

4. C2 BEACONING
"Compromised systems are beaconing to external C2 infrastructure."
- Hunt: Regular interval connections, unusual DNS, proxy anomalies
- Data: Proxy logs, DNS queries, NetFlow data

5. PRIVILEGE ESCALATION
"Standard users have gained elevated privileges through exploitation."
- Hunt: Token manipulation, UAC bypass, service exploitation
- Data: Event 4672, 4673, 4674, process token events
EOF
    fi
}

# Generate hunt query
cmd_query() {
    local platform="splunk" description=""
    shift # remove 'query'
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --platform)
                if [[ $# -lt 2 ]]; then
                    echo "Usage: hunt-gen query --platform <splunk|sentinel|elastic> \"<description>\""
                    exit 1
                fi
                platform="$2"
                shift 2
                ;;
            *) 
                description="$*"
                break
                ;;
        esac
    done
    
    echo "=== Hunt Query: ${description:-General Hunt} ==="
    echo "Platform: $platform"
    echo ""
    
    case "$platform" in
        splunk)
            cat << 'EOF'
| Splunk SPL Query Templates |

# Beaconing Detection
index=proxy OR index=firewall
| bin span=1m _time
| stats count by src_ip, dest_ip, _time
| streamstats count as beacon_count by src_ip, dest_ip
| where beacon_count > 50
| stats stdev(count) as count_stdev, avg(count) as count_avg by src_ip, dest_ip
| where count_stdev < 2 AND count_avg > 1

# Encoded PowerShell
index=winevent EventCode=4688 CommandLine=*-enc*
| eval decoded=base64decode(CommandLine)
| table _time Computer User CommandLine decoded

# LSASS Access
index=sysmon EventCode=10 TargetImage="*lsass.exe"
| where SourceImage!="*csrss.exe" AND SourceImage!="*services.exe"
| table _time Computer SourceImage GrantedAccess
EOF
            ;;
        sentinel)
            cat << 'EOF'
| Sentinel KQL Query Templates |

// Beaconing Detection
CommonSecurityLog
| where TimeGenerated > ago(24h)
| summarize count() by SourceIP, DestinationIP, bin(TimeGenerated, 1m)
| summarize 
    BeaconCount = count(),
    StdDev = stdev(count_),
    Avg = avg(count_)
    by SourceIP, DestinationIP
| where BeaconCount > 50 and StdDev < 2

// Encoded PowerShell
SecurityEvent
| where EventID == 4688
| where CommandLine contains "-enc" or CommandLine contains "-encoded"
| extend DecodedCmd = base64_decode_tostring(extract(@"-[eE]nc(?:oded)?\s+([A-Za-z0-9+/=]+)", 1, CommandLine))
| project TimeGenerated, Computer, Account, CommandLine, DecodedCmd

// Suspicious Process Access
DeviceProcessEvents
| where FileName =~ "lsass.exe"
| where InitiatingProcessFileName !in ("csrss.exe", "services.exe", "MsMpEng.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine
EOF
            ;;
        elastic)
            cat << 'EOF'
| Elasticsearch Query Templates |

# Beaconing (in Kibana)
GET /network-*/_search
{
  "size": 0,
  "aggs": {
    "by_connection": {
      "composite": {
        "sources": [
          {"src": {"terms": {"field": "source.ip"}}},
          {"dst": {"terms": {"field": "destination.ip"}}}
        ]
      },
      "aggs": {
        "time_buckets": {
          "date_histogram": {"field": "@timestamp", "interval": "1m"},
          "aggs": {"count": {"value_count": {"field": "_id"}}}
        }
      }
    }
  }
}

# Encoded PowerShell
GET /winlogbeat-*/_search
{
  "query": {
    "bool": {
      "must": [
        {"term": {"event.code": 4688}},
        {"wildcard": {"process.command_line": "*-enc*"}}
      ]
    }
  }
}
EOF
            ;;
        *)
            echo "Supported platforms: splunk, sentinel, elastic"
            ;;
    esac
}

# Generate playbook
cmd_playbook() {
    local name="${*:-General Threat Hunt}"
    
    cat << EOF
# Threat Hunt Playbook: $name
Generated: $(date +%Y-%m-%d)

## Hypothesis
TODO: State your hypothesis

## Scope
- Time range: Last 30 days
- Systems: All endpoints / specific subset
- Data sources: List required log sources

## Prerequisites
- [ ] Access to SIEM
- [ ] Relevant logs are being collected
- [ ] Baseline understanding of normal activity

## Hunt Procedure

### Step 1: Initial Queries
Run broad queries to identify potential leads:
\`\`\`
# Add your initial hunting queries here
\`\`\`

### Step 2: Narrow Focus
Based on initial results, refine queries:
\`\`\`
# Refined queries
\`\`\`

### Step 3: Investigate Anomalies
For each anomaly found:
1. Document the finding
2. Gather additional context
3. Determine if malicious or benign

### Step 4: Response Actions
If threats found:
- [ ] Contain affected systems
- [ ] Collect forensic evidence
- [ ] Escalate to IR team
- [ ] Update detections

## Findings Log
| Timestamp | System | Finding | Status |
|-----------|--------|---------|--------|
| | | | |

## Outcome
- [ ] No threats found - Document lessons learned
- [ ] Threats found - IR ticket #___
- [ ] New detection rules created
- [ ] Coverage gaps identified
EOF
}

# Hunt documentation templates
cmd_doc() {
    local subcmd="${1:-new}"
    local title="${2:-Hunt-Finding}"
    case "$subcmd" in
        new)
            cat << EOF
# Threat Hunt Log: $title
- **Date:** $(date +%Y-%m-%d)
- **Hunter:** $(whoami 2>/dev/null || echo "Analyst")
- **Hypothesis:** [State hypothesis & MITRE ATT&CK TID]
- **Scope:** [Hosts, timeframe, log sources]
- **Status:** In Progress
EOF
            ;;
        finding)
            cat << EOF
# Threat Hunt Finding: $title
- **Timestamp:** $(date +%Y-%m-%d)
- **Severity:** [Low / Medium / High / Critical]
- **Host / Identity:** [Hostname / User]
- **Evidence:** [Query, raw event, hash]
- **Escalation:** [SOC L2 / IR Ticket ID or Benign Tuning]
EOF
            ;;
        report)
            cat << EOF
# Hunt Summary Report: $title
- **Completed:** $(date +%Y-%m-%d)
- **Hypotheses Tested:** [Count]
- **True Positives / Suspicious Findings:** [Count]
- **Detection Rules Created:** [Sigma / SPL / KQL links]
- **Telemetry Gaps Identified:** [Missing logs / coverage]
EOF
            ;;
        *)
            echo "Usage: hunt-gen doc <new|finding|report> [title]"
            exit 1
            ;;
    esac
}

# Suggest hunt improvements for ATT&CK coverage
cmd_coverage_improve() {
    cat << 'EOF'
=== Recommended Priority Hunts for Coverage Gaps ===
1. T1059.001 (PowerShell)      -> ScriptBlock 4104 + parent-child anomalies
2. T1003.001 (LSASS Access)    -> Sysmon Event ID 10 GrantedAccess != standard tools
3. T1021.002 (SMB Admin Share) -> Event 5140/5145 + 4624 Type 3 from unusual workstations
4. T1053.005 (Scheduled Tasks) -> Event 4698 + XML Action commands outside Maintenance OU
5. T1071.004 (DNS Beaconing)   -> Suricata eve.json DNS query length, entropy & NXDOMAIN spikes
EOF
}

# Main
case "${1:-}" in
    hypothesis) shift; cmd_hypothesis "$@" ;;
    query) cmd_query "$@" ;;
    playbook) shift; cmd_playbook "$@" ;;
    coverage-gaps) echo "Export your SIEM rules to MITRE ATT&CK Navigator JSON to pinpoint uncovered techniques." ;;
    coverage-improve) cmd_coverage_improve ;;
    doc) shift; cmd_doc "$@" ;;
    -h|--help|help|"") usage ;;
    *) echo "Unknown command: $1"; usage; exit 1 ;;
esac
