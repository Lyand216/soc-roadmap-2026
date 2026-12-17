#!/bin/bash
# SOC L2 Investigation Assistant
# Usage: investigate.sh <command> [options]

set -e

CASE_DIR="${CASE_DIR:-./investigations}"
ENRICHMENT_CACHE="${ENRICHMENT_CACHE:-/tmp/ioc-cache}"

show_help() {
    cat << 'EOF'
SOC L2 Investigation Assistant

Commands:
  timeline    Build event timeline for an indicator
  correlate   Correlate events across multiple sources
  evidence    Package evidence for case documentation
  lateral     Check for lateral movement patterns
  enrich      Enrich IOCs with threat intelligence

Examples:
  investigate.sh timeline --ip 192.168.1.50 --hours 24
  investigate.sh correlate --indicator "evil.com" --sources "proxy,dns,fw"
  investigate.sh evidence --case-id INC-2024-001 --output ./evidence/
  investigate.sh lateral --src-ip 10.0.0.50 --timeframe "24h"
  investigate.sh enrich --ioc-file indicators.txt
EOF
}

build_timeline() {
    local ip="" hours=24 output=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --ip) ip="$2"; shift 2 ;;
            --hours) hours="$2"; shift 2 ;;
            --output) output="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$ip" ]] && { echo "Error: --ip required"; exit 1; }

    cat << EOF
═══════════════════════════════════════════════════════════════
INVESTIGATION TIMELINE: $ip (Last ${hours}h)
Generated: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
═══════════════════════════════════════════════════════════════

## Splunk Queries (copy/paste)

### Authentication Events
index=windows sourcetype=WinEventLog:Security (EventCode=4624 OR EventCode=4625) src_ip="$ip"
| timechart span=5m count by EventCode

### Network Connections
index=firewall src_ip="$ip" OR dst_ip="$ip"
| stats count by src_ip, dst_ip, dst_port, action
| sort -count

### DNS Queries
index=dns src_ip="$ip"
| stats count by query
| sort -count

### Proxy/Web Traffic
index=proxy src_ip="$ip"
| stats count values(url) as urls by dest_host
| sort -count

### Process Execution (if EDR available)
index=edr src_ip="$ip" event_type=process_create
| table _time, user, parent_process, process, command_line

## Elastic Queries

### Auth Events (KQL)
source.ip: "$ip" AND (event.code: 4624 OR event.code: 4625)

### Network (KQL)
(source.ip: "$ip" OR destination.ip: "$ip") AND event.category: network

## Timeline Template

| Time (UTC) | Source | Event Type | Details | Risk |
|------------|--------|------------|---------|------|
| | Firewall | | | |
| | Proxy | | | |
| | EDR | | | |
| | Auth | | | |

## Investigation Notes

- First seen: [timestamp]
- Last seen: [timestamp]
- Total events: [count]
- Anomalies identified:
  1.
  2.
  3.

EOF
}

correlate_events() {
    local indicator="" sources=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --indicator) indicator="$2"; shift 2 ;;
            --sources) sources="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$indicator" ]] && { echo "Error: --indicator required"; exit 1; }

    cat << EOF
═══════════════════════════════════════════════════════════════
CORRELATION ANALYSIS: $indicator
Sources: ${sources:-all}
═══════════════════════════════════════════════════════════════

## Cross-Source Query Templates

### Splunk - Multi-index correlation
index=* ("$indicator")
| stats count earliest(_time) as first_seen latest(_time) as last_seen by index, sourcetype
| eval first_seen=strftime(first_seen,"%Y-%m-%d %H:%M:%S")
| eval last_seen=strftime(last_seen,"%Y-%m-%d %H:%M:%S")

### Elastic - Cross-index
GET _all/_search
{
  "query": {
    "query_string": {
      "query": "\"$indicator\""
    }
  },
  "aggs": {
    "by_index": { "terms": { "field": "_index" } }
  }
}

## Correlation Matrix

| Source | Contains IOC | Event Count | First Seen | Last Seen |
|--------|--------------|-------------|------------|-----------|
| Firewall | [ ] | | | |
| Proxy | [ ] | | | |
| DNS | [ ] | | | |
| EDR | [ ] | | | |
| Email | [ ] | | | |
| Auth Logs | [ ] | | | |

## Attack Chain Hypothesis

Based on where this indicator appears:

1. **Initial Access**: [How did it enter?]
2. **Execution**: [What ran?]
3. **Persistence**: [Any persistence mechanisms?]
4. **C2**: [Command and control activity?]
5. **Lateral Movement**: [Spread to other hosts?]
6. **Exfiltration**: [Data leaving?]

## Related Indicators (expand investigation)

- [ ] Associated IPs:
- [ ] Associated domains:
- [ ] Associated hashes:
- [ ] Associated users:

EOF
}

generate_evidence() {
    local case_id="" output_dir=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --case-id) case_id="$2"; shift 2 ;;
            --output) output_dir="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$case_id" ]] && { echo "Error: --case-id required"; exit 1; }
    output_dir="${output_dir:-$CASE_DIR/$case_id}"
    mkdir -p "$output_dir"

    cat << EOF
═══════════════════════════════════════════════════════════════
EVIDENCE PACKAGE: $case_id
Output: $output_dir
═══════════════════════════════════════════════════════════════

## Evidence Collection Checklist

### Log Exports (save with timestamps)
- [ ] $output_dir/firewall_logs.csv
- [ ] $output_dir/proxy_logs.csv
- [ ] $output_dir/dns_logs.csv
- [ ] $output_dir/auth_logs.csv
- [ ] $output_dir/edr_events.json

### Screenshots
- [ ] $output_dir/screenshots/alert_original.png
- [ ] $output_dir/screenshots/timeline_view.png
- [ ] $output_dir/screenshots/ioc_enrichment.png

### Artifacts
- [ ] $output_dir/artifacts/malware_sample.zip (password protected)
- [ ] $output_dir/artifacts/pcap_capture.pcap
- [ ] $output_dir/artifacts/memory_dump.raw

### Documentation
- [ ] $output_dir/investigation_notes.md
- [ ] $output_dir/timeline.csv
- [ ] $output_dir/ioc_list.txt

## Chain of Custody Template

| Evidence ID | Description | Collected By | Date/Time | Hash (SHA256) |
|-------------|-------------|--------------|-----------|---------------|
| $case_id-001 | | | | |
| $case_id-002 | | | | |

## Commands to Export Logs

### Splunk Export
| outputcsv $case_id_firewall.csv

### Elastic Export
curl -X GET "localhost:9200/index/_search?scroll=1m&size=10000" -o export.json

### Hash evidence files
find $output_dir -type f -exec shasum -a 256 {} \; > $output_dir/hashes.txt

EOF

    # Create evidence structure
    mkdir -p "$output_dir"/{logs,screenshots,artifacts,documentation}
    
    cat > "$output_dir/README.md" << EOFREADME
# Evidence Package: $case_id

Created: $(date -u +"%Y-%m-%dT%H:%M:%SZ")
Analyst: $(whoami)

## Contents

- /logs - Exported log files
- /screenshots - Visual evidence
- /artifacts - Collected samples and captures
- /documentation - Investigation notes and timeline

## Verification

Run: \`shasum -a 256 -c hashes.txt\`
EOFREADME

    echo "Created evidence directory structure at: $output_dir"
}

check_lateral() {
    local src_ip="" timeframe="24h"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --src-ip) src_ip="$2"; shift 2 ;;
            --timeframe) timeframe="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$src_ip" ]] && { echo "Error: --src-ip required"; exit 1; }

    cat << EOF
═══════════════════════════════════════════════════════════════
LATERAL MOVEMENT ANALYSIS: $src_ip
Timeframe: $timeframe
═══════════════════════════════════════════════════════════════

## Detection Queries

### Splunk - RDP/SMB/WinRM from source
index=windows (EventCode=4624 OR EventCode=4648) src_ip="$src_ip" 
Logon_Type IN (3,10)
| stats count by dest_host, user, Logon_Type
| sort -count

### Splunk - Admin share access
index=windows EventCode=5140 src_ip="$src_ip" Share_Name IN ("\\\\*\\ADMIN$", "\\\\*\\C$", "\\\\*\\IPC$")
| stats count by dest_host, Share_Name

### Splunk - PsExec patterns
index=windows EventCode=7045 Service_Name="PSEXESVC"
| stats count by dest_host, Service_File_Name

### Elastic - Lateral movement
source.ip: "$src_ip" AND (
  (event.code: 4624 AND winlog.event_data.LogonType: (3 OR 10)) OR
  event.code: 5140
)

## Lateral Movement Indicators

| Technique | MITRE ID | Query Filter | Detected |
|-----------|----------|--------------|----------|
| RDP | T1021.001 | LogonType=10 | [ ] |
| SMB/Admin Shares | T1021.002 | EventCode=5140 | [ ] |
| WinRM | T1021.006 | Port 5985/5986 | [ ] |
| SSH | T1021.004 | Port 22 | [ ] |
| PsExec | T1569.002 | PSEXESVC | [ ] |
| WMI | T1047 | wmiprvse.exe spawn | [ ] |

## Affected Hosts Map

Source: $src_ip
    │
    ├── [Host 1] - Method: ___ Time: ___
    │       └── [Host 2] - Method: ___ Time: ___
    │
    └── [Host 3] - Method: ___ Time: ___

## Containment Recommendations

If lateral movement confirmed:
1. [ ] Isolate source host ($src_ip)
2. [ ] Isolate affected destination hosts
3. [ ] Reset credentials for affected users
4. [ ] Block source IP at network level
5. [ ] Preserve evidence before remediation

EOF
}

enrich_iocs() {
    local ioc_file="" single_ioc=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --ioc-file) ioc_file="$2"; shift 2 ;;
            --ioc) single_ioc="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    mkdir -p "$ENRICHMENT_CACHE"

    cat << EOF
═══════════════════════════════════════════════════════════════
IOC ENRICHMENT
═══════════════════════════════════════════════════════════════

## Quick Enrichment Commands

### IP Address Enrichment
# VirusTotal (requires API key)
curl -s "https://www.virustotal.com/api/v3/ip_addresses/\$IP" -H "x-apikey: \$VT_API_KEY"

# AbuseIPDB
curl -s "https://api.abuseipdb.com/api/v2/check?ipAddress=\$IP" -H "Key: \$ABUSEIPDB_KEY"

# Shodan
curl -s "https://api.shodan.io/shodan/host/\$IP?key=\$SHODAN_KEY"

# Greynoise
curl -s "https://api.greynoise.io/v3/community/\$IP"

### Domain Enrichment
# VirusTotal domain report
curl -s "https://www.virustotal.com/api/v3/domains/\$DOMAIN" -H "x-apikey: \$VT_API_KEY"

# WHOIS
whois "\$DOMAIN"

# DNS records
dig +short "\$DOMAIN" A
dig +short "\$DOMAIN" MX
dig +short "\$DOMAIN" TXT

### Hash Enrichment
# VirusTotal
curl -s "https://www.virustotal.com/api/v3/files/\$HASH" -H "x-apikey: \$VT_API_KEY"

# MalwareBazaar
curl -s -X POST "https://mb-api.abuse.ch/api/v1/" -d "query=get_info&hash=\$HASH"

## Enrichment Template

| IOC | Type | VT Score | First Seen | Tags | Action |
|-----|------|----------|------------|------|--------|
| | IP | /90 | | | |
| | Domain | /90 | | | |
| | Hash | /70 | | | |

## Risk Scoring

- 0-10: Likely benign
- 11-30: Suspicious, investigate further
- 31-50: Likely malicious
- 51+: Confirmed malicious, escalate

EOF
}

case "${1:-}" in
    timeline) shift; build_timeline "$@" ;;
    correlate) shift; correlate_events "$@" ;;
    evidence) shift; generate_evidence "$@" ;;
    lateral) shift; check_lateral "$@" ;;
    enrich) shift; enrich_iocs "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
