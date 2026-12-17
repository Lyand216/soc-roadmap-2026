#!/bin/bash
# Threat Intelligence Toolkit
# Usage: threatintel.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
Threat Intelligence Toolkit

Commands:
  enrich      Enrich IOCs from multiple sources
  ttp-map     Map behaviors to MITRE ATT&CK
  summarize   Summarize threat report
  brief       Generate threat actor brief
  feeds       Query threat intelligence feeds

Examples:
  threatintel.sh enrich --ioc 8.8.8.8 --type ip
  threatintel.sh ttp-map --behavior "process_injection"
  threatintel.sh summarize --report apt_report.pdf
  threatintel.sh brief --actor APT29
  threatintel.sh feeds --query "ransomware" --days 7
EOF
}

enrich_ioc() {
    local ioc="" ioc_type=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --ioc) ioc="$2"; shift 2 ;;
            --type) ioc_type="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$ioc" ]] && { echo "Error: --ioc required"; exit 1; }
    [[ -z "$ioc_type" ]] && ioc_type="auto"

    cat << EOF
═══════════════════════════════════════════════════════════════
IOC ENRICHMENT: $ioc
Type: $ioc_type
═══════════════════════════════════════════════════════════════

## Multi-Source Enrichment Commands

### IP Address Enrichment

#### VirusTotal
\`\`\`bash
curl -s "https://www.virustotal.com/api/v3/ip_addresses/$ioc" \\
  -H "x-apikey: \$VT_API_KEY" | jq '
  {
    country: .data.attributes.country,
    asn: .data.attributes.asn,
    as_owner: .data.attributes.as_owner,
    malicious: .data.attributes.last_analysis_stats.malicious,
    harmless: .data.attributes.last_analysis_stats.harmless
  }'
\`\`\`

#### AbuseIPDB
\`\`\`bash
curl -s "https://api.abuseipdb.com/api/v2/check?ipAddress=$ioc&maxAgeInDays=90" \\
  -H "Key: \$ABUSEIPDB_KEY" \\
  -H "Accept: application/json" | jq '
  {
    country: .data.countryCode,
    isp: .data.isp,
    abuse_score: .data.abuseConfidenceScore,
    total_reports: .data.totalReports
  }'
\`\`\`

#### Shodan
\`\`\`bash
curl -s "https://api.shodan.io/shodan/host/$ioc?key=\$SHODAN_KEY" | jq '
  {
    ports: .ports,
    hostnames: .hostnames,
    org: .org,
    isp: .isp,
    os: .os
  }'
\`\`\`

#### GreyNoise
\`\`\`bash
curl -s "https://api.greynoise.io/v3/community/$ioc" | jq
# Free tier - shows if IP is a scanner/noise
\`\`\`

#### IPInfo
\`\`\`bash
curl -s "https://ipinfo.io/$ioc?token=\$IPINFO_TOKEN" | jq
\`\`\`

### Domain Enrichment

#### WHOIS
\`\`\`bash
whois $ioc | grep -E "(Registrar|Creation|Expiration|Name Server|Registrant)"
\`\`\`

#### DNS Records
\`\`\`bash
dig $ioc A
dig $ioc AAAA
dig $ioc MX
dig $ioc TXT
dig $ioc NS
\`\`\`

#### VirusTotal Domain
\`\`\`bash
curl -s "https://www.virustotal.com/api/v3/domains/$ioc" \\
  -H "x-apikey: \$VT_API_KEY" | jq '
  {
    registrar: .data.attributes.registrar,
    creation_date: .data.attributes.creation_date,
    malicious: .data.attributes.last_analysis_stats.malicious
  }'
\`\`\`

#### URLhaus
\`\`\`bash
curl -s -X POST "https://urlhaus-api.abuse.ch/v1/host/" \\
  -d "host=$ioc" | jq
\`\`\`

### Hash Enrichment

#### VirusTotal File
\`\`\`bash
curl -s "https://www.virustotal.com/api/v3/files/$ioc" \\
  -H "x-apikey: \$VT_API_KEY" | jq '
  {
    type: .data.attributes.type_description,
    size: .data.attributes.size,
    names: .data.attributes.names,
    malicious: .data.attributes.last_analysis_stats.malicious,
    total: .data.attributes.last_analysis_stats.malicious + .data.attributes.last_analysis_stats.undetected
  }'
\`\`\`

#### MalwareBazaar
\`\`\`bash
curl -s -X POST "https://mb-api.abuse.ch/api/v1/" \\
  -d "query=get_info&hash=$ioc" | jq
\`\`\`

#### Hybrid Analysis
\`\`\`bash
curl -s "https://www.hybrid-analysis.com/api/v2/search/hash" \\
  -H "api-key: \$HA_API_KEY" \\
  -d "hash=$ioc" | jq
\`\`\`

## Enrichment Output Template

| Source | Data Point | Value |
|--------|-----------|-------|
| VirusTotal | Detection Ratio | /XX |
| AbuseIPDB | Confidence Score | XX% |
| Shodan | Open Ports | |
| WHOIS | Registrar | |
| WHOIS | Creation Date | |
| GreyNoise | Classification | Benign/Malicious/Unknown |

## Verdict Guidelines

| Score Range | Verdict | Action |
|-------------|---------|--------|
| 0 detections, low abuse score | Likely Clean | Monitor |
| 1-5 detections | Suspicious | Investigate |
| 5-15 detections | Likely Malicious | Block, Investigate |
| 15+ detections | Confirmed Malicious | Block, Hunt |

EOF
}

map_ttps() {
    local behavior=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --behavior) behavior="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
TTP MAPPING (MITRE ATT&CK)
Behaviors: ${behavior:-general}
═══════════════════════════════════════════════════════════════

## Quick Reference: Common Behaviors → TTPs

### Process Injection
| Behavior | Technique ID | Technique Name |
|----------|--------------|----------------|
| CreateRemoteThread | T1055.001 | DLL Injection |
| VirtualAllocEx + WriteProcessMemory | T1055 | Process Injection |
| NtUnmapViewOfSection | T1055.012 | Process Hollowing |
| QueueUserAPC | T1055.004 | Asynchronous Procedure Call |
| SetWindowsHookEx | T1055.003 | Thread Execution Hijacking |

### Persistence
| Behavior | Technique ID | Technique Name |
|----------|--------------|----------------|
| Run/RunOnce Registry Key | T1547.001 | Registry Run Keys |
| Scheduled Task creation | T1053.005 | Scheduled Task |
| New Windows Service | T1543.003 | Windows Service |
| Startup folder file | T1547.001 | Registry Run Keys |
| WMI Subscription | T1546.003 | WMI Event Subscription |

### Defense Evasion
| Behavior | Technique ID | Technique Name |
|----------|--------------|----------------|
| Process name masquerading | T1036.005 | Match Legitimate Name |
| Timestomping files | T1070.006 | Timestomp |
| Disabling security tools | T1562.001 | Disable or Modify Tools |
| Clearing event logs | T1070.001 | Clear Windows Event Logs |
| Encoded PowerShell | T1027 | Obfuscated Files |

### Credential Access
| Behavior | Technique ID | Technique Name |
|----------|--------------|----------------|
| LSASS memory access | T1003.001 | LSASS Memory |
| SAM database access | T1003.002 | Security Account Manager |
| Mimikatz execution | T1003 | OS Credential Dumping |
| Keylogging | T1056.001 | Keylogging |

### Discovery
| Behavior | Technique ID | Technique Name |
|----------|--------------|----------------|
| whoami, net user | T1033 | System Owner/User Discovery |
| net group, net localgroup | T1069 | Permission Groups Discovery |
| systeminfo | T1082 | System Information Discovery |
| dir, ls, find | T1083 | File and Directory Discovery |
| netstat, net session | T1049 | System Network Connections |

### Lateral Movement
| Behavior | Technique ID | Technique Name |
|----------|--------------|----------------|
| PsExec usage | T1570 | Lateral Tool Transfer |
| RDP connections | T1021.001 | Remote Desktop Protocol |
| SMB/Admin shares | T1021.002 | SMB/Windows Admin Shares |
| WMI remote execution | T1047 | Windows Management Instrumentation |
| Pass-the-Hash | T1550.002 | Pass the Hash |

### Collection/Exfiltration
| Behavior | Technique ID | Technique Name |
|----------|--------------|----------------|
| Archive files (zip, rar) | T1560.001 | Archive via Utility |
| Screenshot capture | T1113 | Screen Capture |
| Data to cloud storage | T1567.002 | Exfil to Cloud Storage |
| DNS tunneling | T1048.003 | Exfil Over DNS |

## ATT&CK Navigator Export

\`\`\`json
{
  "name": "Incident TTPs",
  "versions": {"attack": "12", "navigator": "4.8"},
  "domain": "enterprise-attack",
  "techniques": [
    {"techniqueID": "T1055", "color": "#ff6666", "comment": "Observed"},
    {"techniqueID": "T1547.001", "color": "#ff6666", "comment": "Observed"}
  ]
}
\`\`\`

## TTP Mapping Process

1. **Observe behavior** - What did the malware/attacker do?
2. **Match to technique** - Find corresponding ATT&CK technique
3. **Note sub-technique** - Be specific (e.g., T1055.001 not just T1055)
4. **Document evidence** - What artifact proves this TTP?
5. **Assess coverage** - Do we detect this technique?

## Resources

- ATT&CK Navigator: https://mitre-attack.github.io/attack-navigator/
- ATT&CK Website: https://attack.mitre.org
- D3FEND: https://d3fend.mitre.org (defensive mappings)

EOF
}

summarize_report() {
    local report=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --report) report="$2"; shift 2 ;;
            --format) shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
THREAT REPORT SUMMARY TEMPLATE
Report: ${report:-threat_report}
═══════════════════════════════════════════════════════════════

## Executive Summary Template

### One-Liner
[Single sentence describing the threat]

### Key Points
- **Threat Actor:** [Name/Group]
- **Motivation:** [Financial/Espionage/Disruption]
- **Targets:** [Industries/Regions]
- **Severity:** [Critical/High/Medium/Low]

### Bottom Line
[2-3 sentences: What does this mean for our organization?]

---

## Detailed Summary Template

### Threat Overview
| Attribute | Value |
|-----------|-------|
| Threat Name | |
| Also Known As | |
| First Seen | |
| Last Activity | |
| Attribution | |
| Confidence | Low/Medium/High |

### Targeting
- **Industries:** 
- **Geographies:** 
- **Organization Sizes:** 

### Attack Chain Summary
1. **Initial Access:** 
2. **Execution:** 
3. **Persistence:** 
4. **Privilege Escalation:** 
5. **Defense Evasion:** 
6. **Credential Access:** 
7. **Discovery:** 
8. **Lateral Movement:** 
9. **Collection:** 
10. **Exfiltration:** 
11. **Impact:** 

### Key IOCs (Actionable)

**Network:**
| Type | Value | Context |
|------|-------|---------|
| IP | | C2 |
| Domain | | Phishing |
| URL | | Payload delivery |

**File:**
| Type | Value | Context |
|------|-------|---------|
| SHA256 | | Dropper |
| SHA256 | | Payload |
| Filename | | |

### Detection Opportunities
1. 
2. 
3. 

### Recommended Actions
- [ ] Block IOCs at perimeter
- [ ] Hunt for IOCs in environment
- [ ] Update detection rules
- [ ] User awareness (if phishing)

### References
- [Original Report URL]
- [Related Reports]

---

## Quick Summary Extraction Tips

\`\`\`bash
# Extract IOCs from PDF
pdftotext report.pdf - | grep -oE "([0-9]{1,3}\\.){3}[0-9]{1,3}" | sort -u

# Extract domains
pdftotext report.pdf - | grep -oE "[a-zA-Z0-9.-]+\\.(com|net|org|ru|cn)" | sort -u

# Use ioc-finder on text
pip install ioc-finder
python -c "from ioc_finder import find_iocs; import sys; print(find_iocs(sys.stdin.read()))" < report.txt
\`\`\`

EOF
}

generate_brief() {
    local actor=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --actor) actor="$2"; shift 2 ;;
            --focus) shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$actor" ]] && actor="Unknown Actor"

    cat << EOF
═══════════════════════════════════════════════════════════════
THREAT ACTOR BRIEF: $actor
Generated: $(date +%Y-%m-%d)
═══════════════════════════════════════════════════════════════

# Threat Actor Profile: $actor

## Overview

| Attribute | Value |
|-----------|-------|
| Name | $actor |
| Aliases | |
| Origin | |
| Active Since | |
| Last Known Activity | |
| Motivation | Espionage / Financial / Hacktivism / Destruction |
| Sophistication | Low / Medium / High / Nation-State |
| Confidence | Low / Medium / High |

## Attribution

[Summary of attribution evidence and confidence level]

## Targeting

### Industries
- [ ] Government
- [ ] Defense
- [ ] Technology
- [ ] Finance
- [ ] Healthcare
- [ ] Energy
- [ ] Telecommunications
- [ ] Other: 

### Geographies
- Primary: 
- Secondary: 

### Specific Targets
- 

## Capabilities

### Known Tools
| Tool | Type | Description |
|------|------|-------------|
| | | |

### Custom Malware
| Name | Type | First Seen |
|------|------|------------|
| | | |

### Exploits Used
| CVE | Product | First Used |
|-----|---------|------------|
| | | |

## Tactics, Techniques, and Procedures (TTPs)

### MITRE ATT&CK Mapping

| Tactic | Techniques | Details |
|--------|------------|---------|
| Initial Access | | |
| Execution | | |
| Persistence | | |
| Privilege Escalation | | |
| Defense Evasion | | |
| Credential Access | | |
| Discovery | | |
| Lateral Movement | | |
| Collection | | |
| Exfiltration | | |
| Impact | | |

### Operational Patterns
- Working hours: 
- Infrastructure: 
- Tooling preferences: 

## Infrastructure

### Known C2 Domains
| Domain | First Seen | Status |
|--------|------------|--------|
| | | |

### Known C2 IPs
| IP | ASN | First Seen |
|----|-----|------------|
| | | |

## Detection

### YARA Rules
[Link or embed relevant YARA rules]

### Sigma Rules
[Link or embed relevant Sigma rules]

### Hunting Queries
\`\`\`spl
// Splunk query for detecting $actor activity
\`\`\`

## Historical Campaigns

| Campaign | Date | Targets | Impact |
|----------|------|---------|--------|
| | | | |

## References

1. 
2. 
3. 

---
*Classification: [TLP:WHITE/GREEN/AMBER/RED]*

EOF
}

query_feeds() {
    local query="" days=7
    while [[ $# -gt 0 ]]; do
        case $1 in
            --query) query="$2"; shift 2 ;;
            --days) days="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
THREAT FEED QUERIES
Query: ${query:-*}
Lookback: $days days
═══════════════════════════════════════════════════════════════

## Free Threat Feeds

### abuse.ch

#### MalwareBazaar
\`\`\`bash
# Recent samples
curl -s "https://mb-api.abuse.ch/api/v1/" \\
  -d "query=get_recent&selector=time"

# Search by tag
curl -s "https://mb-api.abuse.ch/api/v1/" \\
  -d "query=get_taginfo&tag=${query:-ransomware}"
\`\`\`

#### URLhaus
\`\`\`bash
# Recent URLs
curl -s "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/"

# Search
curl -s "https://urlhaus-api.abuse.ch/v1/tag/${query:-emotet}/"
\`\`\`

#### ThreatFox
\`\`\`bash
curl -s "https://threatfox-api.abuse.ch/api/v1/" \\
  -d '{"query": "get_iocs", "days": $days}'
\`\`\`

### AlienVault OTX
\`\`\`bash
# Get pulses (requires API key)
curl -s "https://otx.alienvault.com/api/v1/pulses/subscribed?modified_since=$(date -d '-$days days' +%Y-%m-%d)" \\
  -H "X-OTX-API-KEY: \$OTX_KEY"

# Search
curl -s "https://otx.alienvault.com/api/v1/search/pulses?q=${query:-apt}" \\
  -H "X-OTX-API-KEY: \$OTX_KEY"
\`\`\`

### CIRCL (MISP Feeds)
\`\`\`bash
# Public OSINT feed
curl -s "https://www.circl.lu/doc/misp/feed-osint/"
\`\`\`

### Feodo Tracker (Banking Trojans)
\`\`\`bash
# C2 servers
curl -s "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
curl -s "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
\`\`\`

### SSL Blacklist
\`\`\`bash
curl -s "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt"
\`\`\`

## Commercial Feeds (API Examples)

### Recorded Future
\`\`\`bash
curl -s "https://api.recordedfuture.com/v2/ip/search" \\
  -H "X-RFToken: \$RF_TOKEN" \\
  -d '{"query": "$query"}'
\`\`\`

### Mandiant
\`\`\`bash
# Via Advantage API
curl -s "https://api.intelligence.mandiant.com/v4/indicator" \\
  -H "Authorization: Bearer \$MANDIANT_TOKEN"
\`\`\`

## Feed Processing Tips

\`\`\`python
#!/usr/bin/env python3
"""Quick feed processor"""
import requests
import json

def get_malwarebazaar_recent():
    resp = requests.post(
        "https://mb-api.abuse.ch/api/v1/",
        data={"query": "get_recent", "selector": "time"}
    )
    data = resp.json()
    
    for sample in data.get("data", [])[:10]:
        print(f"SHA256: {sample['sha256_hash']}")
        print(f"Type: {sample['file_type']}")
        print(f"Tags: {sample.get('tags', [])}")
        print("---")

def get_urlhaus_recent():
    resp = requests.get("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/50/")
    data = resp.json()
    
    for url in data.get("urls", []):
        print(f"URL: {url['url']}")
        print(f"Threat: {url.get('threat', 'unknown')}")
        print(f"Tags: {url.get('tags', [])}")
        print("---")

if __name__ == "__main__":
    print("=== MalwareBazaar Recent ===")
    get_malwarebazaar_recent()
    print("\n=== URLhaus Recent ===")
    get_urlhaus_recent()
\`\`\`

## STIX/TAXII Feeds

\`\`\`python
from taxii2client.v20 import Server

server = Server("https://cti-taxii.mitre.org/taxii/")
api_root = server.api_roots[0]

for collection in api_root.collections:
    print(f"Collection: {collection.title}")
\`\`\`

EOF
}

case "${1:-}" in
    enrich) shift; enrich_ioc "$@" ;;
    ttp-map) shift; map_ttps "$@" ;;
    summarize) shift; summarize_report "$@" ;;
    brief) shift; generate_brief "$@" ;;
    feeds) shift; query_feeds "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
