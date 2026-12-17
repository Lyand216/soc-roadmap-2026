#!/bin/bash
# SIEM Engineer Toolkit
# Usage: siem-engineer.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
SIEM Engineer Toolkit

Commands:
  parser         Generate log parser configuration
  dashboard      Create dashboard template
  correlation    Build correlation rule
  health-check   Analyze log ingestion health
  regex          Generate field extraction regex

Examples:
  siem-engineer.sh parser --format json --source firewall
  siem-engineer.sh dashboard --type security-overview
  siem-engineer.sh correlation --scenario brute-force
  siem-engineer.sh health-check --index windows-*
  siem-engineer.sh regex --sample "Mar 10 10:15:22 host sshd[1234]: Failed"
EOF
}

generate_parser() {
    local format="json" source=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --format) format="$2"; shift 2 ;;
            --source) source="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
LOG PARSER CONFIGURATION
Format: $format
Source: ${source:-generic}
═══════════════════════════════════════════════════════════════

## Splunk Props/Transforms

### props.conf
\`\`\`ini
[${source:-custom}:${format}]
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3N%z
TIME_PREFIX = "timestamp":\s*"
MAX_TIMESTAMP_LOOKAHEAD = 30
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\\r\\n]+)
TRUNCATE = 999999
KV_MODE = json
category = Network & Security
description = ${source:-Custom} ${format} logs
\`\`\`

### transforms.conf
\`\`\`ini
[${source:-custom}_extract_fields]
REGEX = "src_ip":\s*"([^"]+)".*"dst_ip":\s*"([^"]+)".*"action":\s*"([^"]+)"
FORMAT = src_ip::\$1 dst_ip::\$2 action::\$3
\`\`\`

## Elastic Ingest Pipeline

\`\`\`json
{
  "description": "${source:-Custom} ${format} log parser",
  "processors": [
    {
      "json": {
        "field": "message",
        "target_field": "parsed"
      }
    },
    {
      "date": {
        "field": "parsed.timestamp",
        "formats": ["ISO8601", "UNIX", "UNIX_MS"],
        "target_field": "@timestamp"
      }
    },
    {
      "rename": {
        "field": "parsed.src_ip",
        "target_field": "source.ip"
      }
    },
    {
      "rename": {
        "field": "parsed.dst_ip",
        "target_field": "destination.ip"
      }
    },
    {
      "geoip": {
        "field": "source.ip",
        "target_field": "source.geo"
      }
    },
    {
      "user_agent": {
        "field": "parsed.user_agent",
        "target_field": "user_agent",
        "ignore_missing": true
      }
    },
    {
      "remove": {
        "field": ["parsed", "message"],
        "ignore_missing": true
      }
    }
  ],
  "on_failure": [
    {
      "set": {
        "field": "error.message",
        "value": "{{ _ingest.on_failure_message }}"
      }
    }
  ]
}
\`\`\`

## Cribl LogStream Pipeline

\`\`\`json
{
  "id": "${source:-custom}_parser",
  "conf": {
    "output": "default",
    "streamtags": [],
    "groups": {},
    "asyncFuncTimeout": 1000,
    "functions": [
      {
        "id": "serde",
        "filter": "true",
        "disabled": false,
        "conf": {
          "mode": "extract",
          "type": "json",
          "srcField": "_raw"
        }
      },
      {
        "id": "eval",
        "filter": "true",
        "disabled": false,
        "conf": {
          "add": [
            {"name": "source_ip", "value": "src_ip"},
            {"name": "dest_ip", "value": "dst_ip"}
          ]
        }
      }
    ]
  }
}
\`\`\`

## Common Log Format Patterns

### Syslog (RFC 3164)
\`\`\`regex
^<(?<priority>\\d+)>(?<timestamp>\\w{3}\\s+\\d{1,2}\\s\\d{2}:\\d{2}:\\d{2})\\s(?<hostname>\\S+)\\s(?<program>\\w+)(?:\\[(?<pid>\\d+)\\])?:\\s(?<message>.*)$
\`\`\`

### CEF
\`\`\`regex
^CEF:(?<cef_version>\\d+)\\|(?<vendor>[^|]*)\\|(?<product>[^|]*)\\|(?<version>[^|]*)\\|(?<signature_id>[^|]*)\\|(?<name>[^|]*)\\|(?<severity>[^|]*)\\|(?<extension>.*)$
\`\`\`

### LEEF
\`\`\`regex
^LEEF:(?<leef_version>[^|]*)\\|(?<vendor>[^|]*)\\|(?<product>[^|]*)\\|(?<version>[^|]*)\\|(?<event_id>[^|]*)\\|(?<extension>.*)$
\`\`\`

EOF
}

create_dashboard() {
    local type="security-overview"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) type="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
DASHBOARD TEMPLATE: $type
═══════════════════════════════════════════════════════════════

## Splunk Dashboard XML

\`\`\`xml
<dashboard version="1.1" theme="dark">
  <label>Security Overview Dashboard</label>
  <description>Real-time security monitoring</description>
  
  <row>
    <panel>
      <title>Alert Volume (24h)</title>
      <single>
        <search>
          <query>index=security | stats count</query>
          <earliest>-24h@h</earliest>
          <latest>now</latest>
        </search>
        <option name="colorMode">block</option>
        <option name="rangeColors">["0x53a051","0xf8be34","0xf1813f","0xdc4e41"]</option>
        <option name="rangeValues">[100,500,1000]</option>
        <option name="useColors">1</option>
      </single>
    </panel>
    <panel>
      <title>Critical Alerts</title>
      <single>
        <search>
          <query>index=security severity=critical | stats count</query>
          <earliest>-24h@h</earliest>
          <latest>now</latest>
        </search>
        <option name="colorMode">block</option>
        <option name="rangeColors">["0x53a051","0xdc4e41"]</option>
        <option name="rangeValues">[0]</option>
      </single>
    </panel>
  </row>
  
  <row>
    <panel>
      <title>Alerts by Severity</title>
      <chart>
        <search>
          <query>index=security | timechart span=1h count by severity</query>
          <earliest>-24h@h</earliest>
          <latest>now</latest>
        </search>
        <option name="charting.chart">area</option>
        <option name="charting.chart.stackMode">stacked</option>
      </chart>
    </panel>
  </row>
  
  <row>
    <panel>
      <title>Top Source IPs</title>
      <table>
        <search>
          <query>index=security | stats count by src_ip | sort -count | head 10</query>
          <earliest>-24h@h</earliest>
        </search>
      </table>
    </panel>
    <panel>
      <title>Top Destinations</title>
      <table>
        <search>
          <query>index=security | stats count by dst_ip | sort -count | head 10</query>
          <earliest>-24h@h</earliest>
        </search>
      </table>
    </panel>
  </row>
</dashboard>
\`\`\`

## Elastic Kibana Dashboard (NDJSON)

\`\`\`json
{
  "attributes": {
    "title": "Security Overview",
    "description": "Real-time security monitoring dashboard",
    "panelsJSON": "[{\\"gridData\\":{\\"x\\":0,\\"y\\":0,\\"w\\":12,\\"h\\":8},\\"type\\":\\"lens\\",\\"panelConfig\\":{\\"attributes\\":{\\"title\\":\\"Alert Volume\\",\\"visualizationType\\":\\"lnsXY\\"}}}]",
    "timeRestore": true,
    "timeTo": "now",
    "timeFrom": "now-24h"
  },
  "type": "dashboard"
}
\`\`\`

## Grafana Dashboard JSON

\`\`\`json
{
  "dashboard": {
    "title": "Security Overview",
    "panels": [
      {
        "title": "Alert Volume",
        "type": "stat",
        "gridPos": {"h": 4, "w": 6, "x": 0, "y": 0},
        "targets": [
          {
            "expr": "count(security_alerts_total)",
            "legendFormat": "Total Alerts"
          }
        ]
      },
      {
        "title": "Alerts Over Time",
        "type": "timeseries",
        "gridPos": {"h": 8, "w": 24, "x": 0, "y": 4},
        "targets": [
          {
            "expr": "sum(rate(security_alerts_total[5m])) by (severity)",
            "legendFormat": "{{severity}}"
          }
        ]
      }
    ],
    "time": {"from": "now-24h", "to": "now"},
    "refresh": "30s"
  }
}
\`\`\`

## Dashboard Best Practices

1. **Executive Row** - Single stats (total alerts, critical, SLA status)
2. **Trend Row** - Time-series charts showing patterns
3. **Detail Row** - Tables with drilldown capability
4. **Geographic** - Map visualization for source IPs
5. **Refresh** - Set appropriate auto-refresh (30s-5m)

EOF
}

create_correlation() {
    local scenario=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --scenario) scenario="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$scenario" ]] && scenario="brute-force"

    cat << EOF
═══════════════════════════════════════════════════════════════
CORRELATION RULE: $scenario
═══════════════════════════════════════════════════════════════

## Splunk Correlation Search

### Brute Force Detection
\`\`\`spl
index=windows sourcetype=WinEventLog:Security EventCode=4625
| bin _time span=5m
| stats count as failed_attempts dc(TargetUserName) as unique_users by src_ip, _time
| where failed_attempts > 10
| eval alert_severity=case(
    failed_attempts > 100, "critical",
    failed_attempts > 50, "high",
    failed_attempts > 20, "medium",
    1==1, "low"
)
| sendalert notable name="Brute Force Attack"
\`\`\`

### Lateral Movement Detection
\`\`\`spl
index=windows sourcetype=WinEventLog:Security EventCode=4624 Logon_Type=10
| bin _time span=1h
| stats dc(dest_host) as unique_destinations values(dest_host) as destinations by src_ip, user
| where unique_destinations > 5
| eval mitre_technique="T1021.001"
| sendalert notable name="Potential Lateral Movement"
\`\`\`

### Data Exfiltration (Volume Anomaly)
\`\`\`spl
index=proxy
| bin _time span=1h
| stats sum(bytes_out) as total_bytes by src_ip
| eventstats avg(total_bytes) as avg_bytes stdev(total_bytes) as stdev_bytes
| where total_bytes > (avg_bytes + 3*stdev_bytes)
| eval exfil_mb = round(total_bytes/1024/1024, 2)
\`\`\`

## Elastic Detection Rule

### Brute Force (EQL)
\`\`\`json
{
  "name": "Brute Force Attack Detection",
  "description": "Detects multiple failed login attempts from single source",
  "risk_score": 73,
  "severity": "high",
  "type": "threshold",
  "query": "event.code: 4625",
  "threshold": {
    "field": ["source.ip"],
    "value": 10,
    "cardinality": [
      {"field": "user.name", "value": 3}
    ]
  },
  "threat": [
    {
      "framework": "MITRE ATT&CK",
      "tactic": {"id": "TA0006", "name": "Credential Access"},
      "technique": [{"id": "T1110", "name": "Brute Force"}]
    }
  ]
}
\`\`\`

## Sigma Rule

\`\`\`yaml
title: Brute Force Attack
id: $(uuidgen 2>/dev/null || echo "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
status: production
description: Detects brute force login attempts
author: Security Team
date: $(date +%Y/%m/%d)
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4625
    timeframe: 5m
    condition: selection | count(TargetUserName) by IpAddress > 10
level: high
tags:
    - attack.credential_access
    - attack.t1110
falsepositives:
    - Vulnerability scanners
    - Misconfigured applications
\`\`\`

## Correlation Logic Patterns

### Sequential Events (A then B within X time)
\`\`\`spl
index=windows EventCode=4625 OR EventCode=4624
| transaction src_ip maxspan=5m
| where eventcount > 1 AND match(EventCode, "4625.*4624")
| eval pattern="Failed login followed by success"
\`\`\`

### Threshold-Based
\`\`\`spl
... | where count > threshold
\`\`\`

### Statistical Anomaly
\`\`\`spl
... | where value > (avg + 3*stdev)
\`\`\`

### Rare/First-Time
\`\`\`spl
... | rare limit=10 field_name
\`\`\`

EOF
}

health_check() {
    local index="*"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --index) index="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
LOG INGESTION HEALTH CHECK
Index/Pattern: $index
═══════════════════════════════════════════════════════════════

## Splunk Health Queries

### Index Volume by Sourcetype
\`\`\`spl
| tstats count where index=$index by sourcetype, index
| sort -count
\`\`\`

### Data Gaps (Missing Hours)
\`\`\`spl
| tstats count where index=$index by _time span=1h, sourcetype
| timechart span=1h count by sourcetype
| foreach * [eval <<FIELD>>=if(<<FIELD>>=0 OR isnull(<<FIELD>>), "GAP", "OK")]
\`\`\`

### Hosts Not Reporting
\`\`\`spl
| tstats latest(_time) as last_seen where index=$index by host
| eval hours_ago=round((now()-last_seen)/3600, 1)
| where hours_ago > 1
| sort -hours_ago
\`\`\`

### Ingestion Latency
\`\`\`spl
index=$index
| eval indextime=_indextime
| eval latency = indextime - _time
| stats avg(latency) as avg_latency max(latency) as max_latency by sourcetype
| eval avg_latency_min=round(avg_latency/60,1)
| eval max_latency_min=round(max_latency/60,1)
\`\`\`

## Elastic Health Queries

### Index Stats
\`\`\`bash
curl -X GET "localhost:9200/$index/_stats?pretty"
\`\`\`

### Document Count Trend
\`\`\`json
GET $index/_search
{
  "size": 0,
  "aggs": {
    "events_over_time": {
      "date_histogram": {
        "field": "@timestamp",
        "calendar_interval": "hour"
      }
    }
  }
}
\`\`\`

### Ingestion Pipeline Errors
\`\`\`bash
curl -X GET "localhost:9200/_nodes/stats/ingest?pretty"
\`\`\`

## Health Checklist

| Check | Status | Notes |
|-------|--------|-------|
| All sourcetypes present | [ ] | |
| No data gaps > 1 hour | [ ] | |
| All hosts reporting | [ ] | |
| Latency < 5 minutes | [ ] | |
| Parse errors < 1% | [ ] | |
| Index size normal | [ ] | |

## Common Issues & Fixes

### Missing Data
1. Check forwarder connectivity: \`splunk list forward-server\`
2. Check agent status on source
3. Verify firewall allows traffic
4. Check disk space on forwarders

### Parse Errors
1. Review props.conf TIME_FORMAT
2. Check for log format changes
3. Test with sample data

### High Latency
1. Check queue sizes
2. Review indexer capacity
3. Optimize heavy searches

EOF
}

generate_regex() {
    local sample=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --sample) sample="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
REGEX FIELD EXTRACTION
Sample: ${sample:-"[provide --sample]"}
═══════════════════════════════════════════════════════════════

## Common Extraction Patterns

### IP Address
\`\`\`regex
(?<ip_address>\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})
\`\`\`

### IPv6 Address
\`\`\`regex
(?<ipv6>([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|::)
\`\`\`

### MAC Address
\`\`\`regex
(?<mac>([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2}))
\`\`\`

### Email Address
\`\`\`regex
(?<email>[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,})
\`\`\`

### URL
\`\`\`regex
(?<url>https?://[^\\s<>"{}|\\\\^\\[\\]\`]+)
\`\`\`

### Domain Name
\`\`\`regex
(?<domain>(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,})
\`\`\`

### Windows Username (DOMAIN\\user)
\`\`\`regex
(?<domain_user>(?<domain>[A-Za-z0-9]+)\\\\(?<username>[A-Za-z0-9._-]+))
\`\`\`

### File Path (Windows)
\`\`\`regex
(?<filepath>[A-Za-z]:\\\\(?:[^\\\\/:*?"<>|\\r\\n]+\\\\)*[^\\\\/:*?"<>|\\r\\n]*)
\`\`\`

### File Path (Unix)
\`\`\`regex
(?<filepath>/(?:[^/\\0]+/)*[^/\\0]+)
\`\`\`

### Hash Values
\`\`\`regex
# MD5
(?<md5>[a-fA-F0-9]{32})

# SHA1
(?<sha1>[a-fA-F0-9]{40})

# SHA256
(?<sha256>[a-fA-F0-9]{64})
\`\`\`

### Timestamp Patterns
\`\`\`regex
# ISO 8601
(?<timestamp>\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?)

# Syslog
(?<timestamp>\\w{3}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})

# Apache Common Log
(?<timestamp>\\d{2}/\\w{3}/\\d{4}:\\d{2}:\\d{2}:\\d{2}\\s+[+-]\\d{4})
\`\`\`

## Testing Regex

### Splunk
\`\`\`spl
| makeresults | eval _raw="your sample log"
| rex field=_raw "(?<extracted_field>pattern)"
\`\`\`

### Python
\`\`\`python
import re
pattern = r"(?P<field>pattern)"
match = re.search(pattern, log_line)
\`\`\`

### Online Tools
- regex101.com
- regexr.com
- debuggex.com

EOF
}

case "${1:-}" in
    parser) shift; generate_parser "$@" ;;
    dashboard) shift; create_dashboard "$@" ;;
    correlation) shift; create_correlation "$@" ;;
    health-check) shift; health_check "$@" ;;
    regex) shift; generate_regex "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
