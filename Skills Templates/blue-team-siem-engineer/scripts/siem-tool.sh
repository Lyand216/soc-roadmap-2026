#!/bin/bash
set -euo pipefail

usage() { cat << 'EOF'
SIEM Engineering Toolkit

Usage: siem-tool <command> [options]

Commands:
    parse --sample <file>    Generate log parser
    regex --sample <string>  Generate field extraction regex
    dashboard [options]      Generate dashboards
    correlate --pattern <p>  Create correlation rule
    sigma-convert <file>     Convert Sigma rule
EOF
}

cmd_parse() {
    local sample="" format="splunk"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --sample) sample="$2"; shift 2 ;;
            --format) format="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    echo "=== Log Parser Generation ==="
    echo "Sample: $sample"
    echo ""
    
    if [[ -f "$sample" ]]; then
        local line
        line=$(head -1 "$sample")
        echo "Sample line: $line"
        echo ""
        
        case "$format" in
            splunk)
                echo "# Splunk props.conf"
                echo "[source::...yoursource...]"
                echo "TIME_FORMAT = %Y-%m-%d %H:%M:%S"
                echo "TIME_PREFIX = ^"
                echo "MAX_TIMESTAMP_LOOKAHEAD = 25"
                echo "SHOULD_LINEMERGE = false"
                echo ""
                echo "# Field extractions"
                echo "EXTRACT-fields = (?<field1>\S+)\s+(?<field2>\S+)"
                ;;
            sentinel)
                echo "# Sentinel Custom Log Parser (KQL)"
                echo "MyLog_CL"
                echo "| extend ParsedFields = parse_json(RawData)"
                echo "| project TimeGenerated, Field1=ParsedFields.field1"
                ;;
        esac
    fi
}

cmd_correlate() {
    local pattern="$*"
    echo "=== Correlation Rule ==="
    echo "Pattern: $pattern"
    echo ""
    
    cat << 'EOF'
# Splunk Correlation Search
index=authentication (action=failure OR action=success)
| stats count(eval(action="failure")) as failures, 
        count(eval(action="success")) as success,
        latest(_time) as last_event
        by user
| where failures >= 5 AND success > 0
| eval alert="Brute force success - investigate"

# Sentinel Analytics Rule
let threshold = 5;
let timeframe = 5m;
SigninLogs
| where ResultType != 0
| summarize FailedLogins=count() by UserPrincipalName, bin(TimeGenerated, timeframe)
| join kind=inner (
    SigninLogs | where ResultType == 0
) on UserPrincipalName
| where FailedLogins >= threshold
EOF
}

case "${1:-}" in
    parse) shift; cmd_parse "$@" ;;
    regex) echo "Generate regex: echo 'sample' | grep -oP '(?<=pattern)\S+'" ;;
    dashboard) echo "Dashboard templates: security-overview, auth-monitoring, network-traffic" ;;
    correlate) shift; cmd_correlate "$@" ;;
    sigma-convert) echo "Use: sigma convert -t <target> <rule.yml>" ;;
    -h|--help|"") usage ;;
    *) usage ;;
esac
