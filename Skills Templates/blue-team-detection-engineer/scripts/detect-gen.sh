#!/bin/bash
# Detection Rule Generator
# Create, convert, and validate detection rules

set -euo pipefail

usage() {
    cat << EOF
Detection Rule Generator

Usage: detect-gen <command> [options]

Commands:
    sigma <description>     Generate Sigma rule from natural language
    convert <format> <file> Convert rule between formats
    yara [options]          Generate YARA rule
    yara-validate <file>    Validate YARA syntax
    from-mitre <TID>        Generate rules for MITRE technique
    coverage <TID>          Show rule coverage for technique
    test <rule> --logs <file>  Test rule against logs
    template <name>         Use built-in detection template

Formats:
    sigma-to-splunk, sigma-to-sentinel, sigma-to-elastic

Examples:
    detect-gen sigma "Detect encoded PowerShell commands"
    detect-gen convert sigma-to-splunk my-rule.yml
    detect-gen yara --strings "mimikatz,sekurlsa"
    detect-gen from-mitre T1059.001
EOF
}

# Generate Sigma rule skeleton
cmd_sigma() {
    local description="$*"
    if [[ -z "$description" ]]; then
        echo "Usage: detect-gen sigma \"<description>\""
        exit 1
    fi
    local filename
    filename="$(echo "$description" | tr '[:upper:]' '[:lower:]' | tr ' ' '_' | cut -c1-50).yml"
    
    cat << EOF
title: $description
id: $(uuidgen 2>/dev/null || cat /proc/sys/kernel/random/uuid 2>/dev/null || echo "GENERATE-UUID")
status: experimental
description: |
    $description
    
    TODO: Add detailed description of what this detects and why
references:
    - https://attack.mitre.org/techniques/TXXXX/
author: Detection Engineer
date: $(date +%Y/%m/%d)
modified: $(date +%Y/%m/%d)
tags:
    - attack.execution
    - attack.tXXXX
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        # TODO: Add selection criteria
        CommandLine|contains:
            - 'suspicious_string'
    condition: selection
falsepositives:
    - Legitimate administrative activity
    - TODO: Document known false positives
level: medium
EOF
    
    echo ""
    echo "# Suggested filename: $filename"
    echo "# Validate with: sigma check $filename"
}

# Convert Sigma to SIEM format
cmd_convert() {
    if [[ $# -lt 2 ]]; then
        echo "Usage: detect-gen convert <format> <file>"
        echo "Supported: sigma-to-splunk, sigma-to-sentinel, sigma-to-elastic"
        exit 1
    fi
    local format="$1"
    local file="$2"
    
    if ! command -v sigma &>/dev/null; then
        echo "Error: sigma CLI not found"
        echo "Install: pip install pySigma pySigma-backend-splunk pySigma-backend-microsoft365defender"
        exit 1
    fi
    
    case "$format" in
        sigma-to-splunk)
            sigma convert -t splunk "$file"
            ;;
        sigma-to-sentinel)
            sigma convert -t microsoft365defender "$file"
            ;;
        sigma-to-elastic)
            sigma convert -t elasticsearch "$file"
            ;;
        *)
            echo "Unknown format: $format"
            echo "Supported: sigma-to-splunk, sigma-to-sentinel, sigma-to-elastic"
            exit 1
            ;;
    esac
}

# Generate YARA rule
cmd_yara() {
    local strings="" sample="" output=""
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --strings) strings="$2"; shift 2 ;;
            --sample) sample="$2"; shift 2 ;;
            --output) output="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    if [[ -n "$strings" ]]; then
        local rule_name="generated_rule_$(date +%s)"
        echo "rule $rule_name {"
        echo "    meta:"
        echo "        description = \"Auto-generated YARA rule\""
        echo "        author = \"detect-gen\""
        echo "        date = \"$(date +%Y-%m-%d)\""
        echo ""
        echo "    strings:"
        local i=1
        IFS=',' read -ra STRS <<< "$strings"
        for s in "${STRS[@]}"; do
            s=$(echo "$s" | xargs)  # trim whitespace
            echo "        \$s$i = \"$s\" ascii wide nocase"
            ((i++))
        done
        echo ""
        echo "    condition:"
        echo "        any of them"
        echo "}"
    elif [[ -n "$sample" ]]; then
        echo "# Extracting strings from: $sample"
        if command -v strings &>/dev/null; then
            echo "# Interesting strings:"
            strings -n 8 "$sample" | grep -iE '(http|cmd|powershell|base64|exec|shell|system32)' | head -20
        fi
        echo ""
        echo "# Generate rule with: detect-gen yara --strings \"string1,string2\""
    else
        echo "Usage: detect-gen yara --strings \"str1,str2\" or --sample file.exe"
    fi
}

# Validate YARA
cmd_yara_validate() {
    local file="$1"
    
    if command -v yara &>/dev/null; then
        if yara -C "$file" /dev/null 2>&1; then
            echo "✓ YARA rule syntax is valid"
        else
            echo "✗ YARA rule has syntax errors"
            exit 1
        fi
    else
        echo "Warning: yara CLI not installed. Install with: brew install yara"
        echo "Performing basic syntax check..."
        if grep -q "^rule " "$file" && grep -q "condition:" "$file"; then
            echo "Basic structure looks OK (install yara for full validation)"
        else
            echo "Missing required rule or condition block"
            exit 1
        fi
    fi
}

# Generate from MITRE ATT&CK
cmd_from_mitre() {
    local tid="${1:-}"
    if [[ -z "$tid" ]]; then
        echo "Usage: detect-gen from-mitre <TID>"
        exit 1
    fi
    
    echo "# Detection rules for MITRE ATT&CK: $tid"
    echo ""
    echo "Reference: https://attack.mitre.org/techniques/${tid//.//}/"
    echo ""
    
    case "$tid" in
        T1059.001|T1059.1)
            echo "# PowerShell Execution Detection"
            cmd_sigma "Detect suspicious PowerShell execution with encoded commands or download cradles"
            ;;
        T1003.001|T1003.1)
            echo "# LSASS Memory Access Detection"
            cmd_sigma "Detect LSASS memory access for credential dumping"
            ;;
        T1021.002|T1021.2)
            echo "# SMB/Windows Admin Shares Detection"
            cmd_sigma "Detect lateral movement via SMB admin shares"
            ;;
        *)
            echo "# Generic detection template for $tid"
            cmd_sigma "Detect activity related to MITRE ATT&CK technique $tid"
            ;;
    esac
}

# Print ATT&CK telemetry/coverage guidance
cmd_coverage() {
    local tid="${1:-}"
    if [[ -z "$tid" ]]; then
        echo "Usage: detect-gen coverage <TID>"
        exit 1
    fi
    echo "=== Detection Coverage Checklist: $tid ==="
    echo "Reference: https://attack.mitre.org/techniques/${tid//.//}/"
    echo ""
    echo "Verify telemetry before deploying rule:"
    echo "  - Endpoint: Sysmon (1,3,7,8,10,11,12-14,22), Windows Security (4624,4625,4688,4698,4768,4769), PowerShell (4104)"
    echo "  - Linux: auditd (execve), auth.log, Velociraptor"
    echo "  - Network: Suricata eve.json (dns, http, tls, alert), Proxy, DNS logs"
    echo "  - Cloud/Identity: Entra ID SignInLogs/AuditLogs, AWS CloudTrail"
}

# Validate rule syntax & test prerequisites against sample logs
cmd_test() {
    local rule="" logs=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --logs) logs="${2:-}"; shift 2 ;;
            -*) shift ;;
            *) rule="${rule:-$1}"; shift ;;
        esac
    done
    if [[ -z "$rule" ]]; then
        echo "Usage: detect-gen test <rule.yml> [--logs <sample.json>]"
        exit 1
    fi
    if [[ ! -f "$rule" ]]; then
        echo "Error: rule file not found: $rule"
        exit 1
    fi
    echo "Checking rule structure: $rule"
    if grep -q '^title:' "$rule" && grep -q '^detection:' "$rule"; then
        echo "✓ Required Sigma sections (title, detection) present"
    else
        echo "✗ Missing required Sigma sections (title or detection)"
        exit 1
    fi
    if [[ -n "$logs" ]]; then
        if [[ ! -f "$logs" ]]; then
            echo "Error: sample log file not found: $logs"
            exit 1
        fi
        echo "Log sample verified: $logs ($(wc -l < "$logs") lines)"
        echo "Run local log replay with Chainsaw or Zircolite, or validate pipeline conversion via:"
        echo "  sigma convert -t splunk \"$rule\""
    fi
}

# Tactic template helper
cmd_template() {
    local name="${1:-}"
    case "$name" in
        credential-access) cmd_sigma "Detect credential dumping or LSASS memory access" ;;
        persistence) cmd_sigma "Detect suspicious persistence via scheduled task or registry run key" ;;
        execution) cmd_sigma "Detect suspicious scripting or encoded command execution" ;;
        lateral-movement) cmd_sigma "Detect lateral movement via SMB admin shares or remote execution" ;;
        exfiltration) cmd_sigma "Detect unusual outbound data transfer or DNS exfiltration" ;;
        "")
            echo "Available templates: credential-access, persistence, execution, lateral-movement, exfiltration"
            echo "Usage: detect-gen template <name>"
            ;;
        *)
            echo "Unknown template: $name"
            echo "Available templates: credential-access, persistence, execution, lateral-movement, exfiltration"
            exit 1
            ;;
    esac
}

# Main
case "${1:-}" in
    sigma) shift; cmd_sigma "$@" ;;
    convert) shift; cmd_convert "$@" ;;
    yara) shift; cmd_yara "$@" ;;
    yara-validate) shift; cmd_yara_validate "$@" ;;
    from-mitre) shift; cmd_from_mitre "$@" ;;
    coverage) shift; cmd_coverage "$@" ;;
    test) shift; cmd_test "$@" ;;
    template) shift; cmd_template "$@" ;;
    -h|--help|help|"") usage ;;
    *) echo "Unknown command: $1"; usage; exit 1 ;;
esac
