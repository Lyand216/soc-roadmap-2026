#!/bin/bash
# Threat Intelligence Toolkit
set -euo pipefail

usage() {
    cat << EOF
Threat Intelligence Toolkit

Usage: ti-tool <command> [options]

Commands:
    enrich <ioc>          Enrich indicator of compromise
    mitre-map <behavior>  Map behavior to MITRE ATT&CK
    mitre-detect <TID>    Get detection recommendations
    extract --input <file> Extract IOCs from document
    brief --threat <name>  Generate threat brief
    package [options]      Create IOC package

Examples:
    ti-tool enrich 1.2.3.4
    ti-tool mitre-map "Scheduled task persistence"
    ti-tool extract --input report.pdf
EOF
}

detect_ioc_type() {
    local ioc="$1"
    if [[ "$ioc" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then echo "ip"
    elif [[ "$ioc" =~ ^[a-fA-F0-9]{32}$ ]]; then echo "md5"
    elif [[ "$ioc" =~ ^[a-fA-F0-9]{40}$ ]]; then echo "sha1"
    elif [[ "$ioc" =~ ^[a-fA-F0-9]{64}$ ]]; then echo "sha256"
    elif [[ "$ioc" =~ \.[a-zA-Z]{2,}$ ]]; then echo "domain"
    else echo "unknown"
    fi
}

cmd_enrich() {
    local ioc="$1"
    local ioc_type
    ioc_type=$(detect_ioc_type "$ioc")
    
    echo "=== IOC Enrichment ==="
    echo "IOC: $ioc"
    echo "Type: $ioc_type"
    echo ""
    
    case "$ioc_type" in
        ip)
            echo "## Quick Links"
            echo "VirusTotal:  https://www.virustotal.com/gui/ip-address/$ioc"
            echo "AbuseIPDB:   https://www.abuseipdb.com/check/$ioc"
            echo "Shodan:      https://www.shodan.io/host/$ioc"
            echo "GreyNoise:   https://viz.greynoise.io/ip/$ioc"
            echo "OTX:         https://otx.alienvault.com/indicator/ip/$ioc"
            echo "Talos:       https://talosintelligence.com/reputation_center/lookup?search=$ioc"
            echo ""
            
            echo "## GeoIP (using ipinfo.io)"
            curl -s "https://ipinfo.io/$ioc" 2>/dev/null | head -20 || echo "curl failed"
            ;;
        domain)
            echo "## Quick Links"
            echo "VirusTotal:    https://www.virustotal.com/gui/domain/$ioc"
            echo "URLhaus:       https://urlhaus.abuse.ch/browse.php?search=$ioc"
            echo "SecurityTrails: https://securitytrails.com/domain/$ioc"
            echo "OTX:           https://otx.alienvault.com/indicator/domain/$ioc"
            echo ""
            
            echo "## WHOIS"
            whois "$ioc" 2>/dev/null | head -30 || echo "whois not available"
            ;;
        md5|sha1|sha256)
            echo "## Quick Links"
            echo "VirusTotal:    https://www.virustotal.com/gui/file/$ioc"
            echo "MalwareBazaar: https://bazaar.abuse.ch/sample/$ioc/"
            echo "Hybrid Analysis: https://www.hybrid-analysis.com/search?query=$ioc"
            echo "OTX:           https://otx.alienvault.com/indicator/file/$ioc"
            ;;
        *)
            echo "Unknown IOC type. Attempting generic search..."
            echo "VirusTotal: https://www.virustotal.com/gui/search/$ioc"
            ;;
    esac
}

cmd_mitre_map() {
    local behavior="$*"
    
    echo "=== MITRE ATT&CK Mapping ==="
    echo "Behavior: $behavior"
    echo ""
    
    # Simple keyword-based mapping
    local mappings=""
    
    if [[ "$behavior" =~ [Pp]ower[Ss]hell|[Ss]cript ]]; then
        mappings+="T1059.001 - PowerShell"$'\n'
    fi
    if [[ "$behavior" =~ [Ss]cheduled.[Tt]ask|[Cc]ron ]]; then
        mappings+="T1053 - Scheduled Task/Job"$'\n'
    fi
    if [[ "$behavior" =~ [Dd]ownload|[Ww]eb.[Rr]equest|curl|wget ]]; then
        mappings+="T1105 - Ingress Tool Transfer"$'\n'
    fi
    if [[ "$behavior" =~ [Pp]ersistence|[Rr]un.[Kk]ey|[Ss]tartup ]]; then
        mappings+="T1547 - Boot or Logon Autostart Execution"$'\n'
    fi
    if [[ "$behavior" =~ [Cc]redential|[Pp]assword|[Ll]sass|mimikatz ]]; then
        mappings+="T1003 - OS Credential Dumping"$'\n'
    fi
    if [[ "$behavior" =~ [Ll]ateral|[Pp]sex|[Ww]mi|[Rr]dp ]]; then
        mappings+="T1021 - Remote Services"$'\n'
    fi
    if [[ "$behavior" =~ [Ee]xfil|[Uu]pload|[Ss]end.[Dd]ata ]]; then
        mappings+="T1041 - Exfiltration Over C2 Channel"$'\n'
    fi
    if [[ "$behavior" =~ [Ee]ncrypt|[Rr]ansom ]]; then
        mappings+="T1486 - Data Encrypted for Impact"$'\n'
    fi
    
    if [[ -n "$mappings" ]]; then
        echo "## Possible Techniques"
        echo "$mappings"
        echo ""
        echo "Reference: https://attack.mitre.org/techniques/"
    else
        echo "No automatic mapping found."
        echo "Search MITRE ATT&CK: https://attack.mitre.org/techniques/"
    fi
}

cmd_mitre_detect() {
    local tid="$1"
    
    echo "=== Detection Recommendations for $tid ==="
    echo ""
    echo "Reference: https://attack.mitre.org/techniques/${tid//.//}/"
    echo ""
    
    case "$tid" in
        T1059.001)
            cat << 'EOF'
## PowerShell Execution Detection

Data Sources:
- Command: Command Execution
- Script: Script Execution
- Process: Process Creation

Detection Ideas:
1. Monitor for -EncodedCommand or -enc
2. Look for download cradles (IEX, Invoke-WebRequest)
3. Script block logging (Event ID 4104)
4. Constrained Language Mode bypass attempts
5. AMSI bypass patterns

Sigma Rules:
- proc_creation_win_powershell_download
- proc_creation_win_powershell_encode
- ps_script_block_suspicious_commands
EOF
            ;;
        T1003*)
            cat << 'EOF'
## Credential Dumping Detection

Data Sources:
- Process: Process Access
- OS Logs: Authentication Logs

Detection Ideas:
1. Process accessing LSASS (Sysmon Event 10)
2. ntdsutil, secretsdump activity
3. Mimikatz-like tool indicators
4. SAM/SECURITY/SYSTEM registry export
5. DCSync (replication requests from non-DC)

Key Events:
- Sysmon 10: TargetImage = lsass.exe
- Windows 4656: SAM access
- Windows 4662: DS-Replication-Get-Changes
EOF
            ;;
        *)
            echo "Visit: https://attack.mitre.org/techniques/${tid//.//}/"
            echo "Check 'Detection' section for guidance"
            ;;
    esac
}

cmd_extract() {
    local input=""
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --input) input="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    echo "=== IOC Extraction ==="
    echo "Input: $input"
    echo ""
    
    if [[ -f "$input" ]]; then
        local content
        if [[ "$input" == *.pdf ]]; then
            content=$(pdftotext "$input" - 2>/dev/null || echo "Install poppler-utils for PDF support")
        else
            content=$(cat "$input")
        fi
        
        echo "## IPs"
        echo "$content" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | sort -u | grep -v "^0\.\|^127\.\|^255\.\|^10\.\|^192\.168\.\|^172\." || echo "None"
        echo ""
        
        echo "## Domains"
        echo "$content" | grep -oE '[a-zA-Z0-9][-a-zA-Z0-9]*\.(com|net|org|io|ru|cn|xyz|top|pw)' | sort -u || echo "None"
        echo ""
        
        echo "## URLs"
        echo "$content" | grep -oE 'https?://[a-zA-Z0-9./?=_%:-]+' | sort -u || echo "None"
        echo ""
        
        echo "## Hashes"
        echo "$content" | grep -oE '\b[a-fA-F0-9]{32}\b' | sort -u | head -10
        echo "$content" | grep -oE '\b[a-fA-F0-9]{64}\b' | sort -u | head -10
    else
        echo "File not found: $input"
    fi
}

# Main
case "${1:-}" in
    enrich) shift; cmd_enrich "$@" ;;
    mitre-map) shift; cmd_mitre_map "$@" ;;
    mitre-detect) shift; cmd_mitre_detect "$@" ;;
    extract) shift; cmd_extract "$@" ;;
    brief) echo "Generate threat brief: ti-tool brief --threat <APT-name>" ;;
    package) echo "Create STIX package: ti-tool package --iocs <file>" ;;
    -h|--help|help|"") usage ;;
    *) echo "Unknown command: $1"; usage; exit 1 ;;
esac
