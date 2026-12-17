#!/bin/bash
# SOC L1 Triage Assistant
# Quick alert analysis and enrichment for SOC analysts

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FP_DB="${HOME}/.soc-triage/fp-patterns.json"
CACHE_DIR="${HOME}/.soc-triage/cache"

mkdir -p "$CACHE_DIR"
mkdir -p "$(dirname "$FP_DB")"

# Initialize FP database if doesn't exist
if [[ ! -f "$FP_DB" ]]; then
    echo '{"patterns": []}' > "$FP_DB"
fi

usage() {
    cat << EOF
SOC L1 Triage Assistant

Usage: soc-triage <command> [options]

Commands:
    analyze              Analyze alert from stdin (JSON or text)
    lookup               Quick IOC lookup commands
    enrich               Show external API enrichment setup guidance
    classify             Get classification recommendation
    fp-check <pattern>   Check against false positive patterns
    fp-add               Add new false positive pattern to DB

Examples:
    cat alert.json | soc-triage analyze
    soc-triage lookup --ip 1.2.3.4
    soc-triage enrich --ioc "malicious.com"
    soc-triage classify --alert-type brute-force --severity high
EOF
}

# Quick IOC type detection
detect_ioc_type() {
    local ioc="$1"
    if [[ "$ioc" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "ipv4"
    elif [[ "$ioc" =~ ^[a-fA-F0-9]{32}$ ]]; then
        echo "md5"
    elif [[ "$ioc" =~ ^[a-fA-F0-9]{40}$ ]]; then
        echo "sha1"
    elif [[ "$ioc" =~ ^[a-fA-F0-9]{64}$ ]]; then
        echo "sha256"
    elif [[ "$ioc" =~ \. ]]; then
        echo "domain"
    else
        echo "unknown"
    fi
}

# Lookup command
cmd_lookup() {
    local ip="" hash="" domain="" user=""
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --ip) ip="$2"; shift 2 ;;
            --hash) hash="$2"; shift 2 ;;
            --domain) domain="$2"; shift 2 ;;
            --user) user="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    if [[ -n "$ip" ]]; then
        echo "=== IP Lookup: $ip ==="
        # AbuseIPDB check
        if command -v curl &>/dev/null; then
            echo "Checking AbuseIPDB..."
            # Would integrate with API here
            echo "  → Run: curl -s 'https://api.abuseipdb.com/api/v2/check?ipAddress=$ip'"
        fi
        # Shodan
        echo "Shodan: https://www.shodan.io/host/$ip"
        echo "VirusTotal: https://www.virustotal.com/gui/ip-address/$ip"
        echo "GreyNoise: https://viz.greynoise.io/ip/$ip"
    fi
    
    if [[ -n "$hash" ]]; then
        echo "=== Hash Lookup: $hash ==="
        echo "VirusTotal: https://www.virustotal.com/gui/file/$hash"
        echo "MalwareBazaar: https://bazaar.abuse.ch/browse.php?search=sha256:$hash"
        echo "Hybrid Analysis: https://www.hybrid-analysis.com/search?query=$hash"
    fi
    
    if [[ -n "$domain" ]]; then
        echo "=== Domain Lookup: $domain ==="
        echo "VirusTotal: https://www.virustotal.com/gui/domain/$domain"
        echo "URLhaus: https://urlhaus.abuse.ch/browse.php?search=$domain"
        echo "SecurityTrails: https://securitytrails.com/domain/$domain"
        # Quick DNS
        echo ""
        echo "DNS Records:"
        dig +short "$domain" A 2>/dev/null || echo "  (dig not available)"
    fi
    
    if [[ -n "$user" ]]; then
        echo "=== User Lookup: $user ==="
        echo "Check Active Directory, SIEM user activity, recent authentications"
        echo "Suggested queries:"
        echo "  Splunk: index=* user=\"$user\" | stats count by sourcetype"
        echo "  Sentinel: SigninLogs | where UserPrincipalName contains \"$user\""
    fi
}

# Classify command - recommend severity and action
cmd_classify() {
    local alert_type="" severity="" source_ip="" target=""
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --alert-type) alert_type="$2"; shift 2 ;;
            --severity) severity="$2"; shift 2 ;;
            --source-ip) source_ip="$2"; shift 2 ;;
            --target) target="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    local recommendation="INVESTIGATE"
    local confidence=50
    
    # Simple classification logic
    case "$alert_type" in
        brute-force|bruteforce)
            if [[ "$source_ip" == "ext"* ]]; then
                recommendation="ESCALATE"
                confidence=80
            else
                recommendation="INVESTIGATE"
                confidence=60
            fi
            ;;
        malware|ransomware)
            recommendation="ESCALATE"
            confidence=90
            ;;
        phishing)
            recommendation="ESCALATE"
            confidence=85
            ;;
        failed-login)
            recommendation="INVESTIGATE"
            confidence=40
            ;;
        *)
            recommendation="INVESTIGATE"
            confidence=50
            ;;
    esac
    
    # Boost confidence for high-value targets
    if [[ "$target" == *"admin"* || "$target" == *"domain"* || "$target" == *"root"* ]]; then
        recommendation="ESCALATE"
        ((confidence += 15))
        [[ $confidence -gt 100 ]] && confidence=100
    fi
    
    echo "Alert Type: $alert_type"
    echo "Recommendation: $recommendation"
    echo "Confidence: ${confidence}%"
    
    case "$recommendation" in
        ESCALATE)
            echo ""
            echo "Next Steps:"
            echo "  1. Preserve evidence (logs, artifacts)"
            echo "  2. Notify Tier 2 analyst"
            echo "  3. Document initial findings in ticket"
            ;;
        INVESTIGATE)
            echo ""
            echo "Next Steps:"
            echo "  1. Gather more context (5W: Who, What, When, Where, Why)"
            echo "  2. Check false positive patterns"
            echo "  3. Correlate with related events"
            ;;
    esac
}

# False positive check
cmd_fp_check() {
    local pattern="${1:-}"
    if [[ -z "$pattern" ]]; then
        echo "Usage: soc-triage fp-check <pattern>"
        exit 1
    fi
    
    echo "Checking against known false positive patterns..."
    
    if ! command -v jq &>/dev/null; then
        echo "Error: jq is required for fp-check. Install jq first."
        exit 1
    fi

    if jq --arg pat "$pattern" -e '.patterns[] | select((.name // "") | ascii_downcase | contains($pat | ascii_downcase))' "$FP_DB" 2>/dev/null; then
        echo ""
        echo "⚠️  POTENTIAL FALSE POSITIVE MATCH"
        echo "Review the pattern above and consider auto-closing if context matches."
    else
        echo "No matching false positive patterns found."
        echo "If this is a known FP, add it with: soc-triage fp-add --name \"$pattern\" --type benign"
    fi
}

# Add false positive pattern safely via jq
cmd_fp_add() {
    local name="" fp_type="benign" note=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --name) name="${2:-}"; shift 2 ;;
            --type) fp_type="${2:-}"; shift 2 ;;
            --note) note="${2:-}"; shift 2 ;;
            *) shift ;;
        esac
    done

    if [[ -z "$name" ]]; then
        echo "Usage: soc-triage fp-add --name <name> [--type <type>] [--note <note>]"
        exit 1
    fi

    if ! command -v jq &>/dev/null; then
        echo "Error: jq is required for fp-add. Install jq first."
        exit 1
    fi

    local tmp_file
    tmp_file="$(mktemp "${FP_DB}.XXXXXX")"
    if jq --arg name "$name" --arg type "$fp_type" --arg note "$note" --arg ts "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        '.patterns += [{"name": $name, "type": $type, "note": $note, "added": $ts}]' \
        "$FP_DB" > "$tmp_file"; then
        mv "$tmp_file" "$FP_DB"
        echo "Added false positive pattern '$name' (type: $fp_type) to $FP_DB"
    else
        rm -f "$tmp_file"
        echo "Error: failed to update $FP_DB"
        exit 1
    fi
}

# Analyze alert from stdin
cmd_analyze() {
    local input
    input=$(cat)
    
    echo "=== Alert Analysis ==="
    echo ""
    
    # Extract IOCs from input
    local ips domains hashes
    ips=$(echo "$input" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | sort -u || true)
    domains=$(echo "$input" | grep -oE '\b[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}\b' | grep -v -E '^\d' | sort -u || true)
    hashes=$(echo "$input" | grep -oE '\b[a-fA-F0-9]{32,64}\b' | sort -u || true)
    
    if [[ -n "$ips" ]]; then
        echo "Detected IPs:"
        echo "$ips" | while read -r ip; do
            echo "  • $ip"
        done
        echo ""
    fi
    
    if [[ -n "$domains" ]]; then
        echo "Detected Domains:"
        echo "$domains" | while read -r d; do
            echo "  • $d"
        done
        echo ""
    fi
    
    if [[ -n "$hashes" ]]; then
        echo "Detected Hashes:"
        echo "$hashes" | while read -r h; do
            local htype
            htype=$(detect_ioc_type "$h")
            echo "  • $h ($htype)"
        done
        echo ""
    fi
    
    echo "Suggested Actions:"
    echo "  1. Run enrichment: soc-triage enrich --ioc <ioc>"
    echo "  2. Check false positives: soc-triage fp-check \"<pattern>\""
    echo "  3. Classify: soc-triage classify --alert-type <type>"
}

# Main
case "${1:-}" in
    analyze) shift; cmd_analyze "$@" ;;
    lookup) shift; cmd_lookup "$@" ;;
    classify) shift; cmd_classify "$@" ;;
    fp-check) shift; cmd_fp_check "$@" ;;
    enrich) echo "API enrichment requires API keys (VT_API_KEY / ABUSEIPDB_API_KEY) configured in ~/.soc-triage/config. Use 'lookup' for local triage pivot links." ;;
    fp-add) shift; cmd_fp_add "$@" ;;
    -h|--help|help|"") usage ;;
    *) echo "Unknown command: $1"; usage; exit 1 ;;
esac
