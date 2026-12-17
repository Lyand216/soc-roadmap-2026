#!/bin/bash
# DFIR Analysis Toolkit
set -euo pipefail

usage() {
    cat << EOF
DFIR Analysis Toolkit

Usage: dfir-tool <command> [options]

Commands:
    timeline <subcommand>   Build and analyze timelines
    parse --type <type>     Parse forensic artifacts
    correlate              Correlate events across sources
    search                 Search for IOCs in evidence
    report                 Generate forensic reports

Examples:
    dfir-tool timeline create --evtx logs/ --output timeline.csv
    dfir-tool parse --type evtx --input Security.evtx
    dfir-tool search --iocs iocs.txt --evidence ./case/
EOF
}

cmd_timeline() {
    local subcmd="${1:-help}"
    shift || true
    
    case "$subcmd" in
        create)
            echo "=== Timeline Creation ==="
            echo ""
            echo "Recommended tools:"
            echo "  - log2timeline/plaso: pip install plaso"
            echo "  - Timeline Explorer: https://ericzimmerman.github.io/"
            echo ""
            echo "# Using plaso (log2timeline)"
            echo "log2timeline.py --storage-file timeline.plaso /path/to/evidence/"
            echo "psort.py -w timeline.csv timeline.plaso"
            echo ""
            echo "# Using Eric Zimmerman tools"
            echo "MFTECmd.exe -f \$MFT --csv . --csvf mft.csv"
            echo "PECmd.exe -d Prefetch --csv . --csvf prefetch.csv"
            echo "EvtxECmd.exe -d Logs --csv . --csvf evtx.csv"
            ;;
        filter)
            local input="" start="" end="" keywords=""
            while [[ $# -gt 0 ]]; do
                case "$1" in
                    --input) input="$2"; shift 2 ;;
                    --start) start="$2"; shift 2 ;;
                    --end) end="$2"; shift 2 ;;
                    --keywords) keywords="$2"; shift 2 ;;
                    *) shift ;;
                esac
            done
            echo "# Filter timeline with grep/awk"
            echo "cat $input | grep -iE '$keywords'"
            echo ""
            echo "# Filter by date range"
            echo "awk -F',' '\$1 >= \"$start\" && \$1 <= \"$end\"' $input"
            ;;
        *)
            echo "Timeline commands: create, filter, visualize, merge"
            ;;
    esac
}

cmd_parse() {
    local type="" input="" output=""
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --type) type="$2"; shift 2 ;;
            --input) input="$2"; shift 2 ;;
            --output) output="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    echo "=== Parsing: $type ==="
    echo "Input: $input"
    echo ""
    
    case "$type" in
        evtx)
            cat << 'EOF'
# Parse Windows Event Logs

# Using python-evtx
pip install python-evtx
python -c "
import Evtx.Evtx as evtx
with evtx.Evtx('$input') as log:
    for record in log.records():
        print(record.xml())
"

# Using EvtxECmd (Zimmerman)
EvtxECmd.exe -f "$input" --csv . --csvf output.csv

# Using chainsaw
chainsaw hunt "$input" -s sigma_rules/ --mapping mappings/sigma-event-logs-all.yml
EOF
            ;;
        mft)
            cat << 'EOF'
# Parse Master File Table

# Using MFTECmd (Zimmerman)
MFTECmd.exe -f "$MFT" --csv . --csvf mft.csv

# Using analyzeMFT
pip install analyzeMFT
analyzeMFT.py -f $MFT -o mft.csv

# Key columns to analyze:
# - Created, Modified, Accessed, Entry Modified (timestamps)
# - ParentPath, FileName
# - Size, IsDirectory
EOF
            ;;
        registry)
            cat << 'EOF'
# Parse Windows Registry

# Using RegRipper
rip.pl -r SYSTEM -f system

# Using Registry Explorer (GUI)
# Or RECmd (Zimmerman)
RECmd.exe -f SYSTEM --csv . --csvf system.csv

# Key hives:
# SYSTEM - Services, network, hardware
# SAM - Local users
# SOFTWARE - Installed software, run keys
# NTUSER.DAT - User-specific settings
# UsrClass.dat - Shellbags

# Key paths:
# Run keys: SOFTWARE\Microsoft\Windows\CurrentVersion\Run
# Services: SYSTEM\CurrentControlSet\Services
# USB: SYSTEM\CurrentControlSet\Enum\USBSTOR
EOF
            ;;
        prefetch)
            cat << 'EOF'
# Parse Prefetch files

# Using PECmd (Zimmerman)
PECmd.exe -d Prefetch/ --csv . --csvf prefetch.csv

# Key information:
# - Executable name and path
# - Run count
# - Last run time
# - Files/directories loaded

# Useful for:
# - Proving execution
# - Finding deleted executables
# - Determining when programs ran
EOF
            ;;
        memory)
            cat << 'EOF'
# Memory Analysis with Volatility 3

# List processes
vol -f memory.dmp windows.pslist
vol -f memory.dmp windows.pstree

# Network connections
vol -f memory.dmp windows.netstat

# Command history
vol -f memory.dmp windows.cmdline

# Detect injection
vol -f memory.dmp windows.malfind

# Registry
vol -f memory.dmp windows.registry.printkey

# Dump process
vol -f memory.dmp windows.dumpfiles --pid <PID>
EOF
            ;;
        *)
            echo "Supported types: evtx, mft, registry, prefetch, memory, amcache, srum"
            ;;
    esac
}

cmd_search() {
    local iocs="" evidence=""
    
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --iocs) iocs="$2"; shift 2 ;;
            --evidence) evidence="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    
    echo "=== IOC Search ==="
    echo "IOC file: $iocs"
    echo "Evidence path: $evidence"
    echo ""
    
    if [[ -f "$iocs" ]]; then
        echo "# Search for each IOC"
        while IFS= read -r ioc; do
            [[ -z "$ioc" || "$ioc" =~ ^# ]] && continue
            echo "Searching: $ioc"
            grep -rn "$ioc" "$evidence" 2>/dev/null || echo "  Not found"
        done < "$iocs"
    else
        cat << 'EOF'
# Manual IOC search

# Search for IP
grep -rn "1.2.3.4" ./evidence/

# Search for domain
grep -rn "evil.com" ./evidence/

# Search for hash (in parsed data)
grep -rn "a1b2c3d4..." ./evidence/*.csv

# Search for filename
find ./evidence -name "*malware*"
EOF
    fi
}

cmd_report() {
    local subcmd="${1:-help}"
    
    case "$subcmd" in
        create)
            cat << 'EOF'
# Forensic Report Template

## Executive Summary
[Brief overview for non-technical stakeholders]

## Case Information
- Case Number: 
- Examiner:
- Date:
- Evidence Items:

## Scope and Objectives
[What was examined and why]

## Methodology
[Tools and techniques used]

## Findings
### Timeline of Events
[Chronological summary]

### Technical Analysis
[Detailed technical findings]

### Indicators of Compromise
[Hashes, IPs, domains, etc.]

## Conclusions
[Summary of what happened]

## Recommendations
[Remediation steps]

## Appendices
- Chain of custody
- Tool output
- Raw evidence hashes
EOF
            ;;
        *)
            echo "Report commands: create, template"
            ;;
    esac
}

# Main
case "${1:-}" in
    timeline) shift; cmd_timeline "$@" ;;
    parse) shift; cmd_parse "$@" ;;
    search) shift; cmd_search "$@" ;;
    correlate) echo "Correlate events using pivot points and time windows" ;;
    report) shift; cmd_report "$@" ;;
    -h|--help|help|"") usage ;;
    *) echo "Unknown command: $1"; usage; exit 1 ;;
esac
