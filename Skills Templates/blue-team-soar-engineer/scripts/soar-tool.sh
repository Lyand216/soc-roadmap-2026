#!/bin/bash
set -euo pipefail

usage() { cat << 'EOF'
SOAR Engineering Toolkit

Usage: soar-tool <command> [options]

Commands:
    playbook create <desc>  Generate playbook
    playbook template <t>   Use playbook template
    integration create      Generate integration scaffold
    api-test               Test API endpoint
EOF
}

cmd_playbook_template() {
    local template="$1"
    
    case "$template" in
        phishing-response)
            cat << 'EOF'
# Phishing Response Playbook

## Trigger
- Email reported as phishing
- Phishing detection alert

## Inputs
- email_id: Email message ID
- reporter: Who reported

## Workflow

### 1. Enrich Email
- Extract sender, subject, URLs, attachments
- Check sender reputation
- Analyze URLs in sandbox
- Hash attachments and check VirusTotal

### 2. Determine Scope
- Search for all recipients
- Check who clicked/opened
- Identify related emails

### 3. Contain
- Quarantine email from all mailboxes
- Block sender domain
- Block malicious URLs at proxy

### 4. Remediate (if clicked)
- Force password reset
- Check for indicators of compromise
- Full endpoint scan

### 5. Notify
- Alert affected users
- Update ticket
- Send to threat intel
EOF
            ;;
        malware-containment)
            cat << 'EOF'
# Malware Containment Playbook

## Trigger
- EDR malware detection
- AV alert

## Inputs
- host: Affected hostname
- hash: Malware file hash
- process: Malicious process name

## Workflow

### 1. Verify Detection
- Get full alert details
- Check hash against threat intel
- Determine malware family

### 2. Immediate Containment
- Isolate host from network (EDR)
- Kill malicious process
- Quarantine file

### 3. Investigate
- Check for lateral movement
- Search for hash across environment
- Review recent network connections

### 4. Eradicate
- Remove persistence
- Clean registry keys
- Consider reimage if rootkit

### 5. Recovery
- Restore network access
- Monitor for reinfection
- Update detection rules
EOF
            ;;
        *)
            echo "Templates: phishing-response, malware-containment, brute-force, data-exfil"
            ;;
    esac
}

cmd_integration() {
    cat << 'EOF'
# SOAR Integration Template (Python/XSOAR style)

import requests
from typing import Dict, Any

class MyToolIntegration:
    def __init__(self, api_key: str, base_url: str):
        self.api_key = api_key
        self.base_url = base_url
        self.session = requests.Session()
        self.session.headers.update({
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/json'
        })
    
    def lookup_ip(self, ip: str) -> Dict[str, Any]:
        """Look up IP reputation."""
        response = self.session.get(f'{self.base_url}/lookup/ip/{ip}')
        response.raise_for_status()
        return response.json()
    
    def block_ip(self, ip: str, reason: str) -> Dict[str, Any]:
        """Block an IP address."""
        payload = {'ip': ip, 'reason': reason}
        response = self.session.post(f'{self.base_url}/block/ip', json=payload)
        response.raise_for_status()
        return response.json()

# XSOAR Commands
def lookup_ip_command(args: Dict) -> CommandResults:
    client = MyToolIntegration(demisto.params()['api_key'], demisto.params()['url'])
    result = client.lookup_ip(args.get('ip'))
    return CommandResults(
        outputs_prefix='MyTool.IP',
        outputs=result,
        readable_output=tableToMarkdown('IP Lookup', result)
    )
EOF
}

case "${1:-}" in
    playbook)
        case "${2:-}" in
            create) echo "Describe your playbook workflow..." ;;
            template) cmd_playbook_template "${3:-}" ;;
            *) echo "playbook create|template" ;;
        esac
        ;;
    integration) shift; cmd_integration ;;
    api-test) echo "curl -X GET 'url' -H 'Auth: key'" ;;
    -h|--help|"") usage ;;
    *) usage ;;
esac
