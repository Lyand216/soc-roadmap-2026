#!/bin/bash
# SOAR Engineer Toolkit
# Usage: soar-engineer.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
SOAR Engineer Toolkit

Commands:
  playbook       Generate playbook template
  integration    Create API integration template
  workflow       Build workflow automation
  connector-doc  Generate connector documentation
  action         Create response action script

Examples:
  soar-engineer.sh playbook --trigger phishing-alert
  soar-engineer.sh integration --platform virustotal
  soar-engineer.sh workflow --type triage-enrichment
  soar-engineer.sh connector-doc --system crowdstrike
  soar-engineer.sh action --type block-ip
EOF
}

generate_playbook() {
    local trigger=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --trigger) trigger="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$trigger" ]] && trigger="generic-alert"

    cat << EOF
═══════════════════════════════════════════════════════════════
SOAR PLAYBOOK: $trigger
Generated: $(date +%Y-%m-%d)
═══════════════════════════════════════════════════════════════

## Playbook Metadata

\`\`\`yaml
name: "${trigger//-/_}_response"
description: "Automated response playbook for ${trigger//-/ } events"
version: "1.0"
author: "Security Team"
trigger:
  type: "alert"
  source: "SIEM"
  filter: "alert.category == '${trigger}'"
enabled: true
priority: "medium"
sla_minutes: 30
\`\`\`

## Playbook Flow (Mermaid)

\`\`\`mermaid
graph TD
    A[Alert Triggered] --> B{Valid Alert?}
    B -->|Yes| C[Enrich IOCs]
    B -->|No| Z[Close as FP]
    C --> D[Check Reputation]
    D --> E{Malicious?}
    E -->|Yes| F[Containment Actions]
    E -->|No| G[Log & Monitor]
    F --> H[Create Ticket]
    G --> H
    H --> I[Notify Analyst]
\`\`\`

## XSOAR Playbook YAML

\`\`\`yaml
id: ${trigger//-/_}_response
version: -1
name: ${trigger} Response
description: Automated response for ${trigger//-/ } alerts

starttaskid: "0"
tasks:
  "0":
    id: "0"
    taskid: start-task
    type: start
    task:
      id: start-task
      name: ""
      type: start
    nexttasks:
      '#none#':
      - "1"

  "1":
    id: "1"
    taskid: extract-indicators
    type: regular
    task:
      id: extract-indicators
      name: Extract Indicators
      script: Builtin|||extractIndicators
    scriptarguments:
      text:
        simple: \${incident.details}
    nexttasks:
      '#none#':
      - "2"

  "2":
    id: "2"
    taskid: enrich-iocs
    type: regular
    task:
      id: enrich-iocs
      name: Enrich IOCs
      script: VirusTotal|||vt-ip-lookup
    scriptarguments:
      ip:
        complex:
          root: ExtractedIndicators
          accessor: IP
    nexttasks:
      '#none#':
      - "3"

  "3":
    id: "3"
    taskid: check-reputation
    type: condition
    task:
      id: check-reputation
      name: Is Malicious?
      type: condition
    conditions:
    - label: "yes"
      condition:
      - - operator: greaterThanOrEqual
          left:
            value:
              simple: \${VirusTotal.IP.positives}
          right:
            value:
              simple: "3"
    - label: "no"
    nexttasks:
      "yes":
      - "4"
      "no":
      - "5"

  "4":
    id: "4"
    taskid: containment
    type: regular
    task:
      id: containment
      name: Block at Firewall
      script: PaloAlto|||pan-os-block-ip
    scriptarguments:
      ip:
        complex:
          root: ExtractedIndicators
          accessor: IP
    nexttasks:
      '#none#':
      - "6"

  "5":
    id: "5"
    taskid: monitor-only
    type: regular
    task:
      id: monitor-only
      name: Add to Watchlist
      script: Builtin|||setIncident
    scriptarguments:
      addWatchlist:
        simple: "true"
    nexttasks:
      '#none#':
      - "6"

  "6":
    id: "6"
    taskid: create-ticket
    type: regular
    task:
      id: create-ticket
      name: Create ServiceNow Ticket
      script: ServiceNow|||servicenow-create-ticket
    scriptarguments:
      short_description:
        simple: "Security Alert: ${trigger}"
\`\`\`

## Splunk SOAR (Phantom) Playbook

\`\`\`python
"""
${trigger} Response Playbook
"""
import phantom.rules as phantom

def on_start(container):
    # Extract indicators
    phantom.collect(container=container, datapath=['artifact:*.cef.sourceAddress'])
    
    # Enrich with VirusTotal
    enrich_iocs(container=container)

def enrich_iocs(container=None, action_results=None):
    parameters = []
    for artifact in phantom.get_artifacts(container=container):
        if artifact.get('cef', {}).get('sourceAddress'):
            parameters.append({
                'ip': artifact['cef']['sourceAddress']
            })
    
    if parameters:
        phantom.act("ip reputation", parameters=parameters, 
                   callback=evaluate_results, name="vt_lookup")

def evaluate_results(action=None, success=None, container=None, results=None):
    if not success:
        return
    
    for result in results:
        if result.get('data', [{}])[0].get('positives', 0) >= 3:
            # Block malicious IP
            phantom.act("block ip", parameters=[{'ip': result['parameter']['ip']}],
                       assets=['firewall'], name="block_malicious")
        
    # Create ticket regardless
    phantom.act("create ticket", parameters=[{
        'short_description': f"${trigger} Alert Investigation"
    }], assets=['servicenow'])
\`\`\`

## Playbook Testing Checklist

- [ ] Test with sample alert data
- [ ] Verify all API integrations work
- [ ] Test error handling paths
- [ ] Validate SLA timing
- [ ] Test rollback/undo capability
- [ ] Document manual fallback procedures

EOF
}

create_integration() {
    local platform=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --platform) platform="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$platform" ]] && platform="generic"

    cat << EOF
═══════════════════════════════════════════════════════════════
API INTEGRATION TEMPLATE: $platform
═══════════════════════════════════════════════════════════════

## VirusTotal Integration

\`\`\`python
import requests

class VirusTotalClient:
    BASE_URL = "https://www.virustotal.com/api/v3"
    
    def __init__(self, api_key):
        self.headers = {"x-apikey": api_key}
    
    def check_ip(self, ip):
        """Get IP address report"""
        response = requests.get(
            f"{self.BASE_URL}/ip_addresses/{ip}",
            headers=self.headers
        )
        return response.json()
    
    def check_domain(self, domain):
        """Get domain report"""
        response = requests.get(
            f"{self.BASE_URL}/domains/{domain}",
            headers=self.headers
        )
        return response.json()
    
    def check_hash(self, file_hash):
        """Get file hash report"""
        response = requests.get(
            f"{self.BASE_URL}/files/{file_hash}",
            headers=self.headers
        )
        return response.json()
    
    def submit_url(self, url):
        """Submit URL for scanning"""
        response = requests.post(
            f"{self.BASE_URL}/urls",
            headers=self.headers,
            data={"url": url}
        )
        return response.json()

# Usage
client = VirusTotalClient(api_key="YOUR_API_KEY")
result = client.check_ip("8.8.8.8")
print(f"Malicious votes: {result['data']['attributes']['last_analysis_stats']['malicious']}")
\`\`\`

## CrowdStrike Falcon Integration

\`\`\`python
import requests

class CrowdStrikeClient:
    BASE_URL = "https://api.crowdstrike.com"
    
    def __init__(self, client_id, client_secret):
        self.client_id = client_id
        self.client_secret = client_secret
        self.token = self._get_token()
    
    def _get_token(self):
        response = requests.post(
            f"{self.BASE_URL}/oauth2/token",
            data={
                "client_id": self.client_id,
                "client_secret": self.client_secret
            }
        )
        return response.json()["access_token"]
    
    def _headers(self):
        return {"Authorization": f"Bearer {self.token}"}
    
    def get_hosts(self, filter_query=None):
        """Query hosts"""
        params = {}
        if filter_query:
            params["filter"] = filter_query
        response = requests.get(
            f"{self.BASE_URL}/devices/queries/devices/v1",
            headers=self._headers(),
            params=params
        )
        return response.json()
    
    def contain_host(self, device_id):
        """Network contain a host"""
        response = requests.post(
            f"{self.BASE_URL}/devices/entities/devices-actions/v2",
            headers=self._headers(),
            params={"action_name": "contain"},
            json={"ids": [device_id]}
        )
        return response.json()
    
    def lift_containment(self, device_id):
        """Remove network containment"""
        response = requests.post(
            f"{self.BASE_URL}/devices/entities/devices-actions/v2",
            headers=self._headers(),
            params={"action_name": "lift_containment"},
            json={"ids": [device_id]}
        )
        return response.json()
\`\`\`

## Generic REST API Template

\`\`\`python
import requests
from typing import Optional, Dict, Any

class SecurityToolClient:
    """Generic template for security tool API integration"""
    
    def __init__(self, base_url: str, api_key: str = None, 
                 username: str = None, password: str = None):
        self.base_url = base_url.rstrip('/')
        self.session = requests.Session()
        
        # Set authentication
        if api_key:
            self.session.headers['Authorization'] = f'Bearer {api_key}'
        elif username and password:
            self.session.auth = (username, password)
    
    def _request(self, method: str, endpoint: str, 
                 params: Dict = None, data: Dict = None, 
                 json_data: Dict = None) -> Dict[str, Any]:
        """Make API request with error handling"""
        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        
        try:
            response = self.session.request(
                method=method,
                url=url,
                params=params,
                data=data,
                json=json_data,
                timeout=30
            )
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            return {"error": str(e), "success": False}
    
    def get(self, endpoint: str, params: Dict = None) -> Dict:
        return self._request("GET", endpoint, params=params)
    
    def post(self, endpoint: str, data: Dict = None, 
             json_data: Dict = None) -> Dict:
        return self._request("POST", endpoint, data=data, json_data=json_data)
    
    def put(self, endpoint: str, json_data: Dict = None) -> Dict:
        return self._request("PUT", endpoint, json_data=json_data)
    
    def delete(self, endpoint: str) -> Dict:
        return self._request("DELETE", endpoint)
\`\`\`

## Rate Limiting Handler

\`\`\`python
import time
from functools import wraps

def rate_limit(calls_per_minute=60):
    """Decorator to rate limit API calls"""
    min_interval = 60.0 / calls_per_minute
    last_call = [0.0]
    
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            elapsed = time.time() - last_call[0]
            if elapsed < min_interval:
                time.sleep(min_interval - elapsed)
            result = func(*args, **kwargs)
            last_call[0] = time.time()
            return result
        return wrapper
    return decorator

# Usage
@rate_limit(calls_per_minute=4)  # VirusTotal free tier
def check_hash(hash_value):
    return vt_client.check_hash(hash_value)
\`\`\`

EOF
}

create_workflow() {
    local wf_type=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) wf_type="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$wf_type" ]] && wf_type="triage-enrichment"

    cat << EOF
═══════════════════════════════════════════════════════════════
WORKFLOW AUTOMATION: $wf_type
═══════════════════════════════════════════════════════════════

## Triage & Enrichment Workflow

\`\`\`python
#!/usr/bin/env python3
"""
Automated Alert Triage and Enrichment Workflow
"""
import asyncio
from dataclasses import dataclass
from typing import List, Dict, Any

@dataclass
class Alert:
    id: str
    source: str
    severity: str
    indicators: Dict[str, List[str]]  # {"ip": [], "domain": [], "hash": []}
    raw_data: Dict[str, Any]

class TriageWorkflow:
    def __init__(self, vt_client, abuse_client, siem_client):
        self.vt = vt_client
        self.abuse = abuse_client
        self.siem = siem_client
    
    async def process_alert(self, alert: Alert) -> Dict:
        """Main workflow entry point"""
        result = {
            "alert_id": alert.id,
            "enrichment": {},
            "verdict": None,
            "actions_taken": []
        }
        
        # Step 1: Enrich all indicators in parallel
        enrichment_tasks = []
        
        for ip in alert.indicators.get("ip", []):
            enrichment_tasks.append(self.enrich_ip(ip))
        
        for domain in alert.indicators.get("domain", []):
            enrichment_tasks.append(self.enrich_domain(domain))
        
        for file_hash in alert.indicators.get("hash", []):
            enrichment_tasks.append(self.enrich_hash(file_hash))
        
        enrichments = await asyncio.gather(*enrichment_tasks)
        result["enrichment"] = self._merge_enrichments(enrichments)
        
        # Step 2: Calculate verdict
        result["verdict"] = self.calculate_verdict(result["enrichment"])
        
        # Step 3: Take automated actions based on verdict
        if result["verdict"] == "malicious":
            actions = await self.automated_response(alert, result)
            result["actions_taken"] = actions
        
        return result
    
    async def enrich_ip(self, ip: str) -> Dict:
        """Enrich IP address"""
        vt_result = await asyncio.to_thread(self.vt.check_ip, ip)
        abuse_result = await asyncio.to_thread(self.abuse.check_ip, ip)
        
        return {
            "type": "ip",
            "value": ip,
            "vt_malicious": vt_result.get("malicious", 0),
            "abuse_score": abuse_result.get("abuse_score", 0)
        }
    
    async def enrich_domain(self, domain: str) -> Dict:
        """Enrich domain"""
        vt_result = await asyncio.to_thread(self.vt.check_domain, domain)
        
        return {
            "type": "domain",
            "value": domain,
            "vt_malicious": vt_result.get("malicious", 0)
        }
    
    async def enrich_hash(self, file_hash: str) -> Dict:
        """Enrich file hash"""
        vt_result = await asyncio.to_thread(self.vt.check_hash, file_hash)
        
        return {
            "type": "hash",
            "value": file_hash,
            "vt_malicious": vt_result.get("malicious", 0),
            "vt_total": vt_result.get("total", 0)
        }
    
    def calculate_verdict(self, enrichment: Dict) -> str:
        """Determine overall verdict based on enrichment"""
        malicious_count = 0
        total_indicators = 0
        
        for indicator in enrichment.values():
            total_indicators += 1
            if indicator.get("vt_malicious", 0) >= 3:
                malicious_count += 1
            if indicator.get("abuse_score", 0) >= 50:
                malicious_count += 1
        
        if malicious_count > 0:
            return "malicious"
        elif total_indicators > 0:
            return "suspicious"
        return "clean"
    
    async def automated_response(self, alert: Alert, result: Dict) -> List[str]:
        """Execute automated response actions"""
        actions = []
        
        # Block malicious IPs
        for ip in alert.indicators.get("ip", []):
            enrichment = result["enrichment"].get(ip, {})
            if enrichment.get("vt_malicious", 0) >= 5:
                # await self.firewall.block_ip(ip)
                actions.append(f"Blocked IP: {ip}")
        
        # Create ticket
        # await self.ticketing.create_ticket(...)
        actions.append("Created incident ticket")
        
        return actions

# Main execution
async def main():
    workflow = TriageWorkflow(vt_client, abuse_client, siem_client)
    
    alert = Alert(
        id="ALERT-12345",
        source="SIEM",
        severity="high",
        indicators={
            "ip": ["192.168.1.100", "10.0.0.50"],
            "domain": ["evil.com"],
            "hash": ["abc123def456"]
        },
        raw_data={}
    )
    
    result = await workflow.process_alert(alert)
    print(f"Verdict: {result['verdict']}")
    print(f"Actions: {result['actions_taken']}")

if __name__ == "__main__":
    asyncio.run(main())
\`\`\`

## n8n Workflow JSON

\`\`\`json
{
  "name": "Alert Triage Workflow",
  "nodes": [
    {
      "name": "Webhook Trigger",
      "type": "n8n-nodes-base.webhook",
      "position": [250, 300],
      "parameters": {
        "path": "alert-triage",
        "httpMethod": "POST"
      }
    },
    {
      "name": "Extract IOCs",
      "type": "n8n-nodes-base.function",
      "position": [450, 300],
      "parameters": {
        "functionCode": "const alert = items[0].json;\\nconst iocs = {\\n  ips: alert.src_ip ? [alert.src_ip] : [],\\n  domains: alert.domain ? [alert.domain] : []\\n};\\nreturn [{json: iocs}];"
      }
    },
    {
      "name": "VirusTotal Lookup",
      "type": "n8n-nodes-base.httpRequest",
      "position": [650, 300],
      "parameters": {
        "url": "=https://www.virustotal.com/api/v3/ip_addresses/{{$json.ips[0]}}",
        "headers": {
          "x-apikey": "={{$credentials.virusTotalApi.apiKey}}"
        }
      }
    }
  ]
}
\`\`\`

EOF
}

create_action() {
    local action_type=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) action_type="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$action_type" ]] && action_type="block-ip"

    cat << EOF
═══════════════════════════════════════════════════════════════
RESPONSE ACTION: $action_type
═══════════════════════════════════════════════════════════════

## Block IP Action Script

\`\`\`python
#!/usr/bin/env python3
"""
Block IP Address Response Action
Supports: Palo Alto, Cisco ASA, AWS Security Groups
"""
import argparse
import requests
import boto3

class IPBlocker:
    def __init__(self, platform, credentials):
        self.platform = platform
        self.credentials = credentials
    
    def block(self, ip, reason="Security Alert"):
        """Block IP on configured platform"""
        if self.platform == "paloalto":
            return self._block_paloalto(ip, reason)
        elif self.platform == "cisco_asa":
            return self._block_cisco(ip, reason)
        elif self.platform == "aws_sg":
            return self._block_aws(ip, reason)
        else:
            raise ValueError(f"Unknown platform: {self.platform}")
    
    def _block_paloalto(self, ip, reason):
        """Block IP via Palo Alto API"""
        url = f"https://{self.credentials['host']}/api/"
        params = {
            "type": "config",
            "action": "set",
            "key": self.credentials["api_key"],
            "xpath": f"/config/devices/entry/vsys/entry/address/entry[@name='blocked_{ip.replace('.', '_')}']",
            "element": f"<ip-netmask>{ip}/32</ip-netmask><description>{reason}</description>"
        }
        response = requests.get(url, params=params, verify=False)
        return {"success": response.status_code == 200, "platform": "paloalto", "ip": ip}
    
    def _block_aws(self, ip, reason):
        """Block IP via AWS Security Group"""
        ec2 = boto3.client('ec2', **self.credentials)
        
        # Add to deny NACL
        response = ec2.create_network_acl_entry(
            NetworkAclId=self.credentials["nacl_id"],
            RuleNumber=100,  # Should be dynamic
            Protocol="-1",
            RuleAction="deny",
            CidrBlock=f"{ip}/32",
            Egress=False
        )
        return {"success": True, "platform": "aws", "ip": ip}
    
    def unblock(self, ip):
        """Remove IP block"""
        # Implementation depends on platform
        pass

def main():
    parser = argparse.ArgumentParser(description="Block IP Address")
    parser.add_argument("--ip", required=True, help="IP to block")
    parser.add_argument("--platform", required=True, choices=["paloalto", "cisco_asa", "aws_sg"])
    parser.add_argument("--reason", default="SOAR automated block")
    args = parser.parse_args()
    
    # Load credentials from secure storage
    credentials = load_credentials(args.platform)
    
    blocker = IPBlocker(args.platform, credentials)
    result = blocker.block(args.ip, args.reason)
    
    print(f"Result: {result}")

if __name__ == "__main__":
    main()
\`\`\`

## Contain Host Action

\`\`\`python
#!/usr/bin/env python3
"""
Host Containment Response Action
Supports: CrowdStrike, Microsoft Defender, SentinelOne
"""

class HostContainment:
    def contain(self, hostname_or_id, platform):
        """Isolate host from network"""
        if platform == "crowdstrike":
            return self._contain_crowdstrike(hostname_or_id)
        elif platform == "defender":
            return self._contain_defender(hostname_or_id)
        elif platform == "sentinelone":
            return self._contain_sentinelone(hostname_or_id)
    
    def _contain_crowdstrike(self, device_id):
        """CrowdStrike network containment"""
        # Using CrowdStrike API
        response = requests.post(
            "https://api.crowdstrike.com/devices/entities/devices-actions/v2",
            headers={"Authorization": f"Bearer {self.token}"},
            params={"action_name": "contain"},
            json={"ids": [device_id]}
        )
        return response.json()
    
    def _contain_defender(self, machine_id):
        """Microsoft Defender isolation"""
        response = requests.post(
            f"https://api.securitycenter.microsoft.com/api/machines/{machine_id}/isolate",
            headers={"Authorization": f"Bearer {self.token}"},
            json={"Comment": "SOAR automated isolation", "IsolationType": "Full"}
        )
        return response.json()
\`\`\`

## Disable User Account Action

\`\`\`python
#!/usr/bin/env python3
"""
Disable User Account Response Action
Supports: Active Directory, Azure AD, Okta
"""

class UserDisable:
    def disable(self, username, platform):
        """Disable user account"""
        if platform == "active_directory":
            return self._disable_ad(username)
        elif platform == "azure_ad":
            return self._disable_azure(username)
        elif platform == "okta":
            return self._disable_okta(username)
    
    def _disable_ad(self, username):
        """Disable AD account via LDAP"""
        import ldap3
        conn = ldap3.Connection(self.server, self.admin_user, self.admin_pass)
        conn.bind()
        conn.modify(
            f"CN={username},{self.base_dn}",
            {"userAccountControl": [(ldap3.MODIFY_REPLACE, [514])]}  # Disabled flag
        )
        return {"success": True, "user": username}
    
    def _disable_okta(self, user_id):
        """Disable Okta user"""
        response = requests.post(
            f"https://{self.okta_domain}/api/v1/users/{user_id}/lifecycle/suspend",
            headers={"Authorization": f"SSWS {self.api_token}"}
        )
        return response.json()
\`\`\`

## Action Audit Logging

\`\`\`python
import json
import datetime

def log_action(action_type, target, result, analyst="SOAR_AUTO"):
    """Log all automated actions for audit trail"""
    log_entry = {
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "action_type": action_type,
        "target": target,
        "result": result,
        "analyst": analyst,
        "source": "SOAR"
    }
    
    # Send to SIEM
    # siem_client.send(log_entry)
    
    # Also log locally
    with open("/var/log/soar_actions.jsonl", "a") as f:
        f.write(json.dumps(log_entry) + "\\n")
    
    return log_entry
\`\`\`

EOF
}

connector_doc() {
    local system=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --system) system="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$system" ]] && system="generic"

    cat << EOF
═══════════════════════════════════════════════════════════════
CONNECTOR DOCUMENTATION: $system
═══════════════════════════════════════════════════════════════

## Connector Overview

**System:** $system
**Version:** 1.0
**Last Updated:** $(date +%Y-%m-%d)
**Maintainer:** Security Team

## Authentication

| Method | Supported | Configuration |
|--------|-----------|---------------|
| API Key | ✅ | \`api_key\` parameter |
| OAuth2 | ✅ | \`client_id\`, \`client_secret\` |
| Basic Auth | ✅ | \`username\`, \`password\` |

## Available Actions

### Enrichment Actions
| Action | Description | Inputs | Outputs |
|--------|-------------|--------|---------|
| \`lookup_ip\` | Get IP reputation | ip (string) | reputation score, geo data |
| \`lookup_domain\` | Get domain info | domain (string) | whois, DNS records |
| \`lookup_hash\` | Get file report | hash (string) | AV results, sandbox data |

### Response Actions
| Action | Description | Inputs | Outputs |
|--------|-------------|--------|---------|
| \`block_ip\` | Block IP address | ip, duration | success/failure |
| \`contain_host\` | Isolate endpoint | hostname/id | success/failure |
| \`disable_user\` | Disable account | username | success/failure |

### Query Actions
| Action | Description | Inputs | Outputs |
|--------|-------------|--------|---------|
| \`search_events\` | Query SIEM | query, timerange | events list |
| \`get_alerts\` | Fetch alerts | filters | alerts list |

## Rate Limits

| Tier | Calls/Min | Calls/Day |
|------|-----------|-----------|
| Free | 4 | 500 |
| Pro | 30 | 10,000 |
| Enterprise | 300 | Unlimited |

## Error Handling

| Error Code | Meaning | Retry |
|------------|---------|-------|
| 401 | Invalid credentials | No |
| 403 | Insufficient permissions | No |
| 429 | Rate limited | Yes (backoff) |
| 500 | Server error | Yes |

## Example Usage

\`\`\`python
# Initialize connector
connector = ${system^}Connector(
    api_key="your-api-key",
    base_url="https://api.${system}.com"
)

# Lookup IP
result = connector.lookup_ip("8.8.8.8")

# Block IP (requires appropriate permissions)
connector.block_ip("192.168.1.100", duration="24h")
\`\`\`

## Testing

\`\`\`bash
# Test connectivity
curl -X GET "https://api.${system}.com/v1/status" -H "Authorization: Bearer \$API_KEY"

# Test lookup action
curl -X GET "https://api.${system}.com/v1/lookup?ip=8.8.8.8" -H "Authorization: Bearer \$API_KEY"
\`\`\`

EOF
}

case "${1:-}" in
    playbook) shift; generate_playbook "$@" ;;
    integration) shift; create_integration "$@" ;;
    workflow) shift; create_workflow "$@" ;;
    connector-doc) shift; connector_doc "$@" ;;
    action) shift; create_action "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
