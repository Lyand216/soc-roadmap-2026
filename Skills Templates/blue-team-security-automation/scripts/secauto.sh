#!/bin/bash
# Security Automation Toolkit
# Usage: secauto.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
Security Automation Toolkit

Commands:
  template      Generate automation script template
  integration   Create system integration pattern
  scheduler     Build scheduled task configuration
  api-wrapper   Generate API wrapper library
  monitor       Create monitoring script

Examples:
  secauto.sh template --type ioc-scanner
  secauto.sh integration --source siem --dest ticketing
  secauto.sh scheduler --task daily-ioc-check
  secauto.sh api-wrapper --service virustotal
  secauto.sh monitor --type log-ingestion
EOF
}

generate_template() {
    local type=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) type="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$type" ]] && type="generic"

    cat << 'TEMPLATE_EOF'
═══════════════════════════════════════════════════════════════
AUTOMATION SCRIPT TEMPLATES
═══════════════════════════════════════════════════════════════

## IOC Scanner Script

```python
#!/usr/bin/env python3
"""
IOC Scanner - Scan environment for indicators of compromise
"""
import argparse
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any
import requests

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class IOCScanner:
    """Scan for indicators of compromise across systems"""
    
    def __init__(self, config_path: str):
        self.config = self._load_config(config_path)
        self.results = []
        
    def _load_config(self, path: str) -> Dict:
        with open(path) as f:
            return json.load(f)
    
    def load_iocs(self, ioc_file: str) -> List[Dict]:
        """Load IOCs from file"""
        with open(ioc_file) as f:
            return [json.loads(line) for line in f if line.strip()]
    
    def scan_siem(self, iocs: List[Dict]) -> List[Dict]:
        """Search SIEM for IOC matches"""
        matches = []
        
        for ioc in iocs:
            if ioc['type'] == 'ip':
                query = f'src_ip="{ioc["value"]}" OR dst_ip="{ioc["value"]}"'
            elif ioc['type'] == 'domain':
                query = f'domain="{ioc["value"]}" OR url="*{ioc["value"]}*"'
            elif ioc['type'] == 'hash':
                query = f'file_hash="{ioc["value"]}"'
            else:
                continue
            
            # Execute SIEM query (example with Splunk REST API)
            try:
                result = self._query_splunk(query)
                if result['count'] > 0:
                    matches.append({
                        'ioc': ioc,
                        'matches': result['count'],
                        'first_seen': result.get('first_seen'),
                        'last_seen': result.get('last_seen')
                    })
            except Exception as e:
                logger.error(f"Error querying for {ioc['value']}: {e}")
        
        return matches
    
    def _query_splunk(self, query: str) -> Dict:
        """Execute Splunk search"""
        # Implement Splunk REST API call
        response = requests.post(
            f"{self.config['splunk_url']}/services/search/jobs",
            auth=(self.config['splunk_user'], self.config['splunk_pass']),
            data={
                'search': f'search index=* {query} | stats count, min(_time) as first_seen, max(_time) as last_seen',
                'output_mode': 'json'
            },
            verify=False
        )
        return response.json()
    
    def scan_edr(self, iocs: List[Dict]) -> List[Dict]:
        """Search EDR for IOC matches"""
        matches = []
        # Implement EDR-specific search
        return matches
    
    def generate_report(self, matches: List[Dict], output_path: str):
        """Generate scan report"""
        report = {
            'scan_time': datetime.utcnow().isoformat(),
            'total_iocs_scanned': len(self.results),
            'total_matches': len(matches),
            'matches': matches
        }
        
        with open(output_path, 'w') as f:
            json.dump(report, f, indent=2)
        
        logger.info(f"Report saved to {output_path}")
        return report

def main():
    parser = argparse.ArgumentParser(description="IOC Scanner")
    parser.add_argument('--config', required=True, help="Config file path")
    parser.add_argument('--iocs', required=True, help="IOC file path")
    parser.add_argument('--output', default="scan_report.json", help="Output report path")
    args = parser.parse_args()
    
    scanner = IOCScanner(args.config)
    iocs = scanner.load_iocs(args.iocs)
    
    logger.info(f"Loaded {len(iocs)} IOCs")
    
    # Scan all sources
    siem_matches = scanner.scan_siem(iocs)
    edr_matches = scanner.scan_edr(iocs)
    
    all_matches = siem_matches + edr_matches
    
    # Generate report
    scanner.generate_report(all_matches, args.output)
    
    # Alert on critical matches
    critical = [m for m in all_matches if m['ioc'].get('severity') == 'critical']
    if critical:
        logger.warning(f"ALERT: {len(critical)} critical IOC matches found!")

if __name__ == "__main__":
    main()
```

## Log Processor Script

```python
#!/usr/bin/env python3
"""
Log Processor - Parse and enrich security logs
"""
import argparse
import re
import json
import gzip
from typing import Generator, Dict
from concurrent.futures import ThreadPoolExecutor

# Common log patterns
PATTERNS = {
    'syslog': re.compile(
        r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
        r'(?P<hostname>\S+)\s+'
        r'(?P<program>[\w\-]+)(?:\[(?P<pid>\d+)\])?:\s+'
        r'(?P<message>.*)$'
    ),
    'apache_combined': re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+'
        r'\[(?P<timestamp>[^\]]+)\]\s+'
        r'"(?P<method>\w+)\s+(?P<url>\S+)\s+\S+"\s+'
        r'(?P<status>\d+)\s+(?P<bytes>\d+)\s+'
        r'"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)"'
    ),
    'json': None  # Handle JSON logs directly
}

def process_log_file(filepath: str, log_format: str) -> Generator[Dict, None, None]:
    """Process log file and yield parsed entries"""
    
    opener = gzip.open if filepath.endswith('.gz') else open
    pattern = PATTERNS.get(log_format)
    
    with opener(filepath, 'rt') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            
            try:
                if log_format == 'json':
                    yield json.loads(line)
                elif pattern:
                    match = pattern.match(line)
                    if match:
                        yield match.groupdict()
                    else:
                        yield {'raw': line, 'parse_error': True}
            except Exception as e:
                yield {'raw': line, 'error': str(e), 'line_num': line_num}

def enrich_log(entry: Dict) -> Dict:
    """Add enrichment data to log entry"""
    
    # Extract IPs and enrich
    if 'ip' in entry:
        entry['ip_type'] = 'private' if is_private_ip(entry['ip']) else 'public'
    
    # Add geo data for public IPs (stub)
    if entry.get('ip_type') == 'public':
        entry['geo'] = lookup_geo(entry['ip'])
    
    # Detect anomalies
    entry['anomalies'] = detect_anomalies(entry)
    
    return entry

def main():
    parser = argparse.ArgumentParser(description="Log Processor")
    parser.add_argument('--input', required=True, help="Input log file")
    parser.add_argument('--format', choices=['syslog', 'apache_combined', 'json'], 
                        default='syslog')
    parser.add_argument('--output', help="Output file (JSONL)")
    parser.add_argument('--enrich', action='store_true', help="Enable enrichment")
    args = parser.parse_args()
    
    output = open(args.output, 'w') if args.output else None
    
    for entry in process_log_file(args.input, args.format):
        if args.enrich:
            entry = enrich_log(entry)
        
        if output:
            output.write(json.dumps(entry) + '\n')
        else:
            print(json.dumps(entry))
    
    if output:
        output.close()

if __name__ == "__main__":
    main()
```

## Alert Forwarder Script

```bash
#!/bin/bash
# Alert Forwarder - Forward alerts to multiple destinations
# Usage: alert_forward.sh <alert_file>

set -e

SLACK_WEBHOOK="${SLACK_WEBHOOK:-}"
PAGERDUTY_KEY="${PAGERDUTY_KEY:-}"
EMAIL_TO="${EMAIL_TO:-security@company.com}"

alert_file="$1"

if [[ ! -f "$alert_file" ]]; then
    echo "Error: Alert file not found"
    exit 1
fi

# Parse alert
severity=$(jq -r '.severity' "$alert_file")
title=$(jq -r '.title' "$alert_file")
description=$(jq -r '.description' "$alert_file")

# Slack notification
if [[ -n "$SLACK_WEBHOOK" ]]; then
    color="warning"
    [[ "$severity" == "critical" ]] && color="danger"
    [[ "$severity" == "low" ]] && color="good"
    
    curl -s -X POST "$SLACK_WEBHOOK" \
        -H "Content-Type: application/json" \
        -d "{
            \"attachments\": [{
                \"color\": \"$color\",
                \"title\": \"[$severity] $title\",
                \"text\": \"$description\",
                \"footer\": \"Security Alert\"
            }]
        }"
fi

# PagerDuty (critical only)
if [[ "$severity" == "critical" && -n "$PAGERDUTY_KEY" ]]; then
    curl -s -X POST "https://events.pagerduty.com/v2/enqueue" \
        -H "Content-Type: application/json" \
        -d "{
            \"routing_key\": \"$PAGERDUTY_KEY\",
            \"event_action\": \"trigger\",
            \"payload\": {
                \"summary\": \"$title\",
                \"severity\": \"critical\",
                \"source\": \"security-automation\"
            }
        }"
fi

# Email for high/critical
if [[ "$severity" =~ ^(high|critical)$ ]]; then
    echo "$description" | mail -s "[SECURITY] $severity: $title" "$EMAIL_TO"
fi

echo "Alert forwarded successfully"
```
TEMPLATE_EOF
}

create_integration() {
    local source="" dest=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --source) source="$2"; shift 2 ;;
            --dest) dest="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
INTEGRATION PATTERN: ${source:-source} → ${dest:-destination}
═══════════════════════════════════════════════════════════════

## SIEM to Ticketing Integration

\`\`\`python
#!/usr/bin/env python3
"""
SIEM to Ticketing Integration
Automatically create tickets from high-severity alerts
"""
import json
import time
from dataclasses import dataclass
from typing import Optional

@dataclass
class Alert:
    id: str
    title: str
    severity: str
    description: str
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    timestamp: Optional[str] = None

class SIEMConnector:
    """Fetch alerts from SIEM"""
    
    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url
        self.headers = {"Authorization": f"Bearer {api_key}"}
        self.last_check = None
    
    def get_new_alerts(self, min_severity: str = "high") -> list[Alert]:
        """Fetch new alerts since last check"""
        import requests
        
        params = {
            "severity": min_severity,
            "status": "new"
        }
        if self.last_check:
            params["since"] = self.last_check
        
        response = requests.get(
            f"{self.base_url}/api/alerts",
            headers=self.headers,
            params=params
        )
        
        self.last_check = time.time()
        
        return [
            Alert(
                id=a["id"],
                title=a["title"],
                severity=a["severity"],
                description=a["description"],
                source_ip=a.get("src_ip"),
                dest_ip=a.get("dst_ip"),
                timestamp=a.get("timestamp")
            )
            for a in response.json().get("alerts", [])
        ]

class TicketingConnector:
    """Create tickets in ticketing system"""
    
    def __init__(self, base_url: str, api_key: str, project_key: str):
        self.base_url = base_url
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        self.project_key = project_key
    
    def create_ticket(self, alert: Alert) -> str:
        """Create ticket from alert"""
        import requests
        
        # Map severity to priority
        priority_map = {
            "critical": "P1",
            "high": "P2",
            "medium": "P3",
            "low": "P4"
        }
        
        ticket_data = {
            "project": self.project_key,
            "summary": f"[{alert.severity.upper()}] {alert.title}",
            "description": self._format_description(alert),
            "priority": priority_map.get(alert.severity, "P3"),
            "labels": ["security", "automated", alert.severity]
        }
        
        response = requests.post(
            f"{self.base_url}/api/tickets",
            headers=self.headers,
            json=ticket_data
        )
        
        return response.json().get("ticket_id")
    
    def _format_description(self, alert: Alert) -> str:
        return f"""
## Security Alert Details

**Alert ID:** {alert.id}
**Severity:** {alert.severity}
**Timestamp:** {alert.timestamp}

### Description
{alert.description}

### Network Details
- Source IP: {alert.source_ip or 'N/A'}
- Destination IP: {alert.dest_ip or 'N/A'}

### Investigation Steps
1. [ ] Validate alert is true positive
2. [ ] Identify affected systems
3. [ ] Determine scope of impact
4. [ ] Execute containment if needed
5. [ ] Document findings

---
*Auto-generated by Security Automation*
"""

class Integration:
    """SIEM to Ticketing integration orchestrator"""
    
    def __init__(self, siem: SIEMConnector, ticketing: TicketingConnector):
        self.siem = siem
        self.ticketing = ticketing
        self.processed_alerts = set()
    
    def run_once(self):
        """Single integration run"""
        alerts = self.siem.get_new_alerts(min_severity="high")
        
        for alert in alerts:
            if alert.id in self.processed_alerts:
                continue
            
            ticket_id = self.ticketing.create_ticket(alert)
            print(f"Created ticket {ticket_id} for alert {alert.id}")
            self.processed_alerts.add(alert.id)
        
        return len(alerts)
    
    def run_continuous(self, interval_seconds: int = 60):
        """Continuous integration loop"""
        while True:
            try:
                count = self.run_once()
                print(f"Processed {count} alerts")
            except Exception as e:
                print(f"Error: {e}")
            
            time.sleep(interval_seconds)

# Usage
if __name__ == "__main__":
    siem = SIEMConnector(
        base_url="https://siem.company.com",
        api_key="your-siem-key"
    )
    
    ticketing = TicketingConnector(
        base_url="https://jira.company.com",
        api_key="your-jira-key",
        project_key="SEC"
    )
    
    integration = Integration(siem, ticketing)
    integration.run_continuous(interval_seconds=60)
\`\`\`

## Message Queue Pattern

\`\`\`python
#!/usr/bin/env python3
"""
Message Queue Integration Pattern
Decouple systems with async messaging
"""
import json
import redis
from typing import Callable, Any

class SecurityEventBus:
    """Pub/Sub event bus for security events"""
    
    def __init__(self, redis_url: str = "redis://localhost:6379"):
        self.redis = redis.from_url(redis_url)
        self.pubsub = self.redis.pubsub()
    
    def publish(self, channel: str, event: dict):
        """Publish event to channel"""
        self.redis.publish(channel, json.dumps(event))
    
    def subscribe(self, channel: str, handler: Callable[[dict], Any]):
        """Subscribe to channel with handler"""
        self.pubsub.subscribe(channel)
        
        for message in self.pubsub.listen():
            if message['type'] == 'message':
                event = json.loads(message['data'])
                handler(event)

# Publisher (SIEM)
def siem_publisher():
    bus = SecurityEventBus()
    
    alert = {
        "type": "alert",
        "severity": "high",
        "title": "Suspicious Activity",
        "timestamp": "2024-01-15T10:30:00Z"
    }
    
    bus.publish("security.alerts", alert)

# Subscriber (Ticketing)
def ticketing_subscriber():
    bus = SecurityEventBus()
    
    def handle_alert(event):
        if event.get("severity") in ["high", "critical"]:
            create_ticket(event)
    
    bus.subscribe("security.alerts", handle_alert)
\`\`\`

EOF
}

create_scheduler() {
    local task=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --task) task="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$task" ]] && task="security-check"

    cat << EOF
═══════════════════════════════════════════════════════════════
SCHEDULED TASK: $task
═══════════════════════════════════════════════════════════════

## Cron Configuration

\`\`\`bash
# Security automation cron jobs
# Edit with: crontab -e

# Daily IOC check (6 AM)
0 6 * * * /opt/security/scripts/ioc_scanner.py --config /etc/security/config.json >> /var/log/security/ioc_scan.log 2>&1

# Hourly log health check
0 * * * * /opt/security/scripts/log_health.sh >> /var/log/security/log_health.log 2>&1

# Weekly vulnerability scan (Sunday 2 AM)
0 2 * * 0 /opt/security/scripts/vuln_scan.sh >> /var/log/security/vuln_scan.log 2>&1

# Every 5 minutes: check for new critical alerts
*/5 * * * * /opt/security/scripts/critical_alert_check.sh 2>&1 | logger -t security-alert

# Daily threat intel update (3 AM)
0 3 * * * /opt/security/scripts/update_threat_intel.sh >> /var/log/security/threat_intel.log 2>&1

# Monthly compliance report (1st of month, 8 AM)
0 8 1 * * /opt/security/scripts/compliance_report.py >> /var/log/security/compliance.log 2>&1
\`\`\`

## Systemd Timer (Recommended)

### Timer Unit: /etc/systemd/system/${task}.timer
\`\`\`ini
[Unit]
Description=Run ${task} security task
Requires=${task}.service

[Timer]
OnCalendar=*-*-* 06:00:00
RandomizedDelaySec=300
Persistent=true

[Install]
WantedBy=timers.target
\`\`\`

### Service Unit: /etc/systemd/system/${task}.service
\`\`\`ini
[Unit]
Description=${task} security task
After=network.target

[Service]
Type=oneshot
User=security
Group=security
ExecStart=/opt/security/scripts/${task}.sh
StandardOutput=append:/var/log/security/${task}.log
StandardError=append:/var/log/security/${task}.log

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/log/security /opt/security/data

[Install]
WantedBy=multi-user.target
\`\`\`

### Enable Timer
\`\`\`bash
sudo systemctl daemon-reload
sudo systemctl enable ${task}.timer
sudo systemctl start ${task}.timer
sudo systemctl list-timers | grep ${task}
\`\`\`

## Scheduler Script Template

\`\`\`python
#!/usr/bin/env python3
"""
${task} - Scheduled security task
"""
import os
import sys
import logging
import fcntl
from datetime import datetime
from pathlib import Path

# Logging setup
LOG_DIR = Path("/var/log/security")
LOG_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_DIR / "${task}.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("${task}")

# Lock file to prevent concurrent runs
LOCK_FILE = Path("/var/run/${task}.lock")

def acquire_lock():
    """Acquire exclusive lock"""
    lock_fd = open(LOCK_FILE, 'w')
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lock_fd.write(str(os.getpid()))
        lock_fd.flush()
        return lock_fd
    except BlockingIOError:
        logger.error("Another instance is already running")
        sys.exit(1)

def release_lock(lock_fd):
    """Release lock"""
    fcntl.flock(lock_fd, fcntl.LOCK_UN)
    lock_fd.close()
    LOCK_FILE.unlink(missing_ok=True)

def main():
    start_time = datetime.utcnow()
    logger.info(f"Starting ${task}")
    
    lock_fd = acquire_lock()
    
    try:
        # Your task logic here
        run_task()
        
        duration = (datetime.utcnow() - start_time).total_seconds()
        logger.info(f"Completed ${task} in {duration:.2f}s")
        
    except Exception as e:
        logger.exception(f"Error in ${task}: {e}")
        sys.exit(1)
        
    finally:
        release_lock(lock_fd)

def run_task():
    """Main task logic"""
    # Implement your scheduled task here
    pass

if __name__ == "__main__":
    main()
\`\`\`

EOF
}

create_api_wrapper() {
    local service=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --service) service="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$service" ]] && service="generic"

    cat << EOF
═══════════════════════════════════════════════════════════════
API WRAPPER: $service
═══════════════════════════════════════════════════════════════

## VirusTotal API Wrapper

\`\`\`python
#!/usr/bin/env python3
"""
VirusTotal API Wrapper
Full-featured client with rate limiting and caching
"""
import time
import hashlib
import requests
from functools import wraps
from typing import Optional, Dict, Any
from pathlib import Path
import json

class RateLimiter:
    """Token bucket rate limiter"""
    
    def __init__(self, calls_per_minute: int):
        self.calls_per_minute = calls_per_minute
        self.min_interval = 60.0 / calls_per_minute
        self.last_call = 0.0
    
    def wait(self):
        """Wait if needed to respect rate limit"""
        elapsed = time.time() - self.last_call
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self.last_call = time.time()

class Cache:
    """Simple file-based cache"""
    
    def __init__(self, cache_dir: str, ttl_seconds: int = 86400):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(exist_ok=True)
        self.ttl = ttl_seconds
    
    def _key_to_path(self, key: str) -> Path:
        hashed = hashlib.md5(key.encode()).hexdigest()
        return self.cache_dir / f"{hashed}.json"
    
    def get(self, key: str) -> Optional[Dict]:
        path = self._key_to_path(key)
        if not path.exists():
            return None
        
        data = json.loads(path.read_text())
        if time.time() - data['timestamp'] > self.ttl:
            path.unlink()
            return None
        
        return data['value']
    
    def set(self, key: str, value: Dict):
        path = self._key_to_path(key)
        path.write_text(json.dumps({
            'timestamp': time.time(),
            'value': value
        }))

class VirusTotalClient:
    """VirusTotal API v3 Client"""
    
    BASE_URL = "https://www.virustotal.com/api/v3"
    
    def __init__(self, api_key: str, 
                 calls_per_minute: int = 4,
                 cache_dir: str = "/tmp/vt_cache"):
        self.api_key = api_key
        self.session = requests.Session()
        self.session.headers['x-apikey'] = api_key
        self.rate_limiter = RateLimiter(calls_per_minute)
        self.cache = Cache(cache_dir)
    
    def _request(self, method: str, endpoint: str, 
                 cache_key: str = None, **kwargs) -> Dict:
        """Make rate-limited, cached API request"""
        
        # Check cache for GET requests
        if method == "GET" and cache_key:
            cached = self.cache.get(cache_key)
            if cached:
                return cached
        
        # Rate limit
        self.rate_limiter.wait()
        
        # Make request
        url = f"{self.BASE_URL}/{endpoint}"
        response = self.session.request(method, url, **kwargs)
        response.raise_for_status()
        data = response.json()
        
        # Cache result
        if method == "GET" and cache_key:
            self.cache.set(cache_key, data)
        
        return data
    
    def get_ip_report(self, ip: str) -> Dict:
        """Get IP address report"""
        return self._request(
            "GET", 
            f"ip_addresses/{ip}",
            cache_key=f"ip:{ip}"
        )
    
    def get_domain_report(self, domain: str) -> Dict:
        """Get domain report"""
        return self._request(
            "GET",
            f"domains/{domain}",
            cache_key=f"domain:{domain}"
        )
    
    def get_file_report(self, file_hash: str) -> Dict:
        """Get file hash report"""
        return self._request(
            "GET",
            f"files/{file_hash}",
            cache_key=f"file:{file_hash}"
        )
    
    def scan_url(self, url: str) -> Dict:
        """Submit URL for scanning"""
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        return self._request("POST", "urls", data={"url": url})
    
    def get_url_report(self, url: str) -> Dict:
        """Get URL scan report"""
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        return self._request(
            "GET",
            f"urls/{url_id}",
            cache_key=f"url:{url_id}"
        )
    
    # Convenience methods
    def is_malicious(self, indicator: str, indicator_type: str,
                     threshold: int = 3) -> bool:
        """Quick check if indicator is malicious"""
        if indicator_type == "ip":
            report = self.get_ip_report(indicator)
        elif indicator_type == "domain":
            report = self.get_domain_report(indicator)
        elif indicator_type == "hash":
            report = self.get_file_report(indicator)
        else:
            raise ValueError(f"Unknown indicator type: {indicator_type}")
        
        stats = report.get('data', {}).get('attributes', {}).get(
            'last_analysis_stats', {}
        )
        return stats.get('malicious', 0) >= threshold

# CLI usage
if __name__ == "__main__":
    import argparse
    import os
    
    parser = argparse.ArgumentParser(description="VirusTotal CLI")
    parser.add_argument('--type', choices=['ip', 'domain', 'hash', 'url'], required=True)
    parser.add_argument('--value', required=True)
    args = parser.parse_args()
    
    client = VirusTotalClient(os.environ['VT_API_KEY'])
    
    if args.type == 'ip':
        result = client.get_ip_report(args.value)
    elif args.type == 'domain':
        result = client.get_domain_report(args.value)
    elif args.type == 'hash':
        result = client.get_file_report(args.value)
    elif args.type == 'url':
        result = client.get_url_report(args.value)
    
    print(json.dumps(result, indent=2))
\`\`\`

EOF
}

create_monitor() {
    local monitor_type=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) monitor_type="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$monitor_type" ]] && monitor_type="log-ingestion"

    cat << EOF
═══════════════════════════════════════════════════════════════
MONITORING SCRIPT: $monitor_type
═══════════════════════════════════════════════════════════════

## Log Ingestion Monitor

\`\`\`python
#!/usr/bin/env python3
"""
Log Ingestion Health Monitor
Alert on log gaps and ingestion issues
"""
import requests
import json
from datetime import datetime, timedelta
from typing import Dict, List

class LogIngestionMonitor:
    """Monitor log ingestion health"""
    
    def __init__(self, siem_url: str, api_key: str):
        self.siem_url = siem_url
        self.headers = {"Authorization": f"Bearer {api_key}"}
        self.thresholds = {
            "max_gap_minutes": 15,
            "min_events_per_hour": 100,
            "max_latency_seconds": 300
        }
    
    def check_source_health(self, source: str) -> Dict:
        """Check health of a log source"""
        # Query for latest event
        query = f'index={source} | head 1 | stats max(_time) as latest'
        
        result = self._run_query(query)
        latest = result.get('latest')
        
        if not latest:
            return {
                "source": source,
                "status": "CRITICAL",
                "message": "No events found"
            }
        
        gap_minutes = (datetime.now() - datetime.fromtimestamp(latest)).total_seconds() / 60
        
        if gap_minutes > self.thresholds["max_gap_minutes"]:
            return {
                "source": source,
                "status": "WARNING",
                "message": f"Data gap: {gap_minutes:.1f} minutes",
                "gap_minutes": gap_minutes
            }
        
        return {
            "source": source,
            "status": "OK",
            "message": f"Last event: {gap_minutes:.1f} minutes ago"
        }
    
    def check_volume_anomaly(self, source: str) -> Dict:
        """Check for volume anomalies"""
        # Get hourly counts for past 24h
        query = f'''
        index={source} earliest=-24h
        | timechart span=1h count
        | stats avg(count) as avg_count, stdev(count) as stdev_count, latest(count) as current
        '''
        
        result = self._run_query(query)
        
        avg = result.get('avg_count', 0)
        stdev = result.get('stdev_count', 0)
        current = result.get('current', 0)
        
        if current < avg - 2 * stdev:
            return {
                "source": source,
                "status": "WARNING",
                "message": f"Volume drop: {current} vs avg {avg:.0f}"
            }
        
        return {
            "source": source,
            "status": "OK",
            "message": f"Volume normal: {current}"
        }
    
    def check_all_sources(self, sources: List[str]) -> List[Dict]:
        """Check all configured log sources"""
        results = []
        
        for source in sources:
            health = self.check_source_health(source)
            volume = self.check_volume_anomaly(source)
            
            # Combine results
            status = "OK"
            if health["status"] == "CRITICAL" or volume["status"] == "CRITICAL":
                status = "CRITICAL"
            elif health["status"] == "WARNING" or volume["status"] == "WARNING":
                status = "WARNING"
            
            results.append({
                "source": source,
                "status": status,
                "health": health,
                "volume": volume
            })
        
        return results
    
    def _run_query(self, query: str) -> Dict:
        """Execute SIEM query"""
        response = requests.post(
            f"{self.siem_url}/services/search/jobs",
            headers=self.headers,
            data={"search": query, "output_mode": "json"},
            verify=False
        )
        return response.json()

def main():
    import os
    
    monitor = LogIngestionMonitor(
        siem_url=os.environ.get("SIEM_URL", "https://splunk:8089"),
        api_key=os.environ.get("SIEM_API_KEY")
    )
    
    sources = [
        "windows",
        "firewall",
        "proxy",
        "dns",
        "edr"
    ]
    
    results = monitor.check_all_sources(sources)
    
    # Alert on issues
    issues = [r for r in results if r["status"] != "OK"]
    
    if issues:
        print("⚠️ LOG INGESTION ISSUES DETECTED:")
        for issue in issues:
            print(f"  - {issue['source']}: {issue['status']}")
            print(f"    Health: {issue['health']['message']}")
            print(f"    Volume: {issue['volume']['message']}")
    else:
        print("✅ All log sources healthy")
    
    # Output full results as JSON
    print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()
\`\`\`

## Bash Health Check Script

\`\`\`bash
#!/bin/bash
# Quick log health check script

SIEM_URL="\${SIEM_URL:-https://splunk:8089}"
ALERT_WEBHOOK="\${ALERT_WEBHOOK:-}"

check_splunk_health() {
    # Check Splunk is responsive
    status=\$(curl -s -o /dev/null -w "%{http_code}" "\$SIEM_URL/services/server/health/splunkd" -k)
    
    if [[ "\$status" != "200" ]]; then
        echo "CRITICAL: Splunk not responding (HTTP \$status)"
        return 1
    fi
    
    echo "OK: Splunk healthy"
    return 0
}

check_forwarder_count() {
    expected=\${1:-100}
    
    # Query active forwarders
    count=\$(curl -s "\$SIEM_URL/services/deployment/server/clients" -k | grep -c "entry")
    
    if [[ \$count -lt \$expected ]]; then
        echo "WARNING: Only \$count forwarders connected (expected \$expected)"
        return 1
    fi
    
    echo "OK: \$count forwarders connected"
    return 0
}

send_alert() {
    message="\$1"
    
    if [[ -n "\$ALERT_WEBHOOK" ]]; then
        curl -s -X POST "\$ALERT_WEBHOOK" \\
            -H "Content-Type: application/json" \\
            -d "{\"text\": \"🚨 Log Health Alert: \$message\"}"
    fi
}

# Main
main() {
    issues=0
    
    check_splunk_health || ((issues++))
    check_forwarder_count 100 || ((issues++))
    
    if [[ \$issues -gt 0 ]]; then
        send_alert "\$issues issues detected - check logs"
        exit 1
    fi
    
    exit 0
}

main
\`\`\`

EOF
}

case "${1:-}" in
    template) shift; generate_template "$@" ;;
    integration) shift; create_integration "$@" ;;
    scheduler) shift; create_scheduler "$@" ;;
    api-wrapper) shift; create_api_wrapper "$@" ;;
    monitor) shift; create_monitor "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
