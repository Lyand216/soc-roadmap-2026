#!/bin/bash
# Vulnerability Management Toolkit
# Usage: vulnmgmt.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
Vulnerability Management Toolkit

Commands:
  prioritize    Prioritize vulnerabilities using various methods
  track         Track remediation status
  risk-score    Calculate risk score for CVE
  report        Generate vulnerability report
  sla           Monitor SLA compliance

Examples:
  vulnmgmt.sh prioritize --input scan.csv --method epss
  vulnmgmt.sh track --status open --sla-breach
  vulnmgmt.sh risk-score --cve CVE-2024-1234
  vulnmgmt.sh report --period monthly
  vulnmgmt.sh sla --check critical
EOF
}

prioritize_vulns() {
    local input="" method="epss"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --input) input="$2"; shift 2 ;;
            --method) method="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
VULNERABILITY PRIORITIZATION
Input: ${input:-scan-results.csv}
Method: $method
═══════════════════════════════════════════════════════════════

## Prioritization Methods

### EPSS (Exploit Prediction Scoring System)
Probability a vulnerability will be exploited in the next 30 days.

\`\`\`bash
# Query EPSS API
curl -s "https://api.first.org/data/v1/epss?cve=CVE-2024-1234" | jq '
  .data[0] | {
    cve: .cve,
    epss: .epss,
    percentile: .percentile
  }'

# Bulk query
curl -s "https://api.first.org/data/v1/epss?cve=CVE-2024-1234,CVE-2024-5678"
\`\`\`

#### EPSS Thresholds
| EPSS Score | Exploitation Likelihood | Priority |
|------------|------------------------|----------|
| > 0.7 (70%) | Very High | Critical |
| 0.4 - 0.7 | High | High |
| 0.1 - 0.4 | Medium | Medium |
| < 0.1 | Low | Low |

### CVSS (Common Vulnerability Scoring System)

#### CVSS v3.1 Severity Ratings
| Score | Severity | Typical SLA |
|-------|----------|-------------|
| 9.0 - 10.0 | Critical | 7 days |
| 7.0 - 8.9 | High | 30 days |
| 4.0 - 6.9 | Medium | 90 days |
| 0.1 - 3.9 | Low | 180 days |

### CISA KEV (Known Exploited Vulnerabilities)

\`\`\`bash
# Download KEV catalog
curl -s "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" | \\
  jq '.vulnerabilities[] | select(.cveID == "CVE-2024-1234")'

# Check if CVE is in KEV
curl -s "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" | \\
  jq '.vulnerabilities[].cveID' | grep -i "CVE-2024-1234" && echo "IN KEV - HIGH PRIORITY"
\`\`\`

### Combined Prioritization Formula

\`\`\`python
#!/usr/bin/env python3
def calculate_priority(cvss, epss, in_kev, asset_criticality):
    """
    Calculate vulnerability priority score (0-100)
    
    Weights:
    - CVSS: 25%
    - EPSS: 35%
    - KEV: 25%
    - Asset Criticality: 15%
    """
    
    # Normalize CVSS (0-10) to 0-100
    cvss_score = cvss * 10
    
    # EPSS already 0-1, convert to 0-100
    epss_score = epss * 100
    
    # KEV is binary
    kev_score = 100 if in_kev else 0
    
    # Asset criticality (1-5) to 0-100
    asset_score = (asset_criticality / 5) * 100
    
    priority = (
        cvss_score * 0.25 +
        epss_score * 0.35 +
        kev_score * 0.25 +
        asset_score * 0.15
    )
    
    return round(priority, 2)

# Example
score = calculate_priority(
    cvss=9.8,
    epss=0.85,
    in_kev=True,
    asset_criticality=5
)
print(f"Priority Score: {score}/100")
\`\`\`

## Prioritization Workflow

1. **Import scan results**
2. **Enrich with EPSS scores**
3. **Check against KEV list**
4. **Apply asset criticality**
5. **Calculate combined score**
6. **Sort by priority**
7. **Assign to teams**

## Output Template

| CVE | CVSS | EPSS | In KEV | Asset | Priority | Owner | Due Date |
|-----|------|------|--------|-------|----------|-------|----------|
| CVE-2024-1234 | 9.8 | 0.85 | Yes | Prod DB | 95 | DBA | +7d |
| CVE-2024-5678 | 7.5 | 0.15 | No | Dev Server | 45 | Dev | +30d |

EOF
}

track_remediation() {
    local status="" sla_breach=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --status) status="$2"; shift 2 ;;
            --sla-breach) sla_breach="true"; shift ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
REMEDIATION TRACKING
Status Filter: ${status:-all}
SLA Breach Only: ${sla_breach:-false}
═══════════════════════════════════════════════════════════════

## Tracking Dashboard Template

### Summary Metrics

| Metric | Count | Trend |
|--------|-------|-------|
| Total Open | | ↑/↓ |
| Critical | | |
| High | | |
| SLA Breached | | |
| Fixed This Week | | |

### Open Vulnerabilities by Age

| Age | Critical | High | Medium | Low |
|-----|----------|------|--------|-----|
| 0-7 days | | | | |
| 8-30 days | | | | |
| 31-90 days | | | | |
| 90+ days | | | | |

### By Team/Owner

| Team | Open | Overdue | % Compliant |
|------|------|---------|-------------|
| Infrastructure | | | |
| Development | | | |
| Cloud | | | |
| Network | | | |

## SLA Definitions

| Severity | SLA (Days) | Escalation Path |
|----------|------------|-----------------|
| Critical | 7 | Manager → Director → CISO |
| High | 30 | Manager → Director |
| Medium | 90 | Manager |
| Low | 180 | Owner |

## Tracking Queries

### Splunk - Vuln Tracking
\`\`\`spl
index=vulnerabilities status=open
| eval age=round((now()-discovered_time)/86400,0)
| eval sla_breach=case(
    severity="critical" AND age>7, "YES",
    severity="high" AND age>30, "YES",
    severity="medium" AND age>90, "YES",
    severity="low" AND age>180, "YES",
    1==1, "NO"
)
| stats count by severity, sla_breach, owner
\`\`\`

### SQL Query
\`\`\`sql
SELECT 
    cve_id,
    severity,
    owner,
    discovered_date,
    DATEDIFF(day, discovered_date, GETDATE()) as age_days,
    CASE 
        WHEN severity = 'Critical' AND DATEDIFF(day, discovered_date, GETDATE()) > 7 THEN 'BREACH'
        WHEN severity = 'High' AND DATEDIFF(day, discovered_date, GETDATE()) > 30 THEN 'BREACH'
        ELSE 'OK'
    END as sla_status
FROM vulnerabilities
WHERE status = 'Open'
ORDER BY 
    CASE severity 
        WHEN 'Critical' THEN 1 
        WHEN 'High' THEN 2 
        WHEN 'Medium' THEN 3 
        ELSE 4 
    END,
    age_days DESC;
\`\`\`

## Remediation Workflow States

\`\`\`
[New] → [Assigned] → [In Progress] → [Remediated] → [Verified] → [Closed]
                ↓                           ↓
           [Deferred]                 [False Positive]
                ↓
        [Risk Accepted]
\`\`\`

## Exception/Deferral Template

| Field | Value |
|-------|-------|
| CVE | |
| Asset | |
| Current Severity | |
| Requested Deferral | |
| Business Justification | |
| Mitigating Controls | |
| Risk Owner Sign-off | |
| Expiration Date | |

EOF
}

calculate_risk_score() {
    local cve=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --cve) cve="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$cve" ]] && cve="CVE-2024-XXXX"

    cat << EOF
═══════════════════════════════════════════════════════════════
RISK SCORE CALCULATION: $cve
═══════════════════════════════════════════════════════════════

## Data Collection Commands

### 1. Get CVSS Score (NVD)
\`\`\`bash
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=$cve" | jq '
  .vulnerabilities[0].cve.metrics.cvssMetricV31[0].cvssData | {
    baseScore: .baseScore,
    baseSeverity: .baseSeverity,
    attackVector: .attackVector,
    attackComplexity: .attackComplexity,
    privilegesRequired: .privilegesRequired,
    userInteraction: .userInteraction,
    scope: .scope,
    confidentialityImpact: .confidentialityImpact,
    integrityImpact: .integrityImpact,
    availabilityImpact: .availabilityImpact
  }'
\`\`\`

### 2. Get EPSS Score
\`\`\`bash
curl -s "https://api.first.org/data/v1/epss?cve=$cve" | jq '
  .data[0] | {epss: .epss, percentile: .percentile}'
\`\`\`

### 3. Check KEV Status
\`\`\`bash
curl -s "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" | \\
  jq --arg cve "$cve" '.vulnerabilities[] | select(.cveID == \$cve)'
\`\`\`

### 4. Check for Public Exploits
\`\`\`bash
# Exploit-DB
searchsploit "$cve"

# GitHub (manual)
# https://github.com/search?q=$cve
\`\`\`

## Risk Calculation

### Inputs

| Factor | Value | Weight |
|--------|-------|--------|
| CVSS Base Score | /10 | 25% |
| EPSS Score | 0-1 | 30% |
| In KEV | Yes/No | 20% |
| Exploit Available | Yes/No | 10% |
| Asset Criticality | 1-5 | 15% |

### Calculation

\`\`\`
Risk Score = (CVSS × 2.5) + (EPSS × 30) + (KEV × 20) + (Exploit × 10) + (Asset × 3)

Example:
CVSS = 9.8, EPSS = 0.85, KEV = Yes, Exploit = Yes, Asset = 5

Risk = (9.8 × 2.5) + (0.85 × 30) + (1 × 20) + (1 × 10) + (5 × 3)
Risk = 24.5 + 25.5 + 20 + 10 + 15
Risk = 95/100 → CRITICAL
\`\`\`

### Risk Levels

| Score | Level | Action |
|-------|-------|--------|
| 80-100 | Critical | Immediate remediation |
| 60-79 | High | Prioritize within SLA |
| 40-59 | Medium | Standard remediation |
| 20-39 | Low | Schedule as capacity allows |
| 0-19 | Informational | Accept or defer |

## $cve Risk Assessment

| Factor | Value | Notes |
|--------|-------|-------|
| CVSS Base | | |
| CVSS Vector | | |
| EPSS | | |
| EPSS Percentile | | |
| In CISA KEV | Yes/No | |
| Public Exploit | Yes/No | |
| Affected Assets | | |
| Asset Criticality | /5 | |
| **Risk Score** | **/100** | |
| **Risk Level** | | |

## Recommendations

| Risk Level | Recommendation |
|------------|----------------|
| Critical | Patch within 24-48 hours, consider emergency change |
| High | Patch within SLA, monitor for exploitation |
| Medium | Schedule for next maintenance window |
| Low | Include in regular patching cycle |

EOF
}

generate_report() {
    local period="monthly"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --period) period="$2"; shift 2 ;;
            --team) shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
VULNERABILITY MANAGEMENT REPORT
Period: ${period^} - $(date +%B\ %Y)
═══════════════════════════════════════════════════════════════

# Vulnerability Management Report

**Period:** $(date +%B\ %Y)
**Prepared by:** Vulnerability Management Team
**Distribution:** Security Leadership

---

## Executive Summary

### Key Metrics

| Metric | This Period | Last Period | Change |
|--------|-------------|-------------|--------|
| New Vulnerabilities | | | +/- |
| Remediated | | | +/- |
| Current Open | | | +/- |
| SLA Compliance | % | % | +/- |
| Mean Time to Remediate | days | days | +/- |

### Highlights
- ✅ 
- ⚠️ 
- ❌ 

---

## Vulnerability Trends

### New vs Remediated (12 weeks)

\`\`\`
Week 1:  New ████████ 80  | Fixed ██████ 60
Week 2:  New ███████  70  | Fixed ████████ 80
Week 3:  New █████████ 90 | Fixed ███████ 70
...
\`\`\`

### Open Vulnerabilities by Severity

| Severity | Count | % of Total | vs Last Period |
|----------|-------|------------|----------------|
| Critical | | % | +/- |
| High | | % | +/- |
| Medium | | % | +/- |
| Low | | % | +/- |

---

## SLA Performance

### Compliance by Severity

| Severity | SLA | Total | On Time | Breached | % Compliant |
|----------|-----|-------|---------|----------|-------------|
| Critical | 7d | | | | % |
| High | 30d | | | | % |
| Medium | 90d | | | | % |
| Low | 180d | | | | % |

### SLA Breaches

| CVE | Asset | Age | Owner | Root Cause |
|-----|-------|-----|-------|------------|
| | | | | |

---

## Top Vulnerabilities

### Critical/High Still Open

| CVE | CVSS | EPSS | Assets | Age | Owner |
|-----|------|------|--------|-----|-------|
| | | | | | |

### Most Common Vulnerabilities

| Vulnerability | Count | Avg Age | Status |
|---------------|-------|---------|--------|
| | | | |

---

## Coverage

### Scan Coverage

| Asset Type | Total | Scanned | Coverage |
|------------|-------|---------|----------|
| Servers | | | % |
| Workstations | | | % |
| Network Devices | | | % |
| Cloud Resources | | | % |

### Scan Frequency

| Target | Frequency | Last Scan | Status |
|--------|-----------|-----------|--------|
| External | Weekly | | ✅/❌ |
| Internal | Monthly | | ✅/❌ |
| Web Apps | Monthly | | ✅/❌ |

---

## Risk Exceptions

### Active Exceptions

| CVE | Asset | Reason | Approved By | Expires |
|-----|-------|--------|-------------|---------|
| | | | | |

### Expiring Soon (30 days)

| CVE | Asset | Expires | Action Required |
|-----|-------|---------|-----------------|
| | | | |

---

## Recommendations

1. **Immediate:**
   - 

2. **Short-term:**
   - 

3. **Long-term:**
   - 

---

## Appendix

### A. Scan Tools
- External: 
- Internal: 
- Web App: 

### B. Data Sources
- Vulnerability Scanner
- Asset Inventory
- CMDB

EOF
}

monitor_sla() {
    local check=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --check) check="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
SLA MONITORING
Check: ${check:-all severities}
═══════════════════════════════════════════════════════════════

## SLA Definitions

| Severity | SLA (Days) | Escalation Day | Final Escalation |
|----------|------------|----------------|------------------|
| Critical | 7 | Day 5 | Day 7 → CISO |
| High | 30 | Day 21 | Day 30 → Director |
| Medium | 90 | Day 60 | Day 90 → Manager |
| Low | 180 | Day 120 | Day 180 → Manager |

## Monitoring Queries

### Find SLA Breaches
\`\`\`sql
SELECT 
    v.cve_id,
    v.severity,
    v.asset,
    v.owner,
    v.discovered_date,
    DATEDIFF(day, v.discovered_date, GETDATE()) as age,
    s.sla_days,
    CASE 
        WHEN DATEDIFF(day, v.discovered_date, GETDATE()) > s.sla_days 
        THEN 'BREACHED' 
        ELSE 'OK' 
    END as status
FROM vulnerabilities v
JOIN sla_definitions s ON v.severity = s.severity
WHERE v.status = 'Open'
AND DATEDIFF(day, v.discovered_date, GETDATE()) > s.sla_days
ORDER BY v.severity, age DESC;
\`\`\`

### Approaching SLA (Warning)
\`\`\`sql
SELECT *
FROM vulnerabilities v
JOIN sla_definitions s ON v.severity = s.severity
WHERE v.status = 'Open'
AND DATEDIFF(day, v.discovered_date, GETDATE()) > (s.sla_days * 0.75)
AND DATEDIFF(day, v.discovered_date, GETDATE()) <= s.sla_days;
\`\`\`

## Automated Alerts

### Escalation Email Template

**Subject:** [ESCALATION] SLA Breach - \${severity} Vulnerability - \${cve_id}

Dear \${owner},

The following vulnerability has breached its remediation SLA:

**CVE:** \${cve_id}
**Severity:** \${severity}
**Asset:** \${asset}
**Discovered:** \${discovered_date}
**Age:** \${age} days
**SLA:** \${sla_days} days

**Required Action:** Please remediate immediately or request an exception with business justification.

This escalation has been copied to: \${escalation_chain}

Regards,
Vulnerability Management Team

---

## SLA Dashboard

### Current Status

| Severity | Total | Within SLA | Warning | Breached |
|----------|-------|------------|---------|----------|
| Critical | | 🟢 | 🟡 | 🔴 |
| High | | 🟢 | 🟡 | 🔴 |
| Medium | | 🟢 | 🟡 | 🔴 |
| Low | | 🟢 | 🟡 | 🔴 |

### Legend
- 🟢 Within SLA (< 75% of time)
- 🟡 Warning (75-100% of time)
- 🔴 Breached (> 100% of time)

EOF
}

case "${1:-}" in
    prioritize) shift; prioritize_vulns "$@" ;;
    track) shift; track_remediation "$@" ;;
    risk-score) shift; calculate_risk_score "$@" ;;
    report) shift; generate_report "$@" ;;
    sla) shift; monitor_sla "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
