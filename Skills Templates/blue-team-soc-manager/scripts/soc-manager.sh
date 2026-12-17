#!/bin/bash
# SOC Manager Operations Toolkit
# Usage: soc-manager.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
SOC Manager Operations Toolkit

Commands:
  metrics         Generate SOC metrics dashboard
  schedule        Create analyst shift schedule
  capacity        Capacity planning analysis
  kpis            KPI tracking and reporting
  executive-brief Generate executive summary

Examples:
  soc-manager.sh metrics --period weekly
  soc-manager.sh schedule --month 2024-02 --analysts 8
  soc-manager.sh capacity --alerts-per-day 500 --target-sla 15
  soc-manager.sh kpis --quarter Q1-2024
  soc-manager.sh executive-brief --period monthly
EOF
}

generate_metrics() {
    local period="weekly"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --period) period="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
SOC METRICS DASHBOARD - ${period^^}
Generated: $(date +"%Y-%m-%d %H:%M")
═══════════════════════════════════════════════════════════════

## Alert Volume Metrics

| Metric | Value | vs Last Period | Target |
|--------|-------|----------------|--------|
| Total Alerts | [X] | ↑/↓ X% | |
| True Positives | [X] | ↑/↓ X% | |
| False Positives | [X] | ↑/↓ X% | <30% |
| Alerts/Analyst/Day | [X] | ↑/↓ X% | <50 |

## Time-Based Metrics (SLA Performance)

| Tier | Avg Response Time | Avg Resolution | SLA Target | Status |
|------|-------------------|----------------|------------|--------|
| Critical | XX min | XX min | 15 min | 🟢/🟡/🔴 |
| High | XX min | XX min | 30 min | 🟢/🟡/🔴 |
| Medium | XX min | XX min | 2 hours | 🟢/🟡/🔴 |
| Low | XX min | XX min | 8 hours | 🟢/🟡/🔴 |

## Alert Distribution

### By Category
- Malware: XX%
- Phishing: XX%
- Unauthorized Access: XX%
- Policy Violation: XX%
- Other: XX%

### By Source
- EDR: XX%
- SIEM: XX%
- Email Gateway: XX%
- Network IDS: XX%
- User Reports: XX%

## Analyst Performance

| Analyst | Alerts Handled | Avg Resolution | Quality Score |
|---------|---------------|----------------|---------------|
| | | | |

## Incident Statistics

| Metric | This Period | Last Period | Trend |
|--------|-------------|-------------|-------|
| Total Incidents | | | |
| Escalated to IR | | | |
| Severity 1 (Critical) | | | |
| MTTD (Mean Time to Detect) | | | |
| MTTR (Mean Time to Respond) | | | |

## Top Firing Rules (Tune Candidates)

| Rule Name | Count | TP Rate | Action |
|-----------|-------|---------|--------|
| | | | Tune/Disable/Keep |

## Action Items

1. [ ] Rules to tune:
2. [ ] Training needs:
3. [ ] Process improvements:
4. [ ] Escalation to management:

## Splunk Query for Raw Data

\`\`\`spl
index=soc_alerts earliest=-7d
| stats count as total,
  sum(eval(if(verdict="TP",1,0))) as true_positives,
  sum(eval(if(verdict="FP",1,0))) as false_positives,
  avg(time_to_respond) as avg_response_time
by analyst, severity
| eval fp_rate=round(false_positives/total*100,1)
\`\`\`

EOF
}

create_schedule() {
    local month="" analysts=8
    while [[ $# -gt 0 ]]; do
        case $1 in
            --month) month="$2"; shift 2 ;;
            --analysts) analysts="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$month" ]] && month=$(date -v+1m +%Y-%m 2>/dev/null || date -d "+1 month" +%Y-%m)

    cat << EOF
═══════════════════════════════════════════════════════════════
SOC SHIFT SCHEDULE: $month
Total Analysts: $analysts
═══════════════════════════════════════════════════════════════

## Coverage Requirements

### 24/7 Coverage Model
| Shift | Hours | Min Staff | Notes |
|-------|-------|-----------|-------|
| Day | 0600-1400 | 3 | Peak alert volume |
| Swing | 1400-2200 | 2 | Moderate volume |
| Night | 2200-0600 | 2 | Lower volume, critical only |

### Staffing Levels by Day
| Day | Day Shift | Swing | Night | On-Call |
|-----|-----------|-------|-------|---------|
| Mon | | | | |
| Tue | | | | |
| Wed | | | | |
| Thu | | | | |
| Fri | | | | |
| Sat | | | | |
| Sun | | | | |

## Analyst Roster

| Name | Tier | Certifications | PTO Dates |
|------|------|----------------|-----------|
| Analyst 1 | L1 | | |
| Analyst 2 | L1 | | |
| Analyst 3 | L2 | | |
| Analyst 4 | L2 | | |
| Analyst 5 | L2 | | |
| Analyst 6 | L3 | | |
| Analyst 7 | L3 | | |
| Analyst 8 | Lead | | |

## Schedule Generation Rules

1. Each analyst works max 5 consecutive days
2. At least 12 hours between shifts
3. L3 or Lead must be available (on-call minimum) 24/7
4. Weekend coverage rotates fairly
5. Holidays require advance coverage planning

## On-Call Rotation

| Week | Primary | Secondary |
|------|---------|-----------|
| Week 1 | | |
| Week 2 | | |
| Week 3 | | |
| Week 4 | | |

## Holiday Coverage (extra staff)

| Holiday | Date | Coverage Plan |
|---------|------|---------------|
| | | |

## Training/Meeting Windows

- Team Meeting: Tuesday 1000-1100 (Day shift)
- Training: Thursday 1400-1600 (staggered)
- 1:1s: Manager scheduled individually

## PTO Blackout Dates

- [List critical dates requiring full staffing]

## Export Commands

\`\`\`bash
# Export to CSV
echo "Date,Day,Swing,Night,OnCall" > schedule_$month.csv

# Import to calendar (Google)
# Use Google Calendar API or manual import
\`\`\`

EOF
}

capacity_planning() {
    local alerts_per_day=500 target_sla=15
    while [[ $# -gt 0 ]]; do
        case $1 in
            --alerts-per-day) alerts_per_day="$2"; shift 2 ;;
            --target-sla) target_sla="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    # Calculate staffing needs
    local alerts_per_hour=$((alerts_per_day / 24))
    local alerts_per_analyst_hour=4  # Reasonable target
    local min_analysts=$((alerts_per_hour / alerts_per_analyst_hour + 1))

    cat << EOF
═══════════════════════════════════════════════════════════════
CAPACITY PLANNING ANALYSIS
═══════════════════════════════════════════════════════════════

## Current Load Analysis

| Metric | Value |
|--------|-------|
| Alerts per Day | $alerts_per_day |
| Alerts per Hour | $alerts_per_hour |
| Target SLA (minutes) | $target_sla |
| Target Alerts/Analyst/Hour | $alerts_per_analyst_hour |
| **Minimum Analysts Needed** | **$min_analysts per shift** |

## Staffing Model

### 24/7 Coverage (3 shifts, 7 days)
| Requirement | Calculation | Result |
|-------------|-------------|--------|
| Per-shift minimum | $min_analysts analysts | |
| 3 shifts × 7 days | $min_analysts × 21 = $((min_analysts * 21)) shift-slots | |
| Per analyst (5 days) | ~5 shifts/week | |
| **Total FTEs needed** | $((min_analysts * 21 / 5)) | |

### With 20% Buffer (PTO, Training, Sick)
| | Value |
|-|-------|
| Base FTEs | $((min_analysts * 21 / 5)) |
| + 20% Buffer | $((min_analysts * 21 / 5 * 120 / 100)) |
| **Recommended Staff** | **$((min_analysts * 21 / 5 * 120 / 100)) analysts** |

## Alert Reduction Opportunities

| Initiative | Potential Reduction | Effort | Priority |
|------------|---------------------|--------|----------|
| Tune noisy rules | 10-30% | Medium | High |
| Auto-close known FPs | 5-15% | Low | High |
| SOAR automation | 20-40% | High | Medium |
| Better correlation | 10-20% | Medium | Medium |

## Tool Efficiency Analysis

| Tool | Current Usage | Optimization |
|------|--------------|--------------|
| SIEM | | More dashboards, saved searches |
| EDR | | Automation, auto-contain |
| SOAR | | Expand playbook coverage |
| TIP | | Auto-enrichment |

## Growth Projections

| Timeframe | Expected Alerts | Staff Needed |
|-----------|-----------------|--------------|
| Current | $alerts_per_day/day | $((min_analysts * 21 / 5)) |
| +6 months (+20%) | $((alerts_per_day * 120 / 100))/day | $((min_analysts * 21 / 5 * 120 / 100)) |
| +12 months (+40%) | $((alerts_per_day * 140 / 100))/day | $((min_analysts * 21 / 5 * 140 / 100)) |

## Recommendations

1. **Immediate**: [Tuning, quick wins]
2. **Short-term**: [Automation, SOAR expansion]
3. **Long-term**: [Hiring plan, tool investments]

EOF
}

generate_kpis() {
    local quarter=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --quarter) quarter="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$quarter" ]] && quarter="Q1-$(date +%Y)"

    cat << EOF
═══════════════════════════════════════════════════════════════
SOC KPI REPORT: $quarter
═══════════════════════════════════════════════════════════════

## Key Performance Indicators

### Detection & Response

| KPI | Target | Actual | Status | Trend |
|-----|--------|--------|--------|-------|
| MTTD (Mean Time to Detect) | <1 hour | | | |
| MTTR (Mean Time to Respond) | <4 hours | | | |
| MTTC (Mean Time to Contain) | <2 hours | | | |
| SLA Compliance Rate | >95% | | | |

### Alert Quality

| KPI | Target | Actual | Status |
|-----|--------|--------|--------|
| True Positive Rate | >70% | | |
| False Positive Rate | <30% | | |
| Alert-to-Incident Ratio | | | |
| Alerts per Analyst per Day | <50 | | |

### Coverage & Capability

| KPI | Target | Actual | Status |
|-----|--------|--------|--------|
| MITRE ATT&CK Coverage | >60% | | |
| Use Case Count | | | |
| Log Source Coverage | >95% | | |
| Mean Time to Implement Detection | <48h | | |

### Operational Health

| KPI | Target | Actual | Status |
|-----|--------|--------|--------|
| Analyst Retention Rate | >85% | | |
| Training Hours per Analyst | 40h/qtr | | |
| Shift Coverage Rate | 100% | | |
| Backlog Age (oldest alert) | <24h | | |

## Trend Analysis

### Alert Volume Trend (12 weeks)
\`\`\`
Week 1:  ████████████ 1200
Week 2:  ███████████  1100
Week 3:  ██████████████ 1400
...
\`\`\`

### TP/FP Ratio Trend
\`\`\`
Week 1:  TP: 70% | FP: 30%
Week 2:  TP: 72% | FP: 28%
...
\`\`\`

## Red/Yellow/Green Status

🟢 **GREEN (On Target)**
- [List metrics meeting targets]

🟡 **YELLOW (At Risk)**
- [List metrics within 10% of target]

🔴 **RED (Off Target)**
- [List metrics missing targets]

## Improvement Initiatives

| Initiative | Start Date | Status | Impact |
|------------|------------|--------|--------|
| | | | |

## Quarter-over-Quarter Comparison

| KPI | Last Quarter | This Quarter | Change |
|-----|--------------|--------------|--------|
| | | | |

EOF
}

executive_brief() {
    local period="monthly"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --period) period="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
EXECUTIVE SECURITY BRIEFING
Period: ${period^} - $(date +%B\ %Y)
Prepared by: SOC Manager
═══════════════════════════════════════════════════════════════

## Executive Summary

The Security Operations Center handled **[X] alerts** this period,
identifying **[X] true security incidents**. Overall threat posture
remains [STABLE/ELEVATED/CRITICAL].

### Key Highlights
- ✅ [Positive achievement]
- ✅ [Positive achievement]
- ⚠️ [Area of concern]

## Threat Landscape

### Notable Threats This Period
1. **[Threat Name]** - [Brief description and organizational impact]
2. **[Threat Name]** - [Brief description and organizational impact]

### Industry Trends
- [Relevant threat trend]
- [Relevant vulnerability news]

## Security Metrics (Executive View)

| Metric | This Period | Last Period | Trend |
|--------|-------------|-------------|-------|
| Security Incidents | | | ↑/↓/→ |
| Critical/High Severity | | | |
| Data at Risk | None/Low/Med/High | | |
| Mean Time to Contain | | | |

## Significant Incidents

| Date | Incident | Impact | Status | Lessons |
|------|----------|--------|--------|---------|
| | | | Resolved/Ongoing | |

## Risk Posture

### Current Top Risks
1. 🔴 **High**: [Risk description]
2. 🟡 **Medium**: [Risk description]
3. 🟢 **Low**: [Risk description]

### Mitigations in Progress
- [Mitigation 1] - ETA: [date]
- [Mitigation 2] - ETA: [date]

## Resource Status

| Resource | Status | Notes |
|----------|--------|-------|
| SOC Staffing | Green/Yellow/Red | |
| Tool Licensing | Green/Yellow/Red | |
| Budget | Green/Yellow/Red | |

## Requests & Recommendations

### Budget Requests
1. [Request]: \$[amount] - [justification]

### Approval Needed
1. [Item requiring executive approval]

### Awareness Items
1. [Something executives should know]

## Next Period Focus

1. [Priority 1]
2. [Priority 2]
3. [Priority 3]

---
*Questions? Contact: [SOC Manager Email]*

EOF
}

case "${1:-}" in
    metrics) shift; generate_metrics "$@" ;;
    schedule) shift; create_schedule "$@" ;;
    capacity) shift; capacity_planning "$@" ;;
    kpis) shift; generate_kpis "$@" ;;
    executive-brief) shift; executive_brief "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
