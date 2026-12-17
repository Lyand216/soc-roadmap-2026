#!/bin/bash
# CTI Program Management Toolkit
# Usage: cti-manager.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
CTI Program Management Toolkit

Commands:
  metrics       Generate intel program metrics
  isac-report   Create ISAC contribution report
  strategic     Build strategic intelligence brief
  pir           Priority Intelligence Requirements management
  sources       Source quality evaluation

Examples:
  cti-manager.sh metrics --period quarterly
  cti-manager.sh isac-report --sector financial
  cti-manager.sh strategic --topic ransomware_trends
  cti-manager.sh pir --action review
  cti-manager.sh sources --action evaluate
EOF
}

generate_metrics() {
    local period="quarterly"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --period) period="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
CTI PROGRAM METRICS: ${period^^}
Period: $(date +%Y)-${period}
═══════════════════════════════════════════════════════════════

## Production Metrics

### Intelligence Products Delivered

| Product Type | Target | Delivered | % of Goal |
|--------------|--------|-----------|-----------|
| Strategic Reports | | | |
| Tactical Briefs | | | |
| Actor Profiles | | | |
| Flash Alerts | | | |
| ISAC Reports | | | |
| **Total** | | | |

### Product Quality

| Metric | This Period | Last Period | Trend |
|--------|-------------|-------------|-------|
| Avg Time to Publish | hours | hours | ↑/↓ |
| Stakeholder Satisfaction | /5 | /5 | ↑/↓ |
| Accuracy Rate | % | % | ↑/↓ |
| Actionability Score | /10 | /10 | ↑/↓ |

## Consumption Metrics

### Stakeholder Engagement

| Stakeholder Group | Products Consumed | Feedback Received | Requests Made |
|-------------------|-------------------|-------------------|---------------|
| SOC | | | |
| IR Team | | | |
| Executives | | | |
| IT Ops | | | |

### Product Utilization

| Product | Views | Downloads | Implemented Actions |
|---------|-------|-----------|---------------------|
| | | | |

## Collection Metrics

### Source Performance

| Source Category | # Sources | Unique IOCs | Unique Reports | Quality Score |
|-----------------|-----------|-------------|----------------|---------------|
| Open Source | | | | /10 |
| Commercial | | | | /10 |
| ISAC | | | | /10 |
| Government | | | | /10 |
| Internal | | | | /10 |

### IOC Statistics

| IOC Type | Collected | Validated | Distributed | Detected |
|----------|-----------|-----------|-------------|----------|
| IP | | | | |
| Domain | | | | |
| Hash | | | | |
| URL | | | | |

## Requirements Coverage

### PIR Coverage

| PIR | Coverage Level | Gap Analysis |
|-----|----------------|--------------|
| PIR-1: | High/Med/Low | |
| PIR-2: | High/Med/Low | |
| PIR-3: | High/Med/Low | |

## Operational Metrics

### Team Performance

| Metric | Value | Target | Status |
|--------|-------|--------|--------|
| Products per Analyst | | | 🟢/🟡/🔴 |
| Avg Research Time | hrs | hrs | 🟢/🟡/🔴 |
| Collection Efficiency | % | % | 🟢/🟡/🔴 |

### Value Delivered

| Metric | This Period | Notes |
|--------|-------------|-------|
| Attacks Predicted/Prevented | | |
| Hunting Leads Generated | | |
| Detection Rules Created | | |
| Cost Savings (est.) | \$ | |

## Executive Summary

### Highlights
- ✅ 
- ✅ 
- ✅ 

### Challenges
- ⚠️ 
- ⚠️ 

### Next Period Goals
1. 
2. 
3. 

EOF
}

create_isac_report() {
    local sector="" period="monthly"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --sector) sector="$2"; shift 2 ;;
            --period) period="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$sector" ]] && sector="general"

    cat << EOF
═══════════════════════════════════════════════════════════════
ISAC CONTRIBUTION REPORT
Sector: ${sector^^}
Period: ${period^} - $(date +%B\ %Y)
═══════════════════════════════════════════════════════════════

# ${sector^^}-ISAC Threat Report

**Classification:** TLP:AMBER
**Date:** $(date +%Y-%m-%d)
**Contributing Organization:** [Your Organization]
**Contact:** [CTI Team Email]

---

## Executive Summary

This report summarizes cyber threat activity observed targeting the ${sector} sector during $(date +%B\ %Y). Key findings include:

- [Finding 1]
- [Finding 2]
- [Finding 3]

---

## Observed Threat Activity

### Campaign Summary

| Campaign/Actor | First Seen | Targets | Severity |
|----------------|------------|---------|----------|
| | | | Critical/High/Med/Low |

### Notable Incidents

#### Incident 1: [Title]
- **Date:** 
- **Impact:** 
- **TTPs:** 
- **IOCs shared:** Yes/No

### Emerging Threats

| Threat | Relevance to Sector | Recommended Action |
|--------|---------------------|-------------------|
| | | |

---

## Indicators of Compromise

### Network IOCs (TLP:AMBER)

| Type | Value | Context | First Seen |
|------|-------|---------|------------|
| IP | | C2 | |
| Domain | | Phishing | |
| URL | | Payload | |

### File IOCs (TLP:AMBER)

| SHA256 | Filename | Type | Notes |
|--------|----------|------|-------|
| | | | |

### YARA Rules

\`\`\`yara
rule ISAC_Contribution_$(date +%Y%m) {
    // Rule details
}
\`\`\`

---

## Sector-Specific Observations

### Targeting Patterns
[Observations specific to the ${sector} sector]

### Vulnerability Exploitation
| CVE | Product | Exploitation Observed |
|-----|---------|----------------------|
| | | |

---

## Recommended Actions

### Immediate
1. [ ] Block shared IOCs at perimeter
2. [ ] Hunt for indicators in environment
3. [ ] 

### Short-term
1. [ ] 
2. [ ] 

### Long-term
1. [ ] 
2. [ ] 

---

## Appendix

### A. Detection Signatures

#### Sigma Rule
\`\`\`yaml
title: Sector-Specific Detection
id: 
logsource:
    product: windows
detection:
    selection:
        # Add detection logic
    condition: selection
\`\`\`

### B. References
1. 
2. 

---

**Distribution:** ISAC Members Only
**Feedback:** [Email/Portal]

EOF
}

strategic_brief() {
    local topic=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --topic) topic="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$topic" ]] && topic="cyber_threat_landscape"

    cat << EOF
═══════════════════════════════════════════════════════════════
STRATEGIC INTELLIGENCE BRIEF
Topic: ${topic//_/ }
Date: $(date +%Y-%m-%d)
═══════════════════════════════════════════════════════════════

# Strategic Intelligence Brief
## ${topic//_/ }

**Classification:** TLP:GREEN
**Prepared for:** Executive Leadership
**Prepared by:** Cyber Threat Intelligence Team
**Date:** $(date +%B %d, %Y)

---

## Key Judgments

1. **[High Confidence]** 
   
2. **[Moderate Confidence]** 
   
3. **[Low Confidence]** 

---

## Executive Summary

[2-3 paragraphs providing a high-level overview of the topic, key trends, and implications for the organization]

---

## Strategic Context

### Threat Landscape Overview

[Description of the current threat environment as it relates to this topic]

### Geopolitical Factors

[Relevant geopolitical considerations]

### Economic Factors

[Relevant economic considerations]

---

## Analysis

### Current State

[Detailed analysis of the current situation]

### Trend Analysis

| Trend | Direction | Confidence | Timeframe |
|-------|-----------|------------|-----------|
| | Increasing/Stable/Decreasing | High/Med/Low | Near/Mid/Long-term |

### Threat Actor Landscape

| Actor Type | Activity Level | Targeting | Notable |
|------------|----------------|-----------|---------|
| Nation-State | | | |
| Cybercrime | | | |
| Hacktivism | | | |

### Attack Vector Evolution

[How attack methods are changing]

---

## Impact Assessment

### Potential Business Impact

| Risk Area | Likelihood | Impact | Overall Risk |
|-----------|------------|--------|--------------|
| Financial | | | |
| Operational | | | |
| Reputational | | | |
| Regulatory | | | |

### Industry Comparison

[How our sector compares to others]

---

## Forecast

### Near-Term (0-6 months)
[Expected developments]

### Mid-Term (6-18 months)
[Expected developments]

### Long-Term (18+ months)
[Expected developments]

---

## Recommendations

### Strategic Recommendations

1. **[Priority 1]:** 
   - Investment needed: 
   - Timeline: 
   - Risk reduced: 

2. **[Priority 2]:** 
   - Investment needed: 
   - Timeline: 
   - Risk reduced: 

### Questions for Leadership

1. 
2. 

---

## Intelligence Gaps

| Gap | Impact on Assessment | Collection Plan |
|-----|---------------------|-----------------|
| | | |

---

## Appendix

### A. Methodology

This assessment was developed using:
- Open-source intelligence (OSINT)
- Commercial threat intelligence feeds
- ISAC reporting
- Internal incident data
- [Other sources]

### B. Confidence Levels

| Level | Definition |
|-------|------------|
| High | Multiple independent, reliable sources confirm |
| Moderate | Sources generally agree but gaps exist |
| Low | Limited sources or significant uncertainty |

### C. Further Reading

1. 
2. 

---

*Next update scheduled: [Date]*

EOF
}

manage_pir() {
    local action="review"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --action) action="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
PRIORITY INTELLIGENCE REQUIREMENTS (PIR)
Action: ${action}
═══════════════════════════════════════════════════════════════

## Current PIRs

### PIR-1: [Standing Requirement]
**Question:** What threat actors are actively targeting our industry?
**Stakeholder:** CISO, SOC
**Priority:** High
**Collection Sources:** ISAC, Commercial TI, OSINT
**Reporting Cadence:** Weekly
**Last Updated:** [Date]
**Coverage Assessment:** Good/Fair/Poor

---

### PIR-2: [Standing Requirement]
**Question:** What new vulnerabilities affect our technology stack?
**Stakeholder:** IT Security, Patch Management
**Priority:** High
**Collection Sources:** NVD, Vendor Advisories, Exploit-DB
**Reporting Cadence:** Daily/As Available
**Last Updated:** [Date]
**Coverage Assessment:** Good/Fair/Poor

---

### PIR-3: [Emerging Requirement]
**Question:** [Example: What are the TTPs of $THREAT_ACTOR?]
**Stakeholder:** [Requestor]
**Priority:** Medium
**Collection Sources:** 
**Reporting Cadence:** 
**Expiration:** [Date]
**Coverage Assessment:** Good/Fair/Poor

---

## PIR Management Framework

### PIR Lifecycle

1. **Requirements Gathering**
   - Stakeholder interviews
   - Business context understanding
   - Threat landscape assessment

2. **PIR Formulation**
   - Draft intelligence questions
   - Validate with stakeholders
   - Prioritize and approve

3. **Collection Planning**
   - Identify sources
   - Assign responsibilities
   - Set reporting cadence

4. **Production & Dissemination**
   - Regular reporting
   - Ad-hoc updates
   - Feedback collection

5. **Review & Refinement**
   - Quarterly PIR review
   - Stakeholder feedback
   - Adjust priorities

### PIR Review Checklist

- [ ] Are current PIRs still relevant?
- [ ] Any new business priorities requiring intel?
- [ ] Any emerging threats to add?
- [ ] Stakeholder feedback incorporated?
- [ ] Collection gaps identified?
- [ ] Reporting cadence appropriate?

### PIR Request Template

\`\`\`
REQUEST DATE: 
REQUESTOR: 
STAKEHOLDER GROUP: 

INTELLIGENCE QUESTION:
(What specific question needs answering?)

BUSINESS CONTEXT:
(Why is this important? What decision will this inform?)

PRIORITY: High / Medium / Low

REQUIRED BY DATE: 

PREFERRED FORMAT: Brief / Report / Indicators / Verbal

ADDITIONAL CONTEXT:
\`\`\`

## Standing vs Emerging PIRs

| Type | Duration | Review Cycle | Example |
|------|----------|--------------|---------|
| Standing | Ongoing | Quarterly | "What actors target our industry?" |
| Emerging | Time-bound | At expiration | "What are TTPs of Campaign X?" |
| Ad-hoc | One-time | N/A | "Is this IOC malicious?" |

EOF
}

evaluate_sources() {
    local action="evaluate"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --action) action="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
SOURCE QUALITY EVALUATION
═══════════════════════════════════════════════════════════════

## Source Inventory

### Commercial Sources

| Source | Type | Cost/Year | Coverage | Quality | Renewal |
|--------|------|-----------|----------|---------|---------|
| | Feed | \$ | Global | /10 | MM/YYYY |
| | Platform | \$ | | /10 | |
| | Report | \$ | | /10 | |

### Open Sources

| Source | URL | Type | Quality | Notes |
|--------|-----|------|---------|-------|
| abuse.ch | abuse.ch | IOC Feed | /10 | Free |
| AlienVault OTX | otx.alienvault.com | Community | /10 | Free |
| VirusTotal | virustotal.com | Analysis | /10 | Free tier |
| | | | | |

### ISAC/Government

| Source | Sector | Access Level | Quality |
|--------|--------|--------------|---------|
| [Sector]-ISAC | | Member | /10 |
| CISA | Gov | Public | /10 |
| FBI Flash | Gov | InfraGard | /10 |

### Internal Sources

| Source | Owner | Type | Quality |
|--------|-------|------|---------|
| SOC Alerts | SOC | Incident Data | /10 |
| IR Reports | IR Team | Post-mortems | /10 |
| Pen Test | Red Team | Vuln Data | /10 |

## Source Evaluation Criteria

### Quality Scoring (1-10)

| Criterion | Weight | Description |
|-----------|--------|-------------|
| Accuracy | 25% | How often is the intel correct? |
| Timeliness | 20% | How quickly is intel delivered? |
| Relevance | 20% | Does it address our PIRs? |
| Actionability | 20% | Can we act on the intel? |
| Uniqueness | 15% | Does it provide unique value? |

### Evaluation Template

**Source:** [Name]
**Evaluation Date:** $(date +%Y-%m-%d)
**Evaluator:** 

| Criterion | Score (1-10) | Notes |
|-----------|--------------|-------|
| Accuracy | | |
| Timeliness | | |
| Relevance | | |
| Actionability | | |
| Uniqueness | | |
| **Weighted Total** | | |

### Recommendations
- [ ] Keep as-is
- [ ] Increase usage
- [ ] Decrease usage
- [ ] Discontinue
- [ ] Needs improvement in: 

## Annual Source Review

### Sources to Add
| Source | Justification | Cost | Priority |
|--------|---------------|------|----------|
| | | | |

### Sources to Remove
| Source | Reason | Savings |
|--------|--------|---------|
| | Low value / Redundant / Cost | \$ |

### Budget Summary

| Category | Current | Proposed | Change |
|----------|---------|----------|--------|
| Commercial Feeds | \$ | \$ | +/- |
| Platforms | \$ | \$ | +/- |
| ISAC Membership | \$ | \$ | +/- |
| **Total** | \$ | \$ | |

EOF
}

case "${1:-}" in
    metrics) shift; generate_metrics "$@" ;;
    isac-report) shift; create_isac_report "$@" ;;
    strategic) shift; strategic_brief "$@" ;;
    pir) shift; manage_pir "$@" ;;
    sources) shift; evaluate_sources "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
