#!/bin/bash
# GRC Operations Toolkit
# Usage: grc.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
GRC Operations Toolkit

Commands:
  compliance     Check compliance status against framework
  audit-prep     Prepare for upcoming audit
  policy         Generate policy templates
  risk-register  Manage risk register
  control        Control assessment and mapping

Examples:
  grc.sh compliance --framework pci-dss
  grc.sh audit-prep --framework soc2 --type-ii
  grc.sh policy --type acceptable-use
  grc.sh risk-register --action review
  grc.sh control --id AC-2 --assess
EOF
}

check_compliance() {
    local framework=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --framework) framework="$2"; shift 2 ;;
            --scope) shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$framework" ]] && framework="general"

    cat << EOF
═══════════════════════════════════════════════════════════════
COMPLIANCE ASSESSMENT: ${framework^^}
Date: $(date +%Y-%m-%d)
═══════════════════════════════════════════════════════════════

## Framework Overview

EOF

    case "$framework" in
        pci-dss|pci)
            cat << 'PCI_EOF'
### PCI DSS 4.0 Requirements

| Requirement | Description | Status | Evidence |
|-------------|-------------|--------|----------|
| **1** | Install and maintain network security controls | | |
| 1.1 | Network security controls defined and understood | ☐ | |
| 1.2 | Network security controls configured and maintained | ☐ | |
| 1.3 | Network access to cardholder data environment restricted | ☐ | |
| 1.4 | Network connections between trusted/untrusted controlled | ☐ | |
| **2** | Apply secure configurations to all system components | | |
| 2.1 | Processes and mechanisms defined | ☐ | |
| 2.2 | System components securely configured | ☐ | |
| **3** | Protect stored account data | | |
| 3.1 | Processes for protecting stored data defined | ☐ | |
| 3.2 | Account data storage minimized | ☐ | |
| 3.3 | SAD not stored after authorization | ☐ | |
| 3.4 | PAN masked when displayed | ☐ | |
| 3.5 | PAN secured wherever stored | ☐ | |
| **4** | Protect cardholder data during transmission | | |
| 4.1 | Processes defined for protecting data in transit | ☐ | |
| 4.2 | PAN protected during transmission | ☐ | |
| **5** | Protect all systems against malware | | |
| 5.1 | Processes defined for malware protection | ☐ | |
| 5.2 | Malware prevented or detected and addressed | ☐ | |
| 5.3 | Anti-malware mechanisms active and maintained | ☐ | |
| **6** | Develop and maintain secure systems | | |
| 6.1 | Processes for developing secure systems defined | ☐ | |
| 6.2 | Bespoke and custom software developed securely | ☐ | |
| 6.3 | Security vulnerabilities identified and addressed | ☐ | |
| 6.4 | Public-facing web applications protected | ☐ | |
| **7** | Restrict access by need to know | | |
| 7.1 | Processes for restricting access defined | ☐ | |
| 7.2 | Access to system components appropriately defined | ☐ | |
| 7.3 | Access to system components managed via access control | ☐ | |
| **8** | Identify users and authenticate access | | |
| 8.1 | Processes for identification and authentication defined | ☐ | |
| 8.2 | User identification and accounts managed | ☐ | |
| 8.3 | Strong authentication established | ☐ | |
| 8.4 | MFA implemented | ☐ | |
| 8.5 | MFA systems securely configured | ☐ | |
| **9** | Restrict physical access to cardholder data | | |
| 9.1 | Physical security controls defined | ☐ | |
| 9.2 | Physical access controls manage entry | ☐ | |
| **10** | Log and monitor all access | | |
| 10.1 | Processes for logging and monitoring defined | ☐ | |
| 10.2 | Audit logs enabled and support detection | ☐ | |
| 10.3 | Audit logs protected from destruction | ☐ | |
| 10.4 | Audit logs reviewed for anomalies | ☐ | |
| 10.5 | Audit log history retained | ☐ | |
| **11** | Test security regularly | | |
| 11.1 | Processes for security testing defined | ☐ | |
| 11.2 | Wireless access points identified and monitored | ☐ | |
| 11.3 | External and internal vulnerabilities managed | ☐ | |
| 11.4 | Intrusion detection/prevention used | ☐ | |
| 11.5 | Network intrusions detected and responded to | ☐ | |
| 11.6 | Payment page changes detected | ☐ | |
| **12** | Support security with organizational policies | | |
| 12.1 | Information security policy established | ☐ | |
| 12.2 | Acceptable use policies established | ☐ | |
| 12.3 | Risks formally identified and managed | ☐ | |
| 12.4 | PCI DSS compliance managed | ☐ | |
| 12.5 | Scope documented and validated | ☐ | |
| 12.6 | Security awareness education | ☐ | |
| 12.7 | Personnel screened | ☐ | |
| 12.8 | Third-party service provider risk managed | ☐ | |
| 12.9 | TPSPs acknowledge responsibility | ☐ | |
| 12.10 | Incident response plan implemented | ☐ | |

PCI_EOF
            ;;
        soc2)
            cat << 'SOC2_EOF'
### SOC 2 Trust Services Criteria

| Criteria | Description | Status | Evidence |
|----------|-------------|--------|----------|
| **CC1** | Control Environment | | |
| CC1.1 | COSO principle 1 - Integrity and ethical values | ☐ | |
| CC1.2 | COSO principle 2 - Board independence | ☐ | |
| CC1.3 | COSO principle 3 - Management structure | ☐ | |
| CC1.4 | COSO principle 4 - Commitment to competence | ☐ | |
| CC1.5 | COSO principle 5 - Accountability | ☐ | |
| **CC2** | Communication and Information | | |
| CC2.1 | Internal information quality | ☐ | |
| CC2.2 | Internal communication | ☐ | |
| CC2.3 | External communication | ☐ | |
| **CC3** | Risk Assessment | | |
| CC3.1 | Risk objectives specification | ☐ | |
| CC3.2 | Risk identification and analysis | ☐ | |
| CC3.3 | Fraud risk consideration | ☐ | |
| CC3.4 | Change identification and management | ☐ | |
| **CC4** | Monitoring Activities | | |
| CC4.1 | Ongoing and separate evaluations | ☐ | |
| CC4.2 | Deficiency communication | ☐ | |
| **CC5** | Control Activities | | |
| CC5.1 | Control activities selection | ☐ | |
| CC5.2 | Technology general controls | ☐ | |
| CC5.3 | Policies and procedures deployment | ☐ | |
| **CC6** | Logical and Physical Access | | |
| CC6.1 | Physical and logical access restricted | ☐ | |
| CC6.2 | Access credentials issued, modified, removed | ☐ | |
| CC6.3 | Access removal upon termination | ☐ | |
| CC6.4 | Access restriction and review | ☐ | |
| CC6.5 | Transmission protection | ☐ | |
| CC6.6 | Threat from outside system boundaries | ☐ | |
| CC6.7 | Information asset disposal | ☐ | |
| CC6.8 | Prevention/detection of unauthorized software | ☐ | |
| **CC7** | System Operations | | |
| CC7.1 | Infrastructure and software configuration | ☐ | |
| CC7.2 | Security event detection | ☐ | |
| CC7.3 | Security incident evaluation | ☐ | |
| CC7.4 | Security incident response | ☐ | |
| CC7.5 | Recovery from incidents | ☐ | |
| **CC8** | Change Management | | |
| CC8.1 | Infrastructure and software changes | ☐ | |
| **CC9** | Risk Mitigation | | |
| CC9.1 | Risk identification and mitigation | ☐ | |
| CC9.2 | Vendor risk management | ☐ | |

SOC2_EOF
            ;;
        *)
            cat << 'GENERAL_EOF'
### General Compliance Checklist

| Domain | Control | Status | Evidence |
|--------|---------|--------|----------|
| Access Control | MFA enabled | ☐ | |
| Access Control | RBAC implemented | ☐ | |
| Access Control | Access reviews performed | ☐ | |
| Data Protection | Encryption at rest | ☐ | |
| Data Protection | Encryption in transit | ☐ | |
| Logging | Audit logging enabled | ☐ | |
| Logging | Log retention (1 year) | ☐ | |
| Incident Response | IR plan documented | ☐ | |
| Incident Response | IR plan tested | ☐ | |
| Vulnerability Mgmt | Regular scanning | ☐ | |
| Vulnerability Mgmt | Patch management | ☐ | |

GENERAL_EOF
            ;;
    esac

    cat << 'EOF'

## Gap Summary

| Status | Count |
|--------|-------|
| ✅ Compliant | |
| ⚠️ Partial | |
| ❌ Non-compliant | |
| ⏸️ Not Started | |

## Priority Remediation Items

| Control | Gap | Remediation | Owner | Due Date |
|---------|-----|-------------|-------|----------|
| | | | | |

EOF
}

audit_prep() {
    local framework="" audit_type=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --framework) framework="$2"; shift 2 ;;
            --type-ii) audit_type="Type II"; shift ;;
            --type-i) audit_type="Type I"; shift ;;
            *) shift ;;
        esac
    done

    [[ -z "$framework" ]] && framework="general"
    [[ -z "$audit_type" ]] && audit_type="Type II"

    cat << EOF
═══════════════════════════════════════════════════════════════
AUDIT PREPARATION: ${framework^^} $audit_type
═══════════════════════════════════════════════════════════════

## Audit Timeline

| Milestone | Date | Status |
|-----------|------|--------|
| Audit kickoff | | ☐ |
| Evidence submission deadline | | ☐ |
| Fieldwork start | | ☐ |
| Fieldwork end | | ☐ |
| Draft report | | ☐ |
| Management response due | | ☐ |
| Final report | | ☐ |

## Pre-Audit Checklist

### 30 Days Before
- [ ] Confirm audit scope and timeline
- [ ] Identify control owners
- [ ] Begin evidence collection
- [ ] Schedule personnel interviews
- [ ] Review prior audit findings

### 14 Days Before
- [ ] Complete evidence collection
- [ ] Review evidence for completeness
- [ ] Prepare interview talking points
- [ ] Book meeting rooms/setup virtual spaces
- [ ] Send calendar invites

### 7 Days Before
- [ ] Final evidence review
- [ ] Brief control owners
- [ ] Test evidence access (portal, SharePoint)
- [ ] Confirm auditor logistics

## Evidence Collection

### Common Evidence Types

| Evidence Type | Description | Format |
|---------------|-------------|--------|
| Policies | Approved policy documents | PDF |
| Procedures | Operational procedures | PDF/Doc |
| Configurations | System configurations | Screenshot/Export |
| Access Lists | User access reports | CSV/PDF |
| Logs | Audit log samples | Log export |
| Tickets | Change/incident tickets | PDF/Screenshot |
| Reports | Scan reports, metrics | PDF |
| Attestations | Management sign-offs | PDF w/ signature |

### Evidence Naming Convention

\`\`\`
[Control ID]_[Evidence Type]_[Description]_[Date].[ext]

Examples:
CC6.1_Policy_Access_Control_Policy_2024-01.pdf
CC7.2_Config_SIEM_Alert_Rules_2024-01.pdf
CC8.1_Ticket_Change_Management_Sample_2024-01.pdf
\`\`\`

### Evidence Request List Template

| # | Control | Evidence Requested | Owner | Due | Status |
|---|---------|-------------------|-------|-----|--------|
| 1 | | | | | |
| 2 | | | | | |

## Interview Preparation

### Interview Tips
1. Stick to facts - don't speculate
2. Say "I don't know, let me find out" if unsure
3. Don't volunteer extra information
4. Refer to documentation when possible
5. Be professional and helpful

### Common Interview Topics

| Role | Typical Questions |
|------|-------------------|
| CISO | Risk management, strategy, governance |
| IT Director | Change management, operations |
| Security Engineer | Technical controls, configurations |
| HR | Background checks, onboarding/offboarding |
| Development | SDLC, code review, testing |

### Sample Q&A Prep

**Q:** How are access requests handled?
**A:** [Describe process, refer to policy, mention ticketing system]

**Q:** How do you detect security incidents?
**A:** [Describe monitoring tools, SIEM, alerting process]

## Issue Tracking

### Prior Audit Findings Status

| Finding ID | Description | Status | Remediation |
|------------|-------------|--------|-------------|
| | | Open/Closed | |

### Potential Issues Identified

| Issue | Risk | Mitigation Plan | Owner |
|-------|------|-----------------|-------|
| | | | |

## Communication Plan

| Update | Audience | Frequency |
|--------|----------|-----------|
| Status update | Audit committee | Weekly |
| Issue notification | CISO | As needed |
| Evidence requests | Control owners | As received |

EOF
}

generate_policy() {
    local policy_type=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) policy_type="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$policy_type" ]] && policy_type="information-security"

    cat << EOF
═══════════════════════════════════════════════════════════════
POLICY TEMPLATE: ${policy_type^^}
═══════════════════════════════════════════════════════════════

# ${policy_type//-/ } Policy

**Document ID:** POL-SEC-XXX
**Version:** 1.0
**Effective Date:** $(date +%Y-%m-%d)
**Last Review Date:** $(date +%Y-%m-%d)
**Next Review Date:** $(date -v+1y +%Y-%m-%d 2>/dev/null || date -d "+1 year" +%Y-%m-%d 2>/dev/null || echo "[DATE]")
**Owner:** [CISO/IT Director]
**Approver:** [Executive Sponsor]

---

## 1. Purpose

This policy establishes [brief statement of what the policy accomplishes and why it exists].

## 2. Scope

This policy applies to:
- All employees, contractors, and third parties
- All company information systems and data
- All locations where company business is conducted

### 2.1 Exclusions
[Any specific exclusions]

## 3. Policy Statement

### 3.1 [Topic 1]
[Policy requirements]

### 3.2 [Topic 2]
[Policy requirements]

### 3.3 [Topic 3]
[Policy requirements]

## 4. Roles and Responsibilities

| Role | Responsibilities |
|------|------------------|
| Executive Management | Approve policy, provide resources |
| Information Security | Develop, implement, monitor policy |
| IT Operations | Implement technical controls |
| All Employees | Comply with policy |
| Human Resources | Enforce policy, training |

## 5. Compliance

### 5.1 Enforcement
Violation of this policy may result in disciplinary action, up to and including termination of employment or contract.

### 5.2 Exceptions
Exceptions to this policy must be documented and approved by [approving authority] using the Exception Request Form.

### 5.3 Monitoring
Compliance with this policy will be monitored through [audits, automated monitoring, etc.].

## 6. Related Documents

- [Related Policy 1]
- [Related Procedure 1]
- [Related Standard 1]

## 7. Definitions

| Term | Definition |
|------|------------|
| | |

## 8. Revision History

| Version | Date | Author | Description |
|---------|------|--------|-------------|
| 1.0 | $(date +%Y-%m-%d) | | Initial release |

---

**Approval Signatures:**

| Role | Name | Signature | Date |
|------|------|-----------|------|
| Policy Owner | | | |
| Executive Sponsor | | | |

EOF
}

manage_risk_register() {
    local action="review"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --action) action="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
RISK REGISTER MANAGEMENT
Action: $action
═══════════════════════════════════════════════════════════════

## Risk Register Template

### Risk Entry

| Field | Value |
|-------|-------|
| Risk ID | RISK-XXXX |
| Title | |
| Description | |
| Category | Strategic/Operational/Financial/Compliance/Technical |
| Risk Owner | |
| Date Identified | $(date +%Y-%m-%d) |

### Risk Assessment

| Factor | Rating | Notes |
|--------|--------|-------|
| Likelihood | 1-5 | |
| Impact | 1-5 | |
| **Inherent Risk** | L×I | |

### Current Controls
| Control | Effectiveness |
|---------|---------------|
| | High/Medium/Low |

### Residual Risk

| Factor | Rating |
|--------|--------|
| Likelihood (after controls) | 1-5 |
| Impact (after controls) | 1-5 |
| **Residual Risk** | L×I |

### Treatment Plan

| Treatment | Owner | Due Date | Status |
|-----------|-------|----------|--------|
| | | | |

### Risk Response
- [ ] Accept
- [ ] Mitigate
- [ ] Transfer
- [ ] Avoid

---

## Risk Matrix

\`\`\`
Impact
  5 │  5   10   15   20   25
  4 │  4    8   12   16   20
  3 │  3    6    9   12   15
  2 │  2    4    6    8   10
  1 │  1    2    3    4    5
    └────────────────────────
        1    2    3    4    5
              Likelihood

Legend:
1-5:   Low (Green)
6-10:  Medium (Yellow)  
11-15: High (Orange)
16-25: Critical (Red)
\`\`\`

## Risk Categories

| Category | Description |
|----------|-------------|
| Strategic | Risks to business objectives |
| Operational | Day-to-day operational risks |
| Financial | Financial loss or fraud |
| Compliance | Regulatory/legal violations |
| Technical | Technology failures |
| Reputational | Brand/reputation damage |

## Risk Review Process

### Quarterly Review
- [ ] Review all risks for relevance
- [ ] Update likelihood/impact ratings
- [ ] Assess control effectiveness
- [ ] Update treatment plans
- [ ] Close remediated risks
- [ ] Add new identified risks

### Annual Risk Assessment
- [ ] Full risk identification workshop
- [ ] Business impact analysis
- [ ] Threat landscape review
- [ ] Update risk appetite statement

## Top Risks Summary

| Rank | Risk ID | Title | Residual Score | Trend |
|------|---------|-------|----------------|-------|
| 1 | | | | ↑/↓/→ |
| 2 | | | | |
| 3 | | | | |
| 4 | | | | |
| 5 | | | | |

EOF
}

assess_control() {
    local control_id="" action=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --id) control_id="$2"; shift 2 ;;
            --assess) action="assess"; shift ;;
            *) shift ;;
        esac
    done

    [[ -z "$control_id" ]] && control_id="AC-2"

    cat << EOF
═══════════════════════════════════════════════════════════════
CONTROL ASSESSMENT: $control_id
═══════════════════════════════════════════════════════════════

## Control Information

| Field | Value |
|-------|-------|
| Control ID | $control_id |
| Control Name | [Name] |
| Control Family | [Family] |
| Control Type | Preventive/Detective/Corrective |
| Control Owner | |
| Last Assessment | |

## Control Description

[Detailed description of what the control does]

## Assessment Criteria

### Design Effectiveness
Does the control address the risk it's intended to mitigate?

| Criterion | Rating | Notes |
|-----------|--------|-------|
| Addresses identified risk | Yes/No/Partial | |
| Aligned with policy | Yes/No/Partial | |
| Documented procedure exists | Yes/No/Partial | |
| Clear ownership | Yes/No/Partial | |

### Operating Effectiveness
Is the control working as designed?

| Test | Method | Result | Notes |
|------|--------|--------|-------|
| Test 1 | Inquiry/Observation/Inspection/Re-performance | Pass/Fail | |
| Test 2 | | | |

## Evidence Reviewed

| Evidence | Description | Date |
|----------|-------------|------|
| | | |

## Assessment Results

| Aspect | Rating |
|--------|--------|
| Design Effectiveness | Effective/Partially Effective/Ineffective |
| Operating Effectiveness | Effective/Partially Effective/Ineffective |
| **Overall Rating** | **[Rating]** |

## Findings

| Finding | Severity | Recommendation |
|---------|----------|----------------|
| | High/Medium/Low | |

## Improvement Actions

| Action | Owner | Due Date | Status |
|--------|-------|----------|--------|
| | | | |

## Sign-off

| Role | Name | Date |
|------|------|------|
| Assessor | | |
| Control Owner | | |

EOF
}

case "${1:-}" in
    compliance) shift; check_compliance "$@" ;;
    audit-prep) shift; audit_prep "$@" ;;
    policy) shift; generate_policy "$@" ;;
    risk-register) shift; manage_risk_register "$@" ;;
    control) shift; assess_control "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
