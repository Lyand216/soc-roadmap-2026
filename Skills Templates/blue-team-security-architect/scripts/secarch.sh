#!/bin/bash
# Security Architecture Toolkit
# Usage: secarch.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
Security Architecture Toolkit

Commands:
  review         Generate architecture review checklist
  control-map    Map controls to compliance frameworks
  reference      Generate reference architecture
  threat-model   Create threat model template
  requirements   Generate security requirements

Examples:
  secarch.sh review --type cloud-migration
  secarch.sh control-map --framework nist --requirement encryption
  secarch.sh reference --architecture zero-trust
  secarch.sh threat-model --system web-application
  secarch.sh requirements --project new-app
EOF
}

generate_review() {
    local review_type=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --type) review_type="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$review_type" ]] && review_type="general"

    cat << EOF
═══════════════════════════════════════════════════════════════
SECURITY ARCHITECTURE REVIEW CHECKLIST
Type: ${review_type}
Date: $(date +%Y-%m-%d)
═══════════════════════════════════════════════════════════════

## Project Information

| Field | Value |
|-------|-------|
| Project Name | |
| Project Owner | |
| Review Date | $(date +%Y-%m-%d) |
| Reviewer | |
| Architecture Version | |

## 1. Network Security

### Network Segmentation
- [ ] Production/Dev/Test networks separated
- [ ] DMZ properly configured
- [ ] Internal network segmented by function
- [ ] Micro-segmentation considered

### Network Access Controls
- [ ] Firewall rules documented
- [ ] Default deny policy in place
- [ ] North-South traffic filtered
- [ ] East-West traffic filtered
- [ ] Network ACLs reviewed

### Secure Connectivity
- [ ] VPN for remote access
- [ ] TLS 1.2+ for all connections
- [ ] Certificate management documented
- [ ] Mutual TLS where appropriate

## 2. Identity & Access Management

### Authentication
- [ ] MFA required for all users
- [ ] Service accounts documented
- [ ] API authentication secured (OAuth, API keys)
- [ ] Password policy enforced
- [ ] Session management secure

### Authorization
- [ ] Least privilege enforced
- [ ] Role-Based Access Control (RBAC)
- [ ] Access reviews scheduled
- [ ] Privileged access management
- [ ] Just-in-time access considered

### Identity Management
- [ ] Identity provider integration
- [ ] Single Sign-On (SSO)
- [ ] User lifecycle documented
- [ ] Directory services secured

## 3. Data Security

### Data Classification
- [ ] Data classified by sensitivity
- [ ] Data flow documented
- [ ] PII/PHI identified
- [ ] Data retention defined

### Encryption
- [ ] Encryption at rest
- [ ] Encryption in transit
- [ ] Key management solution
- [ ] Key rotation policy
- [ ] Certificate management

### Data Protection
- [ ] DLP controls considered
- [ ] Data masking for non-prod
- [ ] Backup encryption
- [ ] Secure data deletion

## 4. Application Security

### Secure Development
- [ ] Secure SDLC in place
- [ ] Code review requirements
- [ ] SAST/DAST scanning
- [ ] Dependency scanning
- [ ] Secret scanning

### Application Controls
- [ ] Input validation
- [ ] Output encoding
- [ ] Error handling
- [ ] Logging requirements
- [ ] Session security

### API Security
- [ ] API authentication
- [ ] Rate limiting
- [ ] Input validation
- [ ] API documentation
- [ ] API versioning

## 5. Infrastructure Security

### Compute Security
- [ ] Hardening standards applied
- [ ] Patching process defined
- [ ] Anti-malware deployed
- [ ] Host-based firewall
- [ ] Secure boot enabled

### Container Security
- [ ] Base images hardened
- [ ] Image scanning
- [ ] Runtime security
- [ ] Secrets management
- [ ] Network policies

### Cloud Security
- [ ] Cloud security posture management
- [ ] IAM roles least privilege
- [ ] Storage access controls
- [ ] Encryption enabled
- [ ] Logging enabled

## 6. Monitoring & Detection

### Logging
- [ ] Centralized logging
- [ ] Log retention policy
- [ ] Log integrity protection
- [ ] Required log sources identified

### Monitoring
- [ ] SIEM integration
- [ ] Alert rules defined
- [ ] Baseline established
- [ ] Anomaly detection

### Incident Response
- [ ] IR plan documented
- [ ] Escalation procedures
- [ ] Forensics capability
- [ ] Communication plan

## 7. Resilience

### Availability
- [ ] HA architecture
- [ ] Load balancing
- [ ] Auto-scaling
- [ ] Failover tested

### Disaster Recovery
- [ ] DR plan documented
- [ ] RTO/RPO defined
- [ ] Backup strategy
- [ ] Recovery tested

### Business Continuity
- [ ] BCP documented
- [ ] Dependencies identified
- [ ] Manual procedures

## Review Summary

### Findings

| ID | Finding | Severity | Recommendation |
|----|---------|----------|----------------|
| 1 | | Critical/High/Med/Low | |
| 2 | | | |

### Risk Acceptance Required

| Risk | Business Justification | Approver |
|------|------------------------|----------|
| | | |

### Sign-off

| Role | Name | Signature | Date |
|------|------|-----------|------|
| Security Architect | | | |
| Project Owner | | | |
| CISO (if required) | | | |

EOF
}

map_controls() {
    local framework="" requirement=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --framework) framework="$2"; shift 2 ;;
            --requirement) requirement="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$framework" ]] && framework="nist"

    cat << EOF
═══════════════════════════════════════════════════════════════
CONTROL MAPPING: ${framework^^}
Requirement: ${requirement:-all}
═══════════════════════════════════════════════════════════════

## Framework Cross-Reference

### Access Control

| Control | NIST CSF | NIST 800-53 | CIS | ISO 27001 | PCI DSS |
|---------|----------|-------------|-----|-----------|---------|
| MFA | PR.AC-1 | IA-2 | 6.3 | A.9.4.2 | 8.3 |
| RBAC | PR.AC-4 | AC-2 | 6.1 | A.9.2.3 | 7.1 |
| Least Privilege | PR.AC-4 | AC-6 | 6.1 | A.9.4.1 | 7.2 |
| Access Review | PR.AC-1 | AC-2 | 6.2 | A.9.2.5 | 7.1.1 |

### Data Protection

| Control | NIST CSF | NIST 800-53 | CIS | ISO 27001 | PCI DSS |
|---------|----------|-------------|-----|-----------|---------|
| Encryption at Rest | PR.DS-1 | SC-28 | 3.11 | A.10.1.1 | 3.4 |
| Encryption in Transit | PR.DS-2 | SC-8 | 3.10 | A.13.2.1 | 4.1 |
| Key Management | PR.DS-1 | SC-12 | 3.11 | A.10.1.2 | 3.5 |
| Data Classification | ID.AM-5 | RA-2 | 3.1 | A.8.2.1 | 9.6 |

### Network Security

| Control | NIST CSF | NIST 800-53 | CIS | ISO 27001 | PCI DSS |
|---------|----------|-------------|-----|-----------|---------|
| Firewall | PR.AC-5 | SC-7 | 12.1 | A.13.1.1 | 1.1 |
| Segmentation | PR.AC-5 | SC-7 | 12.3 | A.13.1.3 | 1.3 |
| IDS/IPS | DE.CM-1 | SI-4 | 12.6 | A.12.6.1 | 11.4 |

### Monitoring & Logging

| Control | NIST CSF | NIST 800-53 | CIS | ISO 27001 | PCI DSS |
|---------|----------|-------------|-----|-----------|---------|
| Audit Logging | DE.AE-3 | AU-2 | 8.2 | A.12.4.1 | 10.1 |
| Log Retention | DE.AE-3 | AU-11 | 8.4 | A.12.4.1 | 10.7 |
| SIEM | DE.AE-2 | SI-4 | 8.11 | A.12.4.1 | 10.6 |
| Alerting | DE.AE-5 | IR-4 | 8.11 | A.16.1.4 | 12.10 |

### Vulnerability Management

| Control | NIST CSF | NIST 800-53 | CIS | ISO 27001 | PCI DSS |
|---------|----------|-------------|-----|-----------|---------|
| Vulnerability Scanning | ID.RA-1 | RA-5 | 7.1 | A.12.6.1 | 11.2 |
| Patch Management | PR.IP-12 | SI-2 | 7.3 | A.12.6.1 | 6.1 |
| Pen Testing | ID.RA-1 | CA-8 | 18.1 | A.18.2.1 | 11.3 |

## NIST Cybersecurity Framework Functions

### Identify (ID)
- ID.AM - Asset Management
- ID.BE - Business Environment
- ID.GV - Governance
- ID.RA - Risk Assessment
- ID.RM - Risk Management Strategy
- ID.SC - Supply Chain Risk Management

### Protect (PR)
- PR.AC - Identity Management & Access Control
- PR.AT - Awareness & Training
- PR.DS - Data Security
- PR.IP - Information Protection
- PR.MA - Maintenance
- PR.PT - Protective Technology

### Detect (DE)
- DE.AE - Anomalies & Events
- DE.CM - Security Continuous Monitoring
- DE.DP - Detection Processes

### Respond (RS)
- RS.RP - Response Planning
- RS.CO - Communications
- RS.AN - Analysis
- RS.MI - Mitigation
- RS.IM - Improvements

### Recover (RC)
- RC.RP - Recovery Planning
- RC.IM - Improvements
- RC.CO - Communications

## Quick Reference: Common Requirements

### "We need encryption"
- At rest: NIST SC-28, ISO A.10.1.1, PCI 3.4
- In transit: NIST SC-8, ISO A.13.2.1, PCI 4.1
- Key mgmt: NIST SC-12, ISO A.10.1.2, PCI 3.5

### "We need access control"
- Authentication: NIST IA-2, ISO A.9.2.1, PCI 8.1
- Authorization: NIST AC-3, ISO A.9.4.1, PCI 7.1
- MFA: NIST IA-2(1), ISO A.9.4.2, PCI 8.3

### "We need logging"
- What to log: NIST AU-2, ISO A.12.4.1, PCI 10.1
- Retention: NIST AU-11, ISO A.12.4.1, PCI 10.7
- Protection: NIST AU-9, ISO A.12.4.2, PCI 10.5

EOF
}

generate_reference() {
    local architecture=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --architecture) architecture="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$architecture" ]] && architecture="zero-trust"

    cat << EOF
═══════════════════════════════════════════════════════════════
REFERENCE ARCHITECTURE: ${architecture^^}
═══════════════════════════════════════════════════════════════

## Zero Trust Architecture

### Core Principles

1. **Never Trust, Always Verify**
   - Authenticate and authorize every request
   - Regardless of network location
   - Continuous verification

2. **Assume Breach**
   - Design as if attackers are already inside
   - Minimize blast radius
   - Encrypt everything

3. **Verify Explicitly**
   - All available data points
   - User, device, location, service
   - Risk-based access decisions

### Architecture Components

\`\`\`
                    ┌─────────────────────────────────────┐
                    │          Identity Provider          │
                    │   (Azure AD, Okta, Ping Identity)   │
                    └──────────────┬──────────────────────┘
                                   │
                    ┌──────────────▼──────────────────────┐
                    │       Policy Decision Point          │
                    │        (PDP / Policy Engine)         │
                    └──────────────┬──────────────────────┘
                                   │
    ┌──────────────────────────────┼───────────────────────────────┐
    │                              │                               │
    ▼                              ▼                               ▼
┌───────────┐              ┌───────────────┐              ┌───────────┐
│   Users   │              │ Policy Enforce │              │  Devices  │
│           │───────────▶  │    Point       │  ◀──────────│           │
│ (People)  │              │   (PEP)        │              │(Managed)  │
└───────────┘              └───────┬───────┘              └───────────┘
                                   │
                    ┌──────────────▼──────────────────────┐
                    │          Micro-Segmented            │
                    │          Applications/Data          │
                    └─────────────────────────────────────┘
\`\`\`

### Implementation Layers

#### 1. Identity Layer
- Strong authentication (MFA)
- Single Sign-On
- Privileged Access Management
- Conditional Access Policies
- Identity Governance

\`\`\`yaml
# Example Conditional Access Policy
policy:
  name: "Require MFA for all users"
  conditions:
    users: all
    applications: all
    locations: any
  grant_controls:
    - require_mfa
    - require_compliant_device
\`\`\`

#### 2. Device Layer
- Device health attestation
- MDM/MAM enrollment
- Endpoint Detection & Response
- Device compliance policies

#### 3. Network Layer
- Micro-segmentation
- Software-Defined Perimeter
- Network Access Control
- Encrypted communications

\`\`\`
# Network Micro-segmentation Example
┌─────────────────────────────────────────┐
│              Production VPC              │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐ │
│  │ Web Tier│  │ App Tier│  │ DB Tier │ │
│  │ SG: web │  │ SG: app │  │ SG: db  │ │
│  └────┬────┘  └────┬────┘  └────┬────┘ │
│       │            │            │       │
│  Only 443 ──▶ Only 8080 ──▶ Only 5432 │
└─────────────────────────────────────────┘
\`\`\`

#### 4. Application Layer
- Application-level authentication
- API security gateways
- Workload identity
- Runtime protection

#### 5. Data Layer
- Data classification
- Encryption everywhere
- Data Loss Prevention
- Rights management

### Zero Trust Maturity Model

| Level | Identity | Devices | Networks | Apps | Data |
|-------|----------|---------|----------|------|------|
| Traditional | Passwords | Unmanaged | Perimeter | Monolithic | Unclassified |
| Initial | MFA some | Inventory | Segments | Some API GW | Classification |
| Advanced | MFA all | Compliance | Micro-seg | All API GW | DLP |
| Optimal | Continuous | Real-time | SDP | Workload ID | Dynamic |

### Implementation Roadmap

#### Phase 1 (0-6 months)
- [ ] Strong identity foundation (MFA everywhere)
- [ ] Device inventory and basic compliance
- [ ] Network segmentation planning
- [ ] Data classification

#### Phase 2 (6-12 months)
- [ ] Conditional access policies
- [ ] Device health attestation
- [ ] Initial micro-segmentation
- [ ] API gateway deployment

#### Phase 3 (12-18 months)
- [ ] Continuous verification
- [ ] Software-defined perimeter
- [ ] Full micro-segmentation
- [ ] Workload identity

#### Phase 4 (18-24 months)
- [ ] Risk-based access decisions
- [ ] Real-time device assessment
- [ ] Dynamic policy enforcement
- [ ] Full data protection

EOF
}

generate_threat_model() {
    local system=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --system) system="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$system" ]] && system="generic-system"

    cat << EOF
═══════════════════════════════════════════════════════════════
THREAT MODEL: $system
Date: $(date +%Y-%m-%d)
═══════════════════════════════════════════════════════════════

# Threat Model Document

## 1. System Overview

### 1.1 Description
[Describe the system being modeled]

### 1.2 Scope
- In scope: 
- Out of scope: 

### 1.3 Data Flow Diagram

\`\`\`
    ┌─────────┐         ┌─────────────┐         ┌──────────┐
    │  User   │◀───────▶│  Web App    │◀───────▶│ Database │
    │(Browser)│  HTTPS  │  (API)      │   SQL    │  (MySQL) │
    └─────────┘         └─────────────┘         └──────────┘
         │                    │                       │
         │                    │                       │
    ┌────▼────┐          ┌────▼────┐           ┌─────▼─────┐
    │  Trust  │          │  Trust  │           │   Trust   │
    │ Level 0 │          │ Level 2 │           │  Level 3  │
    └─────────┘          └─────────┘           └───────────┘
\`\`\`

### 1.4 Trust Boundaries
| Boundary | From | To | Data Crossing |
|----------|------|----|--------------| 
| TB-1 | Internet | DMZ | User requests |
| TB-2 | DMZ | Internal | API calls |
| TB-3 | App | Database | Queries |

## 2. Asset Identification

### 2.1 Data Assets
| Asset | Classification | Location | Owner |
|-------|----------------|----------|-------|
| User Credentials | Confidential | Database | |
| Session Tokens | Confidential | Memory | |
| User PII | Confidential | Database | |
| Business Data | Internal | Database | |

### 2.2 System Assets
| Asset | Criticality | Description |
|-------|-------------|-------------|
| Web Server | High | |
| Database | Critical | |
| API Gateway | High | |

## 3. Threat Identification (STRIDE)

### 3.1 Spoofing
| ID | Threat | Target | Likelihood | Impact |
|----|--------|--------|------------|--------|
| S1 | Credential stuffing | Authentication | High | High |
| S2 | Session hijacking | Session tokens | Medium | High |
| S3 | API key theft | API authentication | Medium | High |

### 3.2 Tampering
| ID | Threat | Target | Likelihood | Impact |
|----|--------|--------|------------|--------|
| T1 | SQL injection | Database queries | High | Critical |
| T2 | Parameter manipulation | API requests | High | High |
| T3 | Man-in-the-middle | Network traffic | Low | High |

### 3.3 Repudiation
| ID | Threat | Target | Likelihood | Impact |
|----|--------|--------|------------|--------|
| R1 | Missing audit logs | User actions | Medium | Medium |
| R2 | Log tampering | Log files | Low | High |

### 3.4 Information Disclosure
| ID | Threat | Target | Likelihood | Impact |
|----|--------|--------|------------|--------|
| I1 | Error messages leak | Stack traces | High | Medium |
| I2 | Insecure direct object ref | User data | Medium | High |
| I3 | API over-exposure | Sensitive fields | Medium | High |

### 3.5 Denial of Service
| ID | Threat | Target | Likelihood | Impact |
|----|--------|--------|------------|--------|
| D1 | Resource exhaustion | Web server | High | High |
| D2 | Database overload | Database | Medium | Critical |

### 3.6 Elevation of Privilege
| ID | Threat | Target | Likelihood | Impact |
|----|--------|--------|------------|--------|
| E1 | Privilege escalation | User roles | Medium | Critical |
| E2 | JWT manipulation | Authorization | Low | Critical |

## 4. Risk Assessment

| Threat ID | Risk Score | Priority |
|-----------|------------|----------|
| T1 (SQLi) | Critical | 1 |
| S1 (Cred stuffing) | High | 2 |
| E1 (Priv esc) | High | 3 |

## 5. Mitigations

| Threat ID | Mitigation | Control Type | Status |
|-----------|------------|--------------|--------|
| T1 | Parameterized queries | Preventive | |
| T1 | Input validation | Preventive | |
| S1 | MFA | Preventive | |
| S1 | Rate limiting | Detective | |
| S1 | Account lockout | Preventive | |
| E1 | RBAC enforcement | Preventive | |

## 6. Residual Risk

| Threat ID | Residual Risk | Acceptance |
|-----------|---------------|------------|
| | Low/Med/High | Yes/No |

## 7. Sign-off

| Role | Name | Date |
|------|------|------|
| Security Architect | | |
| Development Lead | | |
| Product Owner | | |

EOF
}

generate_requirements() {
    local project=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --project) project="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$project" ]] && project="new-project"

    cat << EOF
═══════════════════════════════════════════════════════════════
SECURITY REQUIREMENTS: $project
═══════════════════════════════════════════════════════════════

# Security Requirements Document

## Project: $project
**Version:** 1.0
**Date:** $(date +%Y-%m-%d)

---

## Authentication Requirements

| ID | Requirement | Priority | Verification |
|----|-------------|----------|--------------|
| AUTH-01 | System SHALL require MFA for all user accounts | Must | Test |
| AUTH-02 | System SHALL enforce password complexity (min 12 chars, upper, lower, number, special) | Must | Config review |
| AUTH-03 | System SHALL lock accounts after 5 failed attempts | Must | Test |
| AUTH-04 | System SHALL support SSO via SAML 2.0 or OIDC | Should | Test |
| AUTH-05 | Session timeout SHALL be 30 minutes of inactivity | Must | Test |
| AUTH-06 | Session tokens SHALL be invalidated on logout | Must | Test |

## Authorization Requirements

| ID | Requirement | Priority | Verification |
|----|-------------|----------|--------------|
| AUTHZ-01 | System SHALL implement Role-Based Access Control | Must | Design review |
| AUTHZ-02 | System SHALL enforce least privilege by default | Must | Config review |
| AUTHZ-03 | System SHALL log all authorization failures | Must | Log review |
| AUTHZ-04 | Administrative functions SHALL require elevated privileges | Must | Test |

## Data Protection Requirements

| ID | Requirement | Priority | Verification |
|----|-------------|----------|--------------|
| DATA-01 | All data at rest SHALL be encrypted (AES-256) | Must | Config review |
| DATA-02 | All data in transit SHALL use TLS 1.2+ | Must | Scan |
| DATA-03 | PII SHALL be encrypted with separate keys | Must | Design review |
| DATA-04 | Encryption keys SHALL be stored in HSM/KMS | Must | Config review |
| DATA-05 | Keys SHALL be rotated annually | Must | Process review |
| DATA-06 | Data backups SHALL be encrypted | Must | Config review |

## Input Validation Requirements

| ID | Requirement | Priority | Verification |
|----|-------------|----------|--------------|
| INPUT-01 | All user input SHALL be validated server-side | Must | Code review |
| INPUT-02 | System SHALL use parameterized queries | Must | Code review |
| INPUT-03 | File uploads SHALL validate type and size | Must | Test |
| INPUT-04 | System SHALL encode output to prevent XSS | Must | Scan |

## Logging Requirements

| ID | Requirement | Priority | Verification |
|----|-------------|----------|--------------|
| LOG-01 | System SHALL log all authentication events | Must | Log review |
| LOG-02 | System SHALL log all authorization failures | Must | Log review |
| LOG-03 | System SHALL log all administrative actions | Must | Log review |
| LOG-04 | Logs SHALL NOT contain sensitive data (passwords, tokens) | Must | Log review |
| LOG-05 | Logs SHALL be retained for 1 year | Must | Config review |
| LOG-06 | Logs SHALL be sent to SIEM in real-time | Must | Config review |

## Network Requirements

| ID | Requirement | Priority | Verification |
|----|-------------|----------|--------------|
| NET-01 | System SHALL be deployed in DMZ or private subnet | Must | Design review |
| NET-02 | Database SHALL NOT be directly accessible from internet | Must | Scan |
| NET-03 | All admin interfaces SHALL require VPN | Must | Test |
| NET-04 | System SHALL implement rate limiting | Must | Test |

## Secure Development Requirements

| ID | Requirement | Priority | Verification |
|----|-------------|----------|--------------|
| DEV-01 | Code SHALL undergo SAST scanning before release | Must | Pipeline |
| DEV-02 | Dependencies SHALL be scanned for vulnerabilities | Must | Pipeline |
| DEV-03 | Secrets SHALL NOT be stored in code | Must | Scan |
| DEV-04 | Third-party libraries SHALL be from trusted sources | Must | Process |

## Resilience Requirements

| ID | Requirement | Priority | Verification |
|----|-------------|----------|--------------|
| RES-01 | System SHALL have 99.9% uptime SLA | Should | Monitoring |
| RES-02 | System SHALL have automated failover | Should | Test |
| RES-03 | Backups SHALL be tested quarterly | Must | Process |
| RES-04 | RTO SHALL be < 4 hours | Must | Test |
| RES-05 | RPO SHALL be < 1 hour | Must | Design review |

## Compliance Requirements

| ID | Requirement | Priority | Source |
|----|-------------|----------|--------|
| COMP-01 | System SHALL comply with [STANDARD] | Must | Audit |
| COMP-02 | System SHALL support audit logging | Must | Audit |

---

## Acceptance Criteria

All "Must" requirements SHALL be implemented and verified before production deployment.

EOF
}

case "${1:-}" in
    review) shift; generate_review "$@" ;;
    control-map) shift; map_controls "$@" ;;
    reference) shift; generate_reference "$@" ;;
    threat-model) shift; generate_threat_model "$@" ;;
    requirements) shift; generate_requirements "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
