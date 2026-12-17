# Project 2: Local Phishing Email & BEC Forensics Lab

> **Legal & Ethical Notice:** Analyze only sanitized public phishing samples or synthetic `.eml` fixtures created inside your isolated local lab VM. Never open unknown attachments, enable Office macros, or click suspicious links on your host operating system.

---

## Project Overview

Master phishing detection, email header forensics, and Business Email Compromise (BEC) investigation inside a **100% free local home lab**. Using synthetic `.eml` test fixtures or public malware-traffic samples inside an isolated Linux/Windows analysis VM, you will parse authentication headers (`SPF`, `DKIM`, `DMARC`), defang and evaluate URLs safely, inspect macro-bearing documents statically with `olevba`, compile an IOC database, and write escalation-ready incident reports.

This project builds core investigation skills for **Phase 6 (Threat Intelligence & Incident Response)** of the [2027 Job-Ready Roadmap](../2027-Job-Ready-Roadmap.md).

---

## Learning Objectives

- Inspect raw `.eml` headers (`From`, `Return-Path`, `Reply-To`, `Received` hops, `SPF`/`DKIM`/`DMARC`) to detect spoofing and relay anomalies
- Extract, defang (`hxxps://`, `[.]`), and investigate URLs safely without visiting them directly
- Perform static inspection of suspicious attachments (`sha256sum`, `Get-FileHash`, `olevba` from `oletools`) inside an isolated analysis VM
- Differentiate technical phishing vs. social-engineering Business Email Compromise (BEC)
- Build structured IOC CSV databases and escalation-ready case reports mapped to MITRE ATT&CK

---

## Local Lab Environment & Free Tools ($0 / ₹0)

- **Isolated Analysis VM:** Ubuntu 22.04 (or isolated Windows lab VM) — works comfortably on **8 GB RAM+**
- **Sample Sources (Free):**
  - Self-authored synthetic `.eml` fixtures (RFC 5737 IPs `192.0.2.x` / `198.51.100.x` / `203.0.113.x`, safe `example[.]com` test domains)
  - Optional open-source sanitized samples from public repositories (e.g., Malware-Traffic-Analysis PCAP/email artifacts inside an offline VM)
- **Free Analysis Tools:**
  - **Email Headers:** Text editor / Python `email` module, MXToolbox Email Header Analyzer, Microsoft Message Header Analyzer
  - **Static Attachment Analysis:** `oletools` (`pip install oletools` → `olevba --decode --deobf`), `sha256sum` / `Get-FileHash`, `strings`
  - **Enrichment & Decoding:** CyberChef, `whois`, `urlscan.io`, VirusTotal, AbuseIPDB, URLhaus
- **Frameworks:** MITRE ATT&CK (`T1566`), Phishing Kill Chain

---

## Competency-Based Execution Plan

> *Progress by **demonstrated skill**, not a fixed calendar. Advance once you verify each investigation deliverable.*

### Milestone 1: Email Header & Authentication Mechanics
1. Review core email headers in a raw `.eml` file:
   - `From:` (display name & claimed sender) vs. `Return-Path:` (bounce address) vs. `Reply-To:`
   - `Received:` chain (read **bottom-to-top** from originating mail relay to recipient gateway)
   - `Authentication-Results:` (`SPF`, `DKIM`, `DMARC` pass/fail alignment)
   - `X-Originating-IP:` or originating `Received:` IP
2. Test a sample `.eml` header block in **MXToolbox Email Header Analyzer** or Python to trace relay hops and authentication failures.

---

### Milestone 2: Case #1 — Credential Harvesting Phishing Simulation

Create or load a synthetic credential-phishing `.eml` fixture in `02-Phishing-Analysis/samples/case1-cred-phish.eml` (using RFC 5737 test IPs and defanged test domains).

1. **Initial Review:** Record reported user concern (e.g., urgent password-expiry prompt impersonating Microsoft 365).
2. **Header Inspection:**
   ```markdown
   ## Header Analysis
   - **Display Name:** Microsoft Account Team
   - **From Address:** security@micr0soft-verify[.]example (typosquatted domain)
   - **Return-Path:** bounce@mailer-relay[.]example (mismatch)
   - **Originating Test IP:** 203.0.113.45
   - **SPF / DKIM / DMARC:** FAIL / None / FAIL
   ```
3. **Safe URL Inspection (Never Click Live Links):**
   - Extract links from HTML/plain-text MIME parts.
   - Defang immediately (`http://` → `hxxp://`, `.` → `[.]`).
   - Check domain registration age (`whois`), TLS/hosting patterns, and safe rendering on `urlscan.io` or VirusTotal (for real public/sanitized IOCs).
4. **Classification & Report:** Record verdict, IOC list, MITRE ATT&CK (`T1566.002` Spearphishing Link), and containment steps (gateway domain block, recipient mailbox sweep, credential reset & session revocation).

---

### Milestone 3: Case #2 — Static Macro & Attachment Analysis (Isolated VM)

> ⚠️ Never execute or enable macros on `.docm`/`.xlsm` files on your host machine. Perform static inspection inside an isolated Linux analysis VM.

1. **Hash & File Type Verification:**
   ```bash
   sha256sum suspicious_invoice.docm
   file suspicious_invoice.docm
   ```
2. **Safe Static Macro Extraction with `olevba`:**
   ```bash
   pip install oletools
   olevba --decode --deobf suspicious_invoice.docm
   olevba --code suspicious_invoice.docm > extracted_macro.txt
   ```
   Inspect for auto-execution triggers (`AutoOpen`, `Document_Open`, `Workbook_Open`), `Shell` / `CreateObject` / `PowerShell` calls, obfuscated `Chr()` / Base64 strings, and embedded downloader URLs.
3. **Indicator Enrichment & MITRE Mapping:** Check file hashes on VirusTotal / MalwareBazaar, map behaviors (`T1566.001` Spearphishing Attachment, `T1204.002` Malicious File, `T1059.005` Visual Basic), and document host/network indicators.

---

### Milestone 4: Case #3 — Business Email Compromise (BEC) & Campaign Correlation

Investigate a subtle BEC scenario where **no malware attachment or suspicious link** is present:
1. **Sender & Domain Checks:** Spot lookalike typosquatting (`ceo@c0mpany[.]example`), display-name spoofing, or compromised external vendor relays (where `SPF` may even pass if the attacker abused a real compromised account!).
2. **Social Engineering & Process Signals:** Flag urgency language (*"Urgent wire transfer / gift cards / payroll update today"*), requests bypassing normal approval workflows, and mismatched `Reply-To:` headers.
3. **Out-of-Band Verification Protocol:** Document the mandatory SOC recommendation to confirm financial/credential requests via a trusted out-of-band phone directory (never replying to the email thread).
4. **Multi-Email Campaign & IOC Database:** Group 3–5 related `.eml` fixtures sharing sender patterns, relays, or lure themes, compile `iocs.csv`, and build a visual timeline table:
   ```csv
   IOC_Type,Value,Context,Confidence
   Domain,micr0soft-verify[.]example,Spoofed credential lure sender domain,High
   URL,hxxps://secure-login-verify[.]example/auth,Credential harvesting landing page,High
   IP,203.0.113.45,Originating relay in synthetic header fixture,Medium
   Email,security@micr0soft-verify[.]example,Spoofed sender address,High
   ```

---

## Evidence to Capture

### Portfolio Artifacts Checklist
- [ ] **3 complete Phishing Case Reports** (credential harvesting, static attachment/macro triage, BEC social engineering)
- [ ] Raw + annotated header inspection snippets (`SPF`/`DKIM`/`DMARC` & `Received` chain)
- [ ] `olevba` static macro triage output or safe URL/hash enrichment screenshots (redacted)
- [ ] Consolidated `iocs.csv` with defanged indicators
- [ ] End-to-end attack timeline diagram or markdown table

### Sensitive Data Handling
**ALWAYS REDACT BEFORE PUBLISHING:**
- Never upload real employee emails, personal Gmail addresses, or live corporate headers.
- Defang every malicious or synthetic URL (`hxxps://`, `[.]`) so GitHub renders them non-clickable.

---

## Case Report Template

Create: `02-Phishing-Analysis/case-[name]-report.md`

```markdown
# Phishing Analysis Report: [Case Name]

## Case Metadata
- **Case ID:** PHISH-2027-001
- **Date Analyzed:** 2027-01-XX
- **Analyst:** [Your Name]
- **Classification:** True Positive (Credential Phishing / Malware / BEC)

---

## Executive Summary
Analyzed a reported credential-phishing email impersonating Microsoft 365 account security. Header inspection confirmed SPF/DKIM/DMARC failures and a lookalike domain registered shortly before delivery. Recommended blocking sender infrastructure, sweeping recipient mailboxes, and verifying no sign-ins occurred from the originating IP.

---

## Email Overview
- **Subject Line:** "Urgent: Verify Your Account Access"
- **Sender (Display):** Microsoft Security Team
- **Sender (Actual):** security@micr0soft-verify[.]example
- **Return-Path:** bounce@relay-node[.]example
- **Recipient:** [redacted]@example.com
- **Date/Time:** 2027-01-12 14:23 UTC
- **Attachments:** None

---

## Header & Authentication Analysis
- **SPF:** FAIL (originating IP unauthorized for claimed domain)
- **DKIM:** None
- **DMARC:** FAIL
- **Originating Relay IP:** 203.0.113.45 (test documentation IP)
- **Key Finding:** `From:` display name impersonates Microsoft while `Return-Path:` and `Received:` hops originate from unrelated infrastructure.

---

## Malicious Components & IOCs

| Indicator Type | Defanged Value | Purpose |
|---|---|---|
| Sender Email | `security@micr0soft-verify[.]example` | Typosquatted sender |
| Relay IP | `203.0.113.45` | Originating SMTP hop |
| URL | `hxxps://secure-login-verify[.]example/login` | Credential harvesting page |

---

## MITRE ATT&CK Mapping
- **T1566.002:** Phishing — Spearphishing Link
- **T1078:** Valid Accounts (targeted objective)
- **T1114:** Email Collection (follow-on risk if credentials compromised)

---

## Recommendations
1. **Immediate:** Block sender domain/URL at email gateway and web proxy; search mail logs for all recipients; purge matching messages; check Entra ID / IAM sign-in logs for any clicks.
2. **Long-Term:** Enforce DMARC `p=reject`, deploy link rewriting/time-of-click inspection, and enforce phishing-resistant MFA (FIDO2/passkeys).
```

---

## Resume Bullets

### Version 1: Technical Skills Focus
> **Phishing Email Forensics & Threat Intelligence Home Lab**  
> - Investigated credential harvesting, macro-enabled attachment, and Business Email Compromise (BEC) scenarios by parsing raw `.eml` headers (`SPF`, `DKIM`, `DMARC`, `Received` hops) in an isolated local lab  
> - Conducted safe static inspection of Office attachments using `oletools` (`olevba`) and cryptographic hashing (`sha256sum`), extracting obfuscated dropper URLs without endpoint detonation  
> - Compiled defanged IOC databases (`iocs.csv`) and mapped phishing attack chains to MITRE ATT&CK (`T1566.001`, `T1566.002`, `T1204.002`) with gateway and identity containment recommendations  

### Version 2: SOC Operations & Process Focus
> **Email Security Triage & BEC Investigation Project**  
> - Built repeatable investigation playbooks covering technical spoofing, compromised legitimate relays (SPF-passing phishing), and non-malware BEC financial fraud lures  
> - Differentiated malicious spoofing from misconfigured marketing relays by correlating `Return-Path` alignment, domain age, and business-process verification checks  

### Version 3: Incident Response Angle
> **Phishing-to-Account-Takeover Containment Study**  
> - Authored structured phishing incident reports detailing mailbox purge scope, proxy/gateway IOC blocking, and follow-on identity log pivoting recommendations  
> - Standardized IOC defanging (`hxxp://`, `[.]`) and evidence documentation workflows for clean SOC shift handovers  

---

## Interview Talking Points

### Question: "Walk me through how you analyze a suspicious phishing email."

**STAR Method Answer:**

**Situation:**  
"In my local phishing forensics lab, I investigated a reported Office 365 password-verification email claiming an employee's account would lock in 24 hours."

**Task:**  
"My job was to determine whether the message was legitimate or malicious, extract safe indicators without exposing my workstation, and document containment actions."

**Action:**  
"I started by reading the raw `.eml` headers bottom-to-top: `From:` used a Microsoft display name, but the sender domain had typosquatting (`0` instead of `o`), `Return-Path:` pointed to an unrelated relay, and `SPF`, `DKIM`, and `DMARC` all failed. Next, I extracted and defanged the body URL without clicking it, verified domain registration age via WHOIS, and inspected the landing page safely via `urlscan.io`. If an attachment were present, I would compute its SHA256 hash and extract macro text statically with `olevba` inside an isolated Linux VM rather than opening it."

**Result:**  
"I documented the IOCs in a structured CSV and incident report mapped to MITRE ATT&CK `T1566.002`, recommending immediate domain/URL blocking, a recipient mailbox sweep, and sign-in log checks for anyone who clicked."

---

### Question: "Can an email pass SPF and still be phishing? How do you tell?"

**Strong Answer:**  
"Yes — two common ways: first, an attacker can register a lookalike domain with valid SPF records of their own; second, an attacker can send phishing from a **compromised legitimate vendor account**, so SPF legitimately passes for that vendor's mail server. That is why I never rely on SPF alone — I also check domain alignment (`From` vs `Return-Path` vs DMARC), lookalike domains, destination URLs, and whether the request violates normal business processes (such as urgent wire changes or credential prompts)."

---

## Skills Developed Checklist

**Technical Skills:**
- [ ] Raw `.eml` header parsing (`From`, `Return-Path`, `Reply-To`, `Received`, `SPF`/`DKIM`/`DMARC`)
- [ ] Safe URL defanging, WHOIS domain-age verification, and sandbox inspection (`urlscan.io`)
- [ ] Static macro inspection (`oletools` / `olevba --decode --deobf`) & SHA256 hashing
- [ ] BEC & typosquatting detection without technical malware IOCs
- [ ] Structured IOC CSV compilation & MITRE ATT&CK mapping

**Operational Skills:**
- [ ] Safe malware/attachment handling discipline (never detonating on host OS)
- [ ] Distinguishing misconfigured marketing mail (false positive) from compromised/spoofed relays
- [ ] Clear technical and executive report writing

---

## Common Mistakes to Avoid

1. **Clicking links or enabling Office macros on your host:** Always inspect statically inside an isolated lab VM or sandbox.
2. **Trusting display names or `SPF: PASS` alone:** Always check the actual sending domain, alignment, and link destination.
3. **Reading `Received:` headers top-to-bottom:** Trace mail routing **bottom-to-top** (oldest relay to newest gateway).
4. **Forgetting to defang IOCs:** Always use `hxxp://` and `[.]` in reports and CSVs.
5. **Stopping at "it's phishing":** Always document scope steps (who else received it, did anyone click, sign-in logs checked).

---

## Next Steps

1. **Move to Project 3:** Open [`Project-3-Template.md`](Project-3-Template.md) for full-cycle local SIEM & EDR incident investigation (`SPL` + `KQL`).
2. **Connect to Email + Cloud Identity:** Pair these phishing triage skills with [`Project-12-Template.md`](Project-12-Template.md) to trace follow-on Microsoft Entra ID sign-in anomalies.
3. **Automate Enrichment:** Later in Phase 9, connect your IOC workflow to [`Project-7-Template.md`](Project-7-Template.md) or [`Project-18-Template.md`](Project-18-Template.md).

---

[⬅️ Back to Main Roadmap](../README.md) • [🎯 2027 Master Curriculum](../2027-Job-Ready-Roadmap.md) • [📄 MIT License](../LICENSE)
