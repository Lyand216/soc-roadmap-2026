#!/bin/bash
# Security Awareness Toolkit
# Usage: awareness.sh <command> [options]

set -e

show_help() {
    cat << 'EOF'
Security Awareness Toolkit

Commands:
  phishing    Generate phishing simulation campaign
  metrics     Track training and awareness metrics
  tips        Generate security tips content
  training    Create training module content
  analyze     Analyze phishing campaign results

Examples:
  awareness.sh phishing --template credential-harvest --target marketing
  awareness.sh metrics --period quarterly
  awareness.sh tips --topic passwords --format email
  awareness.sh training --module social-engineering
  awareness.sh analyze --campaign CAMP-2024-001
EOF
}

generate_phishing() {
    local template="" target=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --template) template="$2"; shift 2 ;;
            --target) target="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$template" ]] && template="credential-harvest"

    cat << EOF
═══════════════════════════════════════════════════════════════
PHISHING SIMULATION CAMPAIGN
Template: $template
Target: ${target:-all-employees}
═══════════════════════════════════════════════════════════════

## Campaign Plan

| Field | Value |
|-------|-------|
| Campaign ID | CAMP-$(date +%Y%m%d)-XXX |
| Template | $template |
| Target Group | ${target:-All Employees} |
| Target Count | [Number] |
| Launch Date | [Date] |
| Duration | 5 business days |
| Landing Page | [URL] |

## Pre-Campaign Checklist

- [ ] Campaign approved by management
- [ ] Legal/HR notified
- [ ] Landing page tested
- [ ] Tracking working
- [ ] Exclusion list updated (new hires, etc.)
- [ ] Support team briefed

## Email Templates

### Template 1: IT Password Reset (Credential Harvest)

**From:** IT Support <it-support@[company-domain-lookalike].com>
**Subject:** Action Required: Password Expiration Notice

---

Dear [First Name],

Your corporate password will expire in **24 hours**. To avoid disruption to your work, please reset your password immediately.

**[Reset Password Now]**

If you do not reset your password, you will be locked out of:
- Email
- VPN
- Internal applications

This is an automated message. Please do not reply.

IT Support Team
[Company Name]

---

### Template 2: HR Document (Attachment)

**From:** Human Resources <hr-notifications@[company-domain-lookalike].com>
**Subject:** Updated Employee Handbook - Signature Required

---

Dear [First Name],

Please review and acknowledge the updated Employee Handbook attached to this email.

**[Download Handbook.pdf]**

The deadline for acknowledgment is [Date]. Failure to acknowledge may affect your benefits.

Best regards,
Human Resources

---

### Template 3: Package Delivery (Link Click)

**From:** UPS Notifications <tracking@ups-delivery-notice.com>
**Subject:** UPS: Delivery Exception - Action Required

---

Your package could not be delivered.

**Tracking Number:** 1Z999AA10123456784

**Reason:** Address verification required

**[Verify Delivery Address]**

Schedule redelivery within 5 business days to avoid return to sender.

---

### Template 4: Microsoft/Office 365 (Credential Harvest)

**From:** Microsoft 365 <security@microsoft-365-alerts.com>
**Subject:** Unusual Sign-in Activity Detected

---

We detected an unusual sign-in to your Microsoft 365 account.

**Details:**
- Location: Moscow, Russia
- IP: 185.x.x.x
- Time: $(date +%Y-%m-%d) 03:42 AM

If this wasn't you, please secure your account immediately:

**[Review Activity]**

Microsoft Security Team

---

## Landing Page Content

### Credential Harvest Page (After submission)

\`\`\`html
<h1>🎣 This was a phishing simulation!</h1>

<p>This was an authorized security awareness test conducted by your Security Team.</p>

<h2>What happened?</h2>
<p>You clicked a link in a simulated phishing email and entered your credentials on this fake login page.</p>

<h2>Red flags you may have missed:</h2>
<ul>
    <li>Sender email was from an external domain</li>
    <li>Urgency language ("expires in 24 hours")</li>
    <li>Generic greeting ("Dear User")</li>
    <li>URL didn't match official company domain</li>
</ul>

<h2>What to do next:</h2>
<ol>
    <li><strong>Do NOT enter real credentials</strong> if you see something suspicious</li>
    <li><strong>Report suspicious emails</strong> using the Report Phishing button</li>
    <li>Complete the <a href="#">Security Awareness Training</a></li>
</ol>

<p>Questions? Contact security@company.com</p>
\`\`\`

## Success Metrics

| Metric | Target | Actual |
|--------|--------|--------|
| Click Rate | <15% | |
| Credential Submit Rate | <5% | |
| Report Rate | >30% | |
| Training Completion | >90% | |

## Post-Campaign Actions

### For Clickers
1. Assign remedial training
2. Send educational follow-up
3. Track completion

### For Reporters
1. Thank you email
2. Recognition (if program exists)

### All Employees
1. Send awareness tips about red flags
2. Share anonymized statistics

EOF
}

track_metrics() {
    local period="quarterly"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --period) period="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    cat << EOF
═══════════════════════════════════════════════════════════════
SECURITY AWARENESS METRICS
Period: ${period^}
═══════════════════════════════════════════════════════════════

## Training Metrics

### Completion Rates

| Training Module | Assigned | Completed | % Complete |
|-----------------|----------|-----------|------------|
| Annual Security Awareness | | | % |
| Phishing Awareness | | | % |
| Data Handling | | | % |
| Password Security | | | % |
| Social Engineering | | | % |
| **Total** | | | **%** |

### Completion by Department

| Department | Assigned | Completed | % Complete | Status |
|------------|----------|-----------|------------|--------|
| Engineering | | | | 🟢/🟡/🔴 |
| Sales | | | | |
| Marketing | | | | |
| Finance | | | | |
| HR | | | | |
| Executive | | | | |

## Phishing Simulation Metrics

### Campaign Summary

| Campaign | Date | Targets | Clicks | Click % | Submits | Submit % | Reports | Report % |
|----------|------|---------|--------|---------|---------|----------|---------|----------|
| CAMP-001 | | | | | | | | |
| CAMP-002 | | | | | | | | |
| **Average** | | | | **%** | | **%** | | **%** |

### Trend (12 months)

\`\`\`
Click Rate:
Jan ████████ 20%
Feb ███████  18%
Mar ██████   15%
Apr █████    12%
May ████     10%
Jun ███       8%
      ──────────────▶
       Improving ✓

Report Rate:
Jan ██        5%
Feb ████     10%
Mar ██████   15%
Apr ████████ 20%
May ██████████ 25%
Jun ████████████ 30%
      ──────────────▶
       Improving ✓
\`\`\`

### Repeat Offenders

| User | Clicks (12mo) | Training Assigned | Status |
|------|---------------|-------------------|--------|
| | | | |

## Incident Metrics (Awareness Related)

| Metric | This Period | Last Period | Change |
|--------|-------------|-------------|--------|
| Phishing emails reported | | | +/- |
| Real phishing caught by employees | | | |
| Social engineering attempts | | | |
| Policy violations | | | |

## Awareness Program KPIs

| KPI | Target | Actual | Status |
|-----|--------|--------|--------|
| Training completion | >95% | | 🟢/🟡/🔴 |
| Phishing click rate | <10% | | |
| Phishing report rate | >30% | | |
| Time to complete training | <30 days | | |
| Employee satisfaction | >4.0/5 | | |

## Recommendations

### Immediate Actions
1. 

### Program Improvements
1. 

## Next Period Goals

| Goal | Target | Owner |
|------|--------|-------|
| | | |

EOF
}

generate_tips() {
    local topic="" format="email"
    while [[ $# -gt 0 ]]; do
        case $1 in
            --topic) topic="$2"; shift 2 ;;
            --format) format="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$topic" ]] && topic="general"

    cat << EOF
═══════════════════════════════════════════════════════════════
SECURITY TIPS: ${topic^^}
Format: $format
═══════════════════════════════════════════════════════════════

EOF

    case "$topic" in
        passwords)
            cat << 'PASS_EOF'
## Password Security Tips

### Email Version

**Subject:** 🔐 Security Tip of the Week: Strong Passwords

---

Hi team,

This week's security tip is all about **passwords** - your first line of defense!

**DO:**
✅ Use a password manager (ask IT for recommendations)
✅ Create unique passwords for each account
✅ Use passphrases: "Coffee-Mountain-Bicycle-42!"
✅ Enable MFA wherever possible

**DON'T:**
❌ Reuse passwords across sites
❌ Use personal info (birthdays, pet names)
❌ Share passwords via email or chat
❌ Write passwords on sticky notes

**Quick Test:** Is your password in a breach?
Check at: https://haveibeenpwned.com/Passwords

Stay secure!
Security Team

---

### Poster Version

```
┌─────────────────────────────────────────┐
│                                         │
│   🔐 PASSWORD SECURITY 101 🔐           │
│                                         │
│   ✅ USE a password manager             │
│   ✅ MAKE each password unique          │
│   ✅ ENABLE two-factor authentication   │
│                                         │
│   ❌ DON'T reuse passwords              │
│   ❌ DON'T share passwords              │
│   ❌ DON'T use "password123"            │
│                                         │
│   Questions? security@company.com       │
│                                         │
└─────────────────────────────────────────┘
```

### Slack/Teams Version

🔐 **Password Pro Tip**

Did you know? The password "123456" appears in over 23 million breached accounts!

**Better approach:** Use a passphrase like "Purple-Elephant-Dancing-42!"

Long + random + unique = secure 💪

Use a password manager to remember them all!

PASS_EOF
            ;;
        phishing)
            cat << 'PHISH_EOF'
## Phishing Awareness Tips

### Email Version

**Subject:** 🎣 Don't Get Hooked: Spot Phishing Emails

---

Hi team,

Phishing attacks are the #1 way hackers get into organizations. Here's how to spot them:

**Red Flags to Watch For:**

🚩 **Urgency** - "Your account will be suspended in 24 hours!"
🚩 **Generic greetings** - "Dear Customer" instead of your name
🚩 **Suspicious sender** - Check the actual email address, not just the name
🚩 **Unexpected attachments** - Especially .exe, .zip, or Office docs with macros
🚩 **Hover before you click** - Does the link go where it claims?

**When in doubt:**

1. Don't click any links
2. Don't download attachments
3. Report it using the "Report Phishing" button
4. Contact the supposed sender through a known channel

**See something suspicious?** Report it! You could prevent a breach.

Security Team

---

### Quick Reference Card

```
┌───────────────────────────────────────────┐
│       🎣 PHISHING DETECTION GUIDE 🎣      │
├───────────────────────────────────────────┤
│                                           │
│  CHECK THE SENDER                         │
│  • Does email match the organization?     │
│  • Is the domain slightly misspelled?     │
│                                           │
│  LOOK FOR RED FLAGS                       │
│  • Urgency/threats                        │
│  • Generic greeting                       │
│  • Poor grammar/spelling                  │
│  • Unexpected attachment                  │
│                                           │
│  HOVER BEFORE YOU CLICK                   │
│  • Does URL match the text?               │
│  • Is it a legitimate domain?             │
│                                           │
│  WHEN IN DOUBT:                           │
│  📧 Report it • 📞 Verify by phone        │
│                                           │
└───────────────────────────────────────────┘
```

PHISH_EOF
            ;;
        *)
            cat << 'GENERAL_EOF'
## General Security Tips

### Weekly Tip Topics

1. **Week 1:** Password Security
2. **Week 2:** Phishing Awareness
3. **Week 3:** Physical Security
4. **Week 4:** Data Protection
5. **Week 5:** Mobile Security
6. **Week 6:** Social Engineering
7. **Week 7:** Safe Browsing
8. **Week 8:** Remote Work Security

### General Email Template

**Subject:** 🔒 Security Tip of the Week: [Topic]

---

Hi team,

This week's security tip: **[Topic]**

[2-3 key points with emoji bullets]

**Quick Action:** [One thing they can do right now]

**Learn More:** [Link to longer resource]

Stay secure!
Security Team

---

GENERAL_EOF
            ;;
    esac
}

create_training() {
    local module=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --module) module="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$module" ]] && module="security-basics"

    cat << EOF
═══════════════════════════════════════════════════════════════
TRAINING MODULE: ${module^^}
═══════════════════════════════════════════════════════════════

## Training Module Outline

### Module: ${module//-/ }

| Field | Value |
|-------|-------|
| Duration | 15-20 minutes |
| Format | Interactive / Video / Text |
| Quiz | Yes (80% pass) |
| Certificate | Yes |

---

## Learning Objectives

After completing this module, learners will be able to:

1. [Objective 1]
2. [Objective 2]
3. [Objective 3]

---

## Module Content

### Section 1: Introduction (2 min)

**Content:**
- Why this topic matters
- Real-world impact statistics
- What you'll learn

**Key Message:**
[One key takeaway]

---

### Section 2: Core Concepts (5 min)

**Content:**
[Main educational content]

**Interactive Element:**
- Scenario-based example
- "What would you do?" question

---

### Section 3: Practical Application (5 min)

**Content:**
- Step-by-step guidance
- Do's and Don'ts
- Common mistakes

**Interactive Element:**
- Click-through demonstration
- Practice exercise

---

### Section 4: Real-World Scenarios (3 min)

**Scenario 1:**
[Description of realistic scenario]

**Question:** What should [person] do?
- A) [Option - Wrong]
- B) [Option - Correct]
- C) [Option - Wrong]

**Feedback:** [Explanation of correct answer]

---

### Section 5: Summary & Resources (2 min)

**Key Takeaways:**
1. 
2. 
3. 

**Resources:**
- [Link to policy]
- [Link to report tool]
- [Contact for questions]

---

## Quiz Questions

### Question 1
[Question text]

- A) [Option]
- B) [Option]
- C) [Option]
- D) [Option]

**Correct Answer:** [Letter]
**Explanation:** [Why this is correct]

### Question 2
[Question text]

- A) [Option]
- B) [Option]
- C) [Option]
- D) [Option]

**Correct Answer:** [Letter]

---

## Training Effectiveness

### Pre/Post Assessment
- Pre-quiz to establish baseline
- Post-quiz to measure learning
- Compare scores for effectiveness

### Engagement Metrics
- Completion rate
- Time spent
- Quiz pass rate
- Feedback scores

EOF
}

analyze_campaign() {
    local campaign=""
    while [[ $# -gt 0 ]]; do
        case $1 in
            --campaign) campaign="$2"; shift 2 ;;
            *) shift ;;
        esac
    done

    [[ -z "$campaign" ]] && campaign="CAMP-XXXX"

    cat << EOF
═══════════════════════════════════════════════════════════════
PHISHING CAMPAIGN ANALYSIS: $campaign
═══════════════════════════════════════════════════════════════

## Campaign Results

| Metric | Count | Percentage |
|--------|-------|------------|
| Total Sent | | 100% |
| Delivered | | % |
| Opened | | % |
| Clicked Link | | % |
| Submitted Data | | % |
| Reported Phishing | | % |

## Timeline

\`\`\`
Hour 0-1:   ████████████████ Peak activity
Hour 1-2:   ████████████
Hour 2-4:   ████████
Hour 4-8:   ████
Hour 8-24:  ██
Hour 24+:   █
\`\`\`

## Results by Department

| Department | Sent | Clicked | Click % | Submitted | Submit % | Reported |
|------------|------|---------|---------|-----------|----------|----------|
| Engineering | | | | | | |
| Sales | | | | | | |
| Marketing | | | | | | |
| Finance | | | | | | |
| HR | | | | | | |
| Executive | | | | | | |

## Comparison to Previous Campaigns

| Campaign | Click Rate | Submit Rate | Report Rate |
|----------|------------|-------------|-------------|
| $campaign | % | % | % |
| Previous | % | % | % |
| Trend | ↑/↓ | ↑/↓ | ↑/↓ |

## Users Who Clicked

| Department | Count | % of Dept | Remediation |
|------------|-------|-----------|-------------|
| | | | Training assigned |

## Key Findings

### What Worked
- [Finding 1]
- [Finding 2]

### Areas for Improvement
- [Finding 1]
- [Finding 2]

## Recommendations

### Immediate Actions
1. Assign remedial training to clickers
2. Send awareness follow-up to all
3. 

### Program Improvements
1. 
2. 

## Follow-up Plan

| Action | Audience | Deadline | Owner |
|--------|----------|----------|-------|
| Remedial training | Clickers | +7 days | |
| Awareness email | All | +3 days | |
| Department briefing | High-risk dept | +14 days | |

EOF
}

case "${1:-}" in
    phishing) shift; generate_phishing "$@" ;;
    metrics) shift; track_metrics "$@" ;;
    tips) shift; generate_tips "$@" ;;
    training) shift; create_training "$@" ;;
    analyze) shift; analyze_campaign "$@" ;;
    -h|--help|help|"") show_help ;;
    *) echo "Unknown command: $1"; show_help; exit 1 ;;
esac
