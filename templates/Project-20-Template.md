# Project 20: Suricata IDS Installation & Wazuh Log Monitoring
**Platform:** Home Lab (VirtualBox / VMware · Ubuntu 22.04 + Wazuh + Kali) | **Duration:** 1–2 weeks (2–3 hours core setup) | **Difficulty:** Beginner–Intermediate

> **Legal & Ethical Notice:** Run attack simulations (`nmap`, scanner user-agents, etc.) strictly against your own authorized lab VMs. Scanning or attacking networks without explicit permission is illegal.

---

## Project Overview

Deploy **Suricata** (an open-source Network Intrusion Detection System — NIDS) on an Ubuntu 22.04 endpoint, update Emerging Threats (ET) Open detection rules cleanly with `suricata-update`, validate alerting deterministically, and stream structured `eve.json` telemetry (`alert`, `dns`, `tls`) into a **Wazuh SIEM Manager** with custom child detection rules (`100110`, `100111`).

This project maps directly to **Phase 4 (SIEM & Log Analysis)** and **Phase 5 (EDR & Network Security Monitoring)** of the [2027 Job-Ready Roadmap](../2027-Job-Ready-Roadmap.md).

---

## Learning Objectives

- Install and configure Suricata IDS from the official OISF PPA on Ubuntu 22.04
- Configure `HOME_NET`, `EXTERNAL_NET`, and `af-packet` capture interfaces accurately
- Manage and verify rulesets safely with `suricata-update` and `suricata -T` (without insecure permissions)
- Tune virtual NIC offloading (`ethtool -K ... gro off lro off`) to prevent packet inspection gaps
- Forward Suricata `eve.json` logs from a Wazuh agent (`<localfile>`) to a Wazuh Manager
- Author and validate custom Wazuh JSON child rules (`<if_sid>`) using `wazuh-analysisd -t` and `wazuh-logtest`
- Investigate NIDS alerts, DNS queries, and TLS SNI events in the Wazuh Dashboard

---

## Expected Outcome

By the end of this lab:
- Suricata runs persistently via `systemd` with current ET Open rules loaded
- Deterministic test traffic generates alerts in both `/var/log/suricata/fast.log` and `eve.json`
- The Wazuh agent tails `eve.json` and streams events to `WAZUH-MGR` (`192.168.56.20`)
- Custom Wazuh rules (`100110` for DNS, `100111` for TLS) pass `wazuh-logtest` and surface Suricata network telemetry in the Wazuh Dashboard

---

## Architecture

```text
 Host-only network: 192.168.56.0/24 (+ NAT Adapter 1 for updates)
 ┌────────────────────────────┐        ┌──────────────────────────┐
 │ SURI-ENDPOINT (Ubuntu)     │        │ WAZUH-MGR (Ubuntu)       │
 │ 192.168.56.11              │        │ 192.168.56.20            │
 │  ┌──────────┐ eve.json     │ 1514/  │  Manager + Indexer +     │
 │  │ Suricata │──►/var/log/  │ 1515   │  Dashboard               │
 │  └──────────┘  suricata/   │───────►│  Custom rules 100110/11  │
 │  Wazuh agent (reads JSON)  │  TCP   │  (child of parent SID)   │
 └────────────▲───────────────┘        └──────────────────────────┘
              │ attack / test traffic
        ┌─────┴──────┐
        │ KALI       │ 192.168.56.30
        └────────────┘
```

---

## Prerequisites & VM Setup

### 1. Hardware & VM Sizing

| VM | OS | vCPU | RAM | Disk | Static Host-Only IP | Notes |
|---|---|---:|---:|---:|---|---|
| `SURI-ENDPOINT` | Ubuntu 22.04 | 2 | 4 GB | 30 GB | `192.168.56.11/24` | Avoid < 2 GB RAM; ET ruleset loading requires memory |
| `WAZUH-MGR` | Ubuntu 22.04 | 4 | 8 GB | 50 GB | `192.168.56.20/24` | Pre-installed Wazuh all-in-one (verify sizing in Wazuh docs) |
| `KALI` | Kali Linux | 2 | 2–4 GB | 30 GB | `192.168.56.30/24` | Attacker simulation VM |

> **Host requirement:** 16 GB RAM recommended to run all three VMs concurrently.  
> **Wazuh prerequisite:** This lab assumes `WAZUH-MGR` is already installed. If not, follow the official Wazuh installation assistant at https://documentation.wazuh.com before starting Part B.

### 2. Network Configuration
- Configure each VM with **Adapter 1 = NAT** (internet access for APT/PPA/rules) and **Adapter 2 = Host-only (`192.168.56.0/24`)** (same pattern as [Project 19](Project-19-Template.md)).
- **VirtualBox Promiscuous Mode note:** Because `KALI` sends traffic directly to `SURI-ENDPOINT`, promiscuous mode is not strictly required here. If you want `SURI-ENDPOINT` to inspect traffic between other VMs on the host-only switch, set Host-only Adapter **Promiscuous Mode = Allow All**.

---

## Part A: Suricata IDS Installation & Configuration (`SURI-ENDPOINT`)

### Step A1 — Update System & Install Base Utilities
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y software-properties-common curl jq ethtool
```
- `software-properties-common` provides `add-apt-repository` for the OISF PPA.
- `jq` pretty-prints JSON events from `eve.json`.
- `ethtool` disables virtual NIC receive offloading (Step A7).

Verify: `jq --version`. *(If `apt` reports a dpkg lock, wait 1–2 minutes for background updates to finish and retry.)*

### Step A2 — Install Suricata from the Official OISF PPA
```bash
sudo add-apt-repository -y ppa:oisf/suricata-stable
sudo apt update
sudo apt install -y suricata
```

Verify installation:
```bash
suricata -V
systemctl status suricata --no-pager
```
> *Version note:* The PPA installs the latest stable Suricata release rather than legacy `6.0.x` packages. Using `suricata-update` (Step A5) ensures downloaded rules match your installed Suricata engine version.

### Step A3 — Identify the Lab Capture Interface
```bash
ip -br a
```
Example output:
```text
lo        UNKNOWN  127.0.0.1/8
enp0s3    UP       10.0.2.15/24          # NAT
enp0s8    UP       192.168.56.11/24      # Host-only (lab traffic)
```
Select your **host-only** interface name (e.g., `enp0s8`), because Kali attacks arrive over `192.168.56.0/24`, not the NAT interface. *(Your interface names may differ — use the exact name shown by `ip -br a`.)*

### Step A4 — Configure `suricata.yaml`
Back up the default config first:
```bash
sudo cp /etc/suricata/suricata.yaml /etc/suricata/suricata.yaml.bak
sudo nano /etc/suricata/suricata.yaml
```

Update these three areas:

1. **Address Groups (`vars:` → `address-groups:`):**
   ```yaml
   vars:
     address-groups:
       HOME_NET: "[192.168.56.11/32]"
       EXTERNAL_NET: "!$HOME_NET"
   ```
   | Setting | Recommended | When to Adjust |
   |---|---|---|
   | `HOME_NET` | `"[192.168.56.11/32]"` | Use `"[192.168.56.0/24]"` if protecting the entire lab subnet |
   | `EXTERNAL_NET` | `"!$HOME_NET"` | Most ET rules check `EXTERNAL_NET -> HOME_NET`. If both attacker and victim sit inside `HOME_NET` (e.g., `/24`), set `EXTERNAL_NET: "any"` (accepting higher noise) |

2. **Capture Interface (`af-packet:`):**
   ```yaml
   af-packet:
     - interface: enp0s8
   ```
   Replace `enp0s8` with your host-only interface from Step A3.

3. **Rule Path (keep defaults):**
   Keep `default-rule-path: /var/lib/suricata/rules` and `rule-files: - suricata.rules` (matches `suricata-update` output).

Verify changes (spaces only — never tabs in YAML):
```bash
grep -n -E 'HOME_NET:|EXTERNAL_NET:|default-rule-path|^  - interface' /etc/suricata/suricata.yaml | head -20
```

### Step A5 — Download ET Open Rules with `suricata-update`
```bash
sudo suricata-update
```

| Rule Management Method | Pros | Cons | Verdict |
|---|---|---|---|
| **`suricata-update`** | Version-matched ET Open rules, single command, clean permissions (`644`) | Requires internet | ✅ **Recommended** |
| Manual tarball download | Offline flexibility | Risk of version mismatch & manual permission mistakes (never `chmod 777` rules) | ⚠️ Offline labs only |
| ET Pro | Expanded commercial coverage | Paid subscription | Production option |

Verify rule output:
```bash
ls -l /var/lib/suricata/rules/suricata.rules
grep -c '^alert' /var/lib/suricata/rules/suricata.rules
```
You should see thousands of active `alert` rules and root-owned `644` permissions (never world-writable `777`).

### Step A6 — Validate Configuration Before Starting
```bash
sudo suricata -T -c /etc/suricata/suricata.yaml -v
```
Expected final message: `Configuration provided was successfully loaded. Exiting.`

| Test Error | Fix |
|---|---|
| YAML parse error with line number | Open `sudo nano +<line> /etc/suricata/suricata.yaml` and fix spaces/quotes |
| Unknown rule keyword error | Re-run `sudo suricata-update` and ensure no stale third-party rules are mixed in |

### Step A7 — Disable Virtual NIC Offloading
```bash
sudo ethtool -K enp0s8 gro off lro off
ethtool -k enp0s8 | grep -E 'generic-receive-offload|large-receive-offload'
```
**Why:** Hypervisor NICs enable GRO/LRO to coalesce packets, which distorts packet sizes (`dsize`) and TCP payload tracking for IDS signatures. *(Note: `ethtool` changes reset after reboot unless made persistent via systemd/netplan; re-run after rebooting the lab VM. Ignore if the virtual NIC reports `Cannot change` for LRO.)*

### Step A8 — Enable & Start Suricata
```bash
sudo systemctl enable --now suricata
sudo systemctl restart suricata
sudo systemctl status suricata --no-pager
sudo tail -n 30 /var/log/suricata/suricata.log
ls -l /var/log/suricata/
```
Wait 30–60 seconds if rules are still loading. Confirm `active (running)`, `Engine started.` in `suricata.log`, and presence of `suricata.log`, `eve.json`, `fast.log`, and `stats.log`.

### Step A9 — Deterministic Detection Test
Run on `SURI-ENDPOINT`:
```bash
curl -s http://testmynids.org/uid/index.html
sudo grep -i "ATTACK_RESPONSE" /var/log/suricata/fast.log | tail -n 3
sudo tail -n 20 /var/log/suricata/eve.json | jq 'select(.event_type=="alert") | {timestamp, src_ip, dest_ip, sig: .alert.signature}'
```
`testmynids.org` returns a benign `uid=0(root)...` response designed for NIDS testing, triggering the ET Open rule **`GPL ATTACK_RESPONSE id check returned root`**.

> **Interface caveat for Step A9:** Because `curl` to `testmynids.org` exits via the NAT adapter (`enp0s3`), `af-packet` must include `enp0s3` during this verification step (or test via Kali on `enp0s8` in Step B7). To monitor both interfaces simultaneously, assign unique `cluster-id` values in `suricata.yaml` per Suricata documentation and restart `suricata`. For clean production/lab separation after testing, keep monitoring focused on your target interface (`enp0s8`).

---

## Part B: Streaming Suricata Logs to Wazuh SIEM

### Step B0 — Verify Wazuh Manager Readiness (`WAZUH-MGR`)
On `WAZUH-MGR` (`192.168.56.20`):
```bash
sudo systemctl status wazuh-manager --no-pager
sudo ss -tulnp | grep -E ':1514|:1515'
```
Confirm `active (running)` and ports `1515` (enrollment) and `1514` (agent events) listening. If `ufw` is active:
```bash
sudo ufw allow from 192.168.56.0/24 to any port 1514,1515 proto tcp
```
Dashboard URL: `https://192.168.56.20`.

### Step B1 — Install Wazuh Agent (`SURI-ENDPOINT`)
```bash
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt update
sudo WAZUH_MANAGER="192.168.56.20" apt install -y wazuh-agent
sudo systemctl enable --now wazuh-agent
```
> **Version rule:** Per Wazuh compatibility policy, the agent version must **not be newer** than the Wazuh Manager version. If needed, check available versions with `apt-cache policy wazuh-agent` and pin with `sudo apt install wazuh-agent=<manager-version>`.

Verify on `WAZUH-MGR`:
```bash
sudo /var/ossec/bin/agent_control -l
```
`SURI-ENDPOINT` should appear as `Active`. *(If `Never connected`, run `nc -zv 192.168.56.20 1514` and `1515` from `SURI-ENDPOINT`.)*

### Step B2 — Confirm `eve.json` Output Types (`SURI-ENDPOINT`)
Inspect `/etc/suricata/suricata.yaml`:
```bash
grep -n -A30 '^  - eve-log:' /etc/suricata/suricata.yaml | head -50
```
Confirm `enabled: yes`, `filename: eve.json`, and `types:` includes `alert`, `dns`, and `tls` (do not delete existing default types like `http`/`anomaly`/`files` if present; note `flow` and `stats` add higher log volume).

Generate and verify DNS/TLS events (`sudo apt install -y dnsutils` if `dig` is missing):
```bash
dig example.com +short || nslookup example.com
curl -sI https://example.com | head -n1
sudo tail -n 3 /var/log/suricata/eve.json | jq -c '{event_type, src_ip, dest_ip}'
sudo grep -c '"event_type":"dns"' /var/log/suricata/eve.json
sudo grep -c '"event_type":"tls"' /var/log/suricata/eve.json
```

### Step B3 — Configure Wazuh Agent to Read `eve.json` (`SURI-ENDPOINT`)
Back up `/var/ossec/etc/ossec.conf` and edit:
```bash
sudo cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak
sudo nano /var/ossec/etc/ossec.conf
```
Insert **just before the closing `</ossec_config>` tag**:
```xml
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
```

Restart and verify in `ossec.log` (using `grep ... | tail` so earlier startup lines are not missed):
```bash
sudo systemctl restart wazuh-agent
sudo systemctl status wazuh-agent --no-pager
sudo grep -i 'eve.json' /var/ossec/logs/ossec.log | tail -n 5
```

### Step B4 — Check Event Arrival on `WAZUH-MGR`
On `WAZUH-MGR`:
```bash
sudo tail -f /var/ossec/logs/alerts/alerts.json | grep -i suricata
```
Built-in Wazuh rules alert on `event_type: alert` (Rule `86601` under parent `86600`), while raw DNS/TLS logs may not generate alerts without custom child rules. *(For temporary debugging, enable `<logall_json>yes</logall_json>` in manager `ossec.conf`, inspect `/var/ossec/logs/archives/archives.json`, then disable it promptly to save disk.)*

### Step B5 — Author & Validate Custom Wazuh Rules (`WAZUH-MGR`)

#### B5.1 Find Built-in Suricata Parent Rule SID
```bash
sudo grep -rl -i suricata /var/ossec/ruleset/rules/
sudo grep -n '<rule id=' $(sudo grep -rl -i suricata /var/ossec/ruleset/rules/ | head -n1)
```
In standard Wazuh 4.x (`0475-suricata_rules.xml`), the base JSON Suricata parent rule is `86600` (with `86601` for alerts) — always confirm the exact parent SID from your manager's ruleset file above before editing.

#### B5.2 Add Non-Conflicting Child Rules (`100110`, `100111`)
Back up and edit `/var/ossec/etc/rules/local_rules.xml` (**append** after existing `<group>` blocks; do not overwrite):
```bash
sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak
sudo nano /var/ossec/etc/rules/local_rules.xml
```
Replace `PARENT_SID` with the confirmed SID (e.g., `86600`):
```xml
<group name="suricata,local,">

  <rule id="100110" level="3">
    <if_sid>PARENT_SID</if_sid>
    <field name="event_type">^dns$</field>
    <description>Suricata: DNS event - $(dns.rrname)</description>
    <group>suricata,dns,network,</group>
  </rule>

  <rule id="100111" level="3">
    <if_sid>PARENT_SID</if_sid>
    <field name="event_type">^tls$</field>
    <description>Suricata: TLS event - $(tls.sni)</description>
    <group>suricata,tls,network,</group>
  </rule>

</group>
```
**Why these choices:**
- **Single `<if_sid>` parent:** Avoids invalid comma-separated `<if_group>` lists.
- **IDs `100110` / `100111`:** Avoids rule ID collisions with `100101` in separate SOAR workflows.
- **Severity Level `3`:** Every normal DNS lookup or TLS handshake fires these informational rules; setting high severity (`7+`) would flood the SOC queue. Reserve higher severities for specific anomaly rules (e.g., DGA/long DNS domains, malicious JA3/SNI).

#### B5.3 Validate Syntax & Rule Logic
```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager --no-pager
```

Test rule matching interactively using `wazuh-logtest`:
```bash
sudo /var/ossec/bin/wazuh-logtest
```
Paste this single-line JSON event at the prompt:
```json
{"timestamp":"2026-12-15T10:00:00.000000+0000","flow_id":1,"event_type":"dns","src_ip":"192.168.56.11","src_port":41234,"dest_ip":"192.168.56.1","dest_port":53,"proto":"UDP","dns":{"type":"query","id":1,"rrname":"example.com","rrtype":"A","tx_id":0}}
```
**Expected output:** Phase 3 matches rule **`100110`** (level `3`). Press `Ctrl+C` to exit.

### Step B6 — Query Events in the Wazuh Dashboard
Open `https://192.168.56.20` → **Threat Hunting / Security events** → select `SURI-ENDPOINT`, and filter:
```text
rule.groups: suricata
rule.id: 100110
rule.id: 100111
data.event_type: alert
```
Key fields to inspect: `data.src_ip`, `data.dest_ip`, `data.dns.rrname`, `data.tls.sni`, and `data.alert.signature`.

### Step B7 — Attack Simulation from `KALI` (Authorized Lab Only)
On `KALI` (`192.168.56.30`):
```bash
nmap -sS -sV -T4 192.168.56.11
curl -s http://192.168.56.11/ -o /dev/null
```
Inspect `SURI-ENDPOINT` logs (`sudo tail -n 20 /var/log/suricata/fast.log`) and filter `rule.groups: suricata` in the Wazuh Dashboard.

> *Honest note:* Whether a basic `nmap` scan triggers an ET Open alert depends on your ruleset version and scan options. Keep Step A9 (`testmynids.org`) as your deterministic pipeline test, or optionally install `apache2` on `SURI-ENDPOINT` and send a scanner user-agent from Kali (`curl -A "sqlmap/1.5" http://192.168.56.11/`) to test HTTP scanner signatures.

---

## Master Troubleshooting Pipeline

Follow the telemetry flow from left to right if events do not appear in Wazuh:

| # | Pipeline Stage | Verification Command | If Failing |
|---:|---|---|---|
| 1 | Suricata daemon | `systemctl is-active suricata` | Check `journalctl -u suricata` / Step A8 |
| 2 | Capture NIC | `grep -A2 '^af-packet' /etc/suricata/suricata.yaml` | Match host-only interface (`ip -br a`) |
| 3 | `eve.json` output | `sudo tail -n 3 /var/log/suricata/eve.json` | Verify `eve-log` enabled & traffic interface |
| 4 | Wazuh agent link | Manager: `sudo /var/ossec/bin/agent_control -l` | Check ports `1514`/`1515` & manager IP |
| 5 | Agent log reader | `sudo grep eve.json /var/ossec/logs/ossec.log` | Fix `<localfile>` block before `</ossec_config>` |
| 6 | Manager ingestion | Temporary `<logall_json>yes</logall_json>` → `archives.json` | Verify network path & firewall |
| 7 | Rule evaluation | `sudo /var/ossec/bin/wazuh-logtest` | Verify `PARENT_SID` & XML syntax (`analysisd -t`) |
| 8 | Dashboard view | Time picker = `Last 15 minutes` | Check `rule.groups: suricata` & exact `data.*` fields |

---

## Security Best Practices & Verification

### Hardening Rules
- Keep `.bak` config copies inside `/etc/` protected — never commit or serve them externally.
- Never apply `chmod 777` to `/var/lib/suricata/rules/` or `/etc/suricata/rules/` (keep root-owned `644`).
- Schedule regular `sudo suricata-update && sudo systemctl restart suricata` updates after validating with `suricata -T`.
- Remember **IDS ≠ IPS**: this lab runs Suricata in passive detection mode (`alert`), avoiding accidental outages from false-positive inline drops.
- Restrict Wazuh Manager ports `1514`/`1515` to the isolated lab subnet (`192.168.56.0/24`).

### Verification Checklist
- [ ] `suricata -V` prints installed Suricata version
- [ ] `ip -br a` confirms Suricata listens on the host-only interface
- [ ] `suricata.yaml` sets `HOME_NET` / `EXTERNAL_NET` and `af-packet` interface accurately
- [ ] `sudo suricata-update` succeeds and `/var/lib/suricata/rules/suricata.rules` exists
- [ ] `sudo suricata -T -c /etc/suricata/suricata.yaml -v` completes cleanly
- [ ] `systemctl status suricata` shows `active (running)`
- [ ] Step A9 (`testmynids.org`) triggers an alert in `fast.log` and `eve.json`
- [ ] `eve.json` logs `dns` and `tls` event types
- [ ] Wazuh Manager `agent_control -l` shows `SURI-ENDPOINT` as `Active`
- [ ] Agent `ossec.log` references `eve.json`
- [ ] `wazuh-analysisd -t` passes and `wazuh-logtest` matches rule `100110`
- [ ] Wazuh Dashboard displays `rule.groups: suricata` events

### End-to-End Resilience Tests
1. **Reboot test:** Reboot `SURI-ENDPOINT` and verify both `suricata` and `wazuh-agent` start automatically (re-apply `ethtool -K ... gro off lro off`).
2. **Alert pipeline test:** Re-run Step A9 (`testmynids.org`) and confirm the alert reaches `fast.log` and the Wazuh Dashboard.
3. **Negative pipeline test:** Stop `wazuh-agent` (`sudo systemctl stop wazuh-agent`), generate `dig` / `curl` traffic, verify `eve.json` records it locally while the Dashboard pauses, then restart `wazuh-agent` and observe recovery.

---

## Evidence to Capture (Redacted for GitHub Portfolio)

- [ ] Architecture diagram & `suricata -T` validation screenshot
- [ ] `suricata-update` rule count & `ethtool -k` offload verification
- [ ] `fast.log` + `jq` parsed `eve.json` alert from Step A9 (`testmynids.org`)
- [ ] `localfile` config snippet & `ossec.log` confirmation
- [ ] `wazuh-analysisd -t` clean check + `wazuh-logtest` Phase 3 match for rule `100110`
- [ ] Wazuh Dashboard screenshot filtered by `rule.groups: suricata` showing DNS (`100110`), TLS (`100111`), and NIDS alerts

> ⚠️ Redact any real external IPs, hostnames, or agent keys before publishing screenshots to GitHub.

---

## Resume Bullets

### Version 1: Network IDS & SIEM Integration
> **Suricata IDS & Wazuh SIEM Log Monitoring Pipeline**  
> - Deployed Suricata NIDS on Ubuntu 22.04 with version-matched Emerging Threats Open rules (`suricata-update`), virtual NIC offload tuning (`ethtool`), and validated YAML configurations (`suricata -T`)  
> - Integrated Suricata `eve.json` telemetry (`alert`, `dns`, `tls`) into Wazuh SIEM via `wazuh-agent` JSON log forwarding and verified end-to-end delivery through positive and negative pipeline tests  
> - Authored noise-controlled custom Wazuh child rules (`100110`, `100111`) referencing the built-in Suricata parent rule (`86600`), validating matching behavior with `wazuh-analysisd -t` and `wazuh-logtest`  

### Version 2: Detection Engineering & Alert Hygiene
> **Network Intrusion Detection & Custom SIEM Rule Engineering**  
> - Engineered segmented `HOME_NET` / `EXTERNAL_NET` policies and multi-protocol `eve.json` logging to capture DNS queries, TLS SNI metadata, and signature alerts across an isolated lab subnet  
> - Prevented SOC alert fatigue and rule ID collisions by tuning informational DNS/TLS telemetry to Level 3 (`100110`/`100111`) and validating signatures with deterministic (`testmynids.org`) and Kali simulation tests  

### Version 3: SOC Operations Impact
> **Enterprise NIDS Telemetry & Pipeline Hardening**  
> - Hardened IDS deployment by replacing insecure manual rule permissions with root-owned `suricata-update` rulesets and restricting Wazuh Manager ports (`1514`/`1515`) to authorized lab subnets  
> - Documented an 8-stage telemetry troubleshooting runbook covering packet capture, `eve.json` serialization, agent ingestion, `wazuh-logtest` decoding, and Dashboard DQL queries  

---

## Interview Talking Points

### Question: "How did you verify that your Suricata-to-Wazuh pipeline actually detects traffic and doesn't just look running?"

**STAR Method Answer:**

**Situation:**  
"When setting up Suricata and Wazuh in a lab, services can show `active (running)` even when Suricata is sniffing the wrong interface, virtual NIC offloading breaks signature matching, or Wazuh rules drop JSON logs silently."

**Task:**  
"I needed end-to-end deterministic proof from packet capture through custom Wazuh Dashboard alerting."

**Action:**  
"First, I verified the host-only capture interface with `ip -br a`, disabled GRO/LRO offloading with `ethtool -K`, ran `suricata -T` to validate rules from `suricata-update`, and triggered a deterministic signature using `testmynids.org` to confirm both `fast.log` and `eve.json` recorded `ATTACK_RESPONSE`. Next, I configured `<localfile>` JSON ingestion on the Wazuh agent, checked my manager's built-in Suricata parent rule SID (`86600`), added custom level-3 child rules `100110` (DNS) and `100111` (TLS), validated syntax with `wazuh-analysisd -t`, and tested a real JSON payload inside `wazuh-logtest` before confirming events in the Dashboard."

**Result:**  
"Every stage of the pipeline was independently verified — including a negative test stopping `wazuh-agent` to prove buffering and recovery — giving clean DNS, TLS, and NIDS alert visibility in Wazuh without alert flooding."

---

### Question: "Why set custom Suricata DNS and TLS rules to Level 3 instead of Level 7?"

**Strong Answer:**  
"A rule matching every `event_type: dns` or `event_type: tls` event logs routine lookups and TLS handshakes — not necessarily anomalies. Assigning Level 7 causes massive alert fatigue in a SOC queue. Keeping baseline visibility rules at Level 3 preserves searchable telemetry (`dns.rrname`, `tls.sni`) for threat hunting and correlation, while higher-severity alerts (Level 7+) should target specific anomalies like suspicious TLDs, DNS tunneling patterns, or known malicious SNIs."

---

## Skills Developed Checklist

**Technical Skills:**
- [ ] Suricata installation (`oisf/suricata-stable`), `suricata.yaml` tuning, and `suricata-update`
- [ ] NIC offload tuning (`ethtool -K ... gro off lro off`) and `suricata -T` validation
- [ ] `jq` inspection of `eve.json` (`alert`, `dns`, `tls`)
- [ ] Wazuh agent installation (`WAZUH_MANAGER`) and `<localfile>` JSON ingestion
- [ ] Custom Wazuh XML rule authoring (`<if_sid>`, `<field>`, `local_rules.xml`)
- [ ] `wazuh-analysisd -t` and interactive `wazuh-logtest` verification
- [ ] Wazuh Dashboard DQL filtering (`rule.groups: suricata`)

**Operational Skills:**
- [ ] Alert noise management & severity calibration (Level 3 telemetry vs high-severity detections)
- [ ] End-to-end 8-stage telemetry pipeline troubleshooting
- [ ] Passive IDS vs active IPS architectural trade-offs

---

## Common Mistakes to Avoid

| Mistake | Impact |
|---|---|
| Monitoring NAT (`enp0s3`) when lab attacks hit host-only (`enp0s8`) | Zero attack alerts recorded |
| Setting `chmod 777` on `.rules` files | World-writable rules risk tampering |
| Skipping `suricata -T` before restart | Service silently fails on YAML typos |
| Using `EXTERNAL_NET: !$HOME_NET` when attacker IP is inside `HOME_NET` | Signatures fail to match internal-to-internal attacks |
| Duplicate custom rule IDs across labs (e.g., colliding with `100101`) | Rule load failures or misclassified alerts |
| Setting Level 7+ on generic DNS/TLS rules | Severe SOC alert flood |
| Putting custom XML rules only on the agent | Rules evaluate on `WAZUH-MGR`, not endpoints |
| Installing a Wazuh agent newer than the Wazuh Manager | Agent enrollment / connection errors |

---

## Next Steps & Expansions

1. **Automated SOAR Enrichment ([Project 16](Project-16-Template.md) & [Project 18](Project-18-Template.md)):** Connect Wazuh Suricata/DNS alerts (`100110` here, or `87105/87106` in Project 16 — match exact rule IDs!) to an n8n + VirusTotal enrichment pipeline.
2. **Custom Anomaly Detections:** Write higher-severity Wazuh rules for long DNS subdomains (tunneling indicators), suspicious SNIs, or high-severity ET alerts.
3. **Multi-SIEM Comparison:** Forward the same `eve.json` into Splunk or Elastic ([Project 3](Project-3-Template.md) / [Project 6](Project-6-Template.md)) and compare detection schemas.
4. **Inline IPS Exploration:** Study `AF_PACKET` / `NFQUEUE` inline drop mode in an isolated lab to understand operational trade-offs.

---

## Learning Resources

- Suricata Documentation: https://docs.suricata.io
- `suricata-update` Documentation: https://suricata-update.readthedocs.io
- Emerging Threats Open Rules: https://rules.emergingthreats.net
- Wazuh Documentation (Rules Syntax, `if_sid`, `wazuh-logtest`): https://documentation.wazuh.com
- MITRE ATT&CK Framework: https://attack.mitre.org

---

[⬅️ Back to Main Roadmap](../README.md) • [🎯 2027 Master Curriculum](../2027-Job-Ready-Roadmap.md) • [📄 MIT License](../LICENSE)
