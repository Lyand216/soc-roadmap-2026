# Project 19: Threat Hunting Home-Lab with Velociraptor
**Platform:** Home Lab (VirtualBox / VMware · Ubuntu 22.04 + Windows 10) | **Duration:** 1–2 weeks (2–3 hours core setup) | **Difficulty:** Beginner–Intermediate

> **Legal & Ethical Notice:** Run this lab strictly on your own authorized local VMs. Deploying Velociraptor agents or running endpoint hunts on systems without explicit authorization is illegal.

---

## Project Overview

Build a hands-on **endpoint visibility and threat hunting home lab** using **Velociraptor**, an open-source Digital Forensics and Incident Response (DFIR) and endpoint monitoring platform. You will deploy a hardened Velociraptor server (`systemd` + SSH-tunneled GUI), enroll both Linux (`Ubuntu 22.04`) and Windows (`Windows 10`) endpoints over an isolated host-only network, and run live **VQL (Velociraptor Query Language)** artifact collections and fleet-wide threat hunts.

This project maps directly to **Phase 5 (EDR & Endpoint Investigation)** and **Phase 8 (Threat Hunting & Detection Engineering)** of the [2027 Job-Ready Roadmap](../2027-Job-Ready-Roadmap.md).

---

## Learning Objectives

- Architect an isolated dual-adapter VM lab (`NAT` + `Host-only 192.168.56.0/24`)
- Deploy and harden a Velociraptor server with `systemd`, `ufw`, and an SSH-tunneled admin GUI (`127.0.0.1:8889`)
- Generate client configurations safely without exposing `server.config.yaml` private keys
- Enroll both Ubuntu (`.deb`) and Windows (repacked `.exe`) endpoints
- Write VQL queries using `clients()` and `source(artifact=...)`
- Perform targeted artifact collections, fleet-wide Hunts, and process/network anomaly hunting mapped to MITRE ATT&CK

---

## Expected Outcome

By the end of this lab:
- Velociraptor runs persistently as a `systemd` service (`velociraptor_server.service`) on `VR-SERVER`
- The Admin GUI opens securely at `https://127.0.0.1:8889` via an SSH local port-forward tunnel
- Both `UBU-CLIENT` (Ubuntu 22.04) and `WIN-CLIENT` (Windows 10) appear **online** in the GUI
- You can execute VQL notebook queries, collect host artifacts, detect a simulated `/tmp` masquerading binary, and run a multi-OS fleet Hunt

---

## Architecture

```text
                 Host Machine (VirtualBox / VMware)
   ┌───────────────────────────────────────────────────────────┐
   │              Host-only network: 192.168.56.0/24           │
   │                                                           │
   │  ┌──────────────────┐    wss (TCP 8000)   ┌────────────┐  │
   │  │ VR-SERVER        │◄────────────────────│ UBU-CLIENT │  │
   │  │ Ubuntu 22.04     │                     │ Ubuntu     │  │
   │  │ 192.168.56.10    │◄──────────┐         │ .56.11     │  │
   │  │ Frontend :8000   │           │         └────────────┘  │
   │  │ GUI      :8889   │     wss (TCP 8000)                  │
   │  └──────────────────┘           │         ┌────────────┐  │
   │          ▲                      └─────────│ WIN-CLIENT │  │
   │          │ SSH tunnel                     │ Windows 10 │  │
   │   Analyst browser                         │ .56.12     │  │
   │   (host machine)                          └────────────┘  │
   └───────────────────────────────────────────────────────────┘
   Each VM: Adapter 1 = NAT (internet access), Adapter 2 = Host-only (lab traffic)
```

### Port Separation

| Port | Purpose | Who Connects | Expose on Lab Network? |
|---|---|---|---|
| `8000/tcp` | Frontend (client ↔ server telemetry) | Enrolled endpoints | Yes, restricted to `192.168.56.0/24` |
| `8889/tcp` | Admin GUI | Analyst browser | **No** — keep on `127.0.0.1` and access via SSH tunnel |

---

## Prerequisites & Tools

### 1. Host Hardware

| Resource | Minimum | Recommended |
|---|---|---|
| RAM | 12 GB | 16 GB |
| CPU | 4 cores | 6+ cores (VT-x / AMD-V enabled in BIOS) |
| Free Disk | 80 GB | 120 GB (SSD) |

### 2. VM Sizing

| VM | OS | vCPU | RAM | Disk | Static Host-Only IP |
|---|---|---:|---:|---:|---|
| `VR-SERVER` | Ubuntu Server 22.04 LTS | 2 | 4 GB | 40 GB | `192.168.56.10/24` |
| `UBU-CLIENT` | Ubuntu 22.04 | 1–2 | 2 GB | 25 GB | `192.168.56.11/24` |
| `WIN-CLIENT` | Windows 10 | 2 | 4 GB | 50 GB | `192.168.56.12/24` |

> *Note:* For light lab testing, 2 vCPU / 4 GB RAM on `VR-SERVER` is sufficient. Increase server RAM (e.g., to 8 GB) if running heavy concurrent Hunts across many VMs.

### 3. Software & Dependencies

| Tool | Role | Source |
|---|---|---|
| VirtualBox 7.x or VMware Workstation/Player | Hypervisor | Vendor website |
| Ubuntu 22.04 Server ISO | Server & Linux endpoint | https://ubuntu.com/download/server |
| Windows 10 ISO / Eval VM | Windows endpoint | Microsoft Evaluation Center |
| Velociraptor (`linux-amd64` + `windows-amd64.exe`) | Server & endpoint binaries | https://github.com/Velocidex/velociraptor/releases |
| `curl`, `wget`, `openssl`, `ufw`, `openssh-server` | Server utilities | Ubuntu `apt` |
| `scp` | Secure file transfer | OpenSSH (built into Ubuntu & Windows 10) |

> *Version policy:* Do not hardcode a release version into your commands. This guide pulls the latest stable binary from GitHub Releases and assigns fixed local filenames (`velociraptor` and `velociraptor-windows.exe`). Official documentation: https://docs.velociraptor.app

---

## Step-by-Step Implementation Plan

### Step 1: Network Setup (VirtualBox / VMware)

| Method | Pros | Cons | Verdict |
|---|---|---|---|
| NAT only | Simple internet access | VMs cannot talk to each other by default | ❌ Avoid |
| Bridged | Real LAN IP | Exposes lab server on home/campus LAN; IP changes | ⚠️ Avoid |
| **Host-only + NAT (2 adapters)** | **Isolated lab subnet + internet access** | Minor netplan config | ✅ **Recommended** |
| Internal Network | Fully isolated | No direct SSH/GUI tunnel from host | ❌ Avoid |

#### 1.1 VirtualBox Host-Only Network
1. VirtualBox → **File → Tools → Network Manager → Host-only Networks → Create**.
2. Set IPv4 Address: `192.168.56.1`, Netmask: `255.255.255.0`. Disable DHCP (we assign static IPs).
3. On each VM (**Settings → Network**):
   - **Adapter 1:** NAT
   - **Adapter 2:** Host-only Adapter

*(VMware Workstation: **Edit → Virtual Network Editor → VMnet1 (Host-only)**, subnet `192.168.56.0/24`, disable local DHCP.)*

#### 1.2 Static IP on `VR-SERVER` (Ubuntu 22.04 Netplan)
1. Identify interface names (yours may differ from `enp0s3` / `enp0s8`):
   ```bash
   ip -br a
   ```
2. Inspect `/etc/netplan/` and edit your YAML config (e.g., `/etc/netplan/00-installer-config.yaml`):
   ```yaml
   network:
     version: 2
     ethernets:
       enp0s3:
         dhcp4: true
       enp0s8:
         dhcp4: false
         addresses: [192.168.56.10/24]
   ```
3. Apply and verify:
   ```bash
   sudo netplan apply
   ip -br a            # enp0s8 should show 192.168.56.10/24
   ping -c 2 8.8.8.8   # Confirm NAT internet connectivity
   ```

| Error | Fix |
|---|---|
| `Invalid YAML` | Use **spaces** (never tabs) in YAML indentation |
| No internet | Ensure `enp0s3` has `dhcp4: true` |
| SSH dropped after `netplan apply` | Log into VM console and fix interface names |

**Assign Client IPs:**
- `UBU-CLIENT` → `192.168.56.11/24` (same dual-adapter netplan pattern)
- `WIN-CLIENT` → `192.168.56.12` / `255.255.255.0` on the Host-only adapter (leave Default Gateway blank so internet traffic still routes via NAT)

Test connectivity from Linux client: `ping -c 2 192.168.56.10`. *(Windows Firewall often blocks inbound ICMP; port `8000` is tested directly in Step 5.)*

---

### Step 2: Server Preparation & Binary Download (`VR-SERVER`)

#### 2.1 Install Dependencies & Create Separate Build vs. Share Folders
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y wget curl openssl ufw openssh-server
mkdir -p ~/vr-build ~/vr-share
cd ~/vr-build
```

> **Security separation:** `~/vr-build/` holds `server.config.yaml` (private keys + admin hash — **never share or serve this folder**). `~/vr-share/` holds only client installers (`velociraptor_client_*.deb` and `velociraptor-windows-client.exe`).

Verify `curl --version` and `systemctl is-active ssh` (`active`).

#### 2.2 Fetch Latest Velociraptor Binaries
```bash
cd ~/vr-build
LIN_URL=$(curl -s https://api.github.com/repos/Velocidex/velociraptor/releases/latest \
  | grep browser_download_url | grep 'linux-amd64"' | cut -d '"' -f4 | head -n1)
WIN_URL=$(curl -s https://api.github.com/repos/Velocidex/velociraptor/releases/latest \
  | grep browser_download_url | grep 'windows-amd64.exe"' | cut -d '"' -f4 | head -n1)
echo "$LIN_URL"
echo "$WIN_URL"
```

Download and verify:
```bash
wget "$LIN_URL" -O velociraptor
wget "$WIN_URL" -O velociraptor-windows.exe
chmod +x velociraptor
./velociraptor version
```

*(Note: The `grep 'linux-amd64"'` trailing quote avoids matching `-musl` variants. If GitHub API rate-limits you, copy the `linux-amd64` and `windows-amd64.exe` URLs manually from https://github.com/Velocidex/velociraptor/releases and verify SHA256 checksums published on the release page.)*

---

### Step 3: Generate Server Configuration

#### 3.1 Interactive Config Wizard
```bash
cd ~/vr-build
./velociraptor config generate -i
```

| Prompt | Recommended Value | Why |
|---|---|---|
| Deployment type | **Self-Signed SSL** | Simple for an isolated lab (use ACME/reverse proxy in production) |
| Datastore directory | `/opt/velociraptor` | Server datastore path |
| Public DNS name of master frontend | **`192.168.56.10`** | ⚠️ Never use `localhost` — this goes into client configs |
| Frontend port | `8000` | Client ↔ server communication |
| GUI port | `8889` | Analyst web console |
| Use WebSocket? | `y` | Efficient client transport |
| Writeback registry (experimental)? | `N` | Keep experimental features off |
| DynDNS provider | `none` | Static lab IP |
| GUI admin username | `admin` | Initial administrator account |
| Password | **Strong password** | Protects fleet-wide management UI |
| Logs directory | `/opt/velociraptor/logs` (default) | Server log directory |
| Config file path | `server.config.yaml` (default) | Saved in `~/vr-build/` |

*(Exact prompt phrasing can vary slightly across Velociraptor versions.)*

Secure and verify the generated config:
```bash
chmod 600 server.config.yaml
grep -n 'server_urls' -A2 server.config.yaml
```
Confirm `192.168.56.10:8000` appears under `server_urls`. *(If `localhost` appears, delete `server.config.yaml` and re-run the wizard now before deploying clients.)*

#### 3.2 Verify GUI Bind Address
```bash
grep -n '^GUI:' -A6 server.config.yaml
```

| Bind Option | Security | Convenience |
|---|---|---|
| **`127.0.0.1` + SSH tunnel (Default)** | ✅ High | One `ssh -L` command |
| `192.168.56.10` | ⚠️ Medium (exposed to all lab VMs) | Direct URL |
| `0.0.0.0` | ❌ Low (exposed across NAT too) | Never use in lab/prod |

Keep `bind_address: 127.0.0.1`.

---

### Step 4: Install Server as a `systemd` Service & Configure Firewall

#### 4.1 Package & Install Server `.deb`
```bash
cd ~/vr-build
./velociraptor --config server.config.yaml debian server --binary velociraptor
sudo dpkg -i velociraptor_server_*.deb
```

Verify service and listening sockets:
```bash
sudo systemctl status velociraptor_server.service --no-pager
sudo systemctl enable velociraptor_server.service
sudo ss -tulnp | grep -E ':8000|:8889'
```

Expected: `active (running)`, `:8000` listening, and `127.0.0.1:8889` listening.

| Symptom | Fix |
|---|---|
| `activating (auto-restart)` / `failed` | Check logs: `sudo journalctl -u velociraptor_server.service -n 50 --no-pager` |
| Datastore permission error | `sudo chown -R velociraptor:velociraptor /opt/velociraptor` then restart service |
| Port already in use | Check conflicting PID with `sudo ss -tulnp \| grep 8000` |

#### 4.2 Enable `ufw` (Allow SSH + Frontend Only)
```bash
sudo ufw allow from 192.168.56.0/24 to any port 22 proto tcp
sudo ufw allow from 192.168.56.0/24 to any port 8000 proto tcp
sudo ufw enable
sudo ufw status verbose
```
> ⚠️ Always allow port `22` before running `ufw enable` to avoid locking out SSH. Port `8889` stays blocked externally because we access it through SSH.

#### 4.3 Access GUI via SSH Tunnel
From your **host machine terminal**:
```bash
ssh -L 8889:127.0.0.1:8889 <ubuntu-username>@192.168.56.10
```
Keep the tunnel open and browse to **`https://127.0.0.1:8889`** (accept the self-signed certificate warning in the lab, then sign in as `admin`).

*(Forgot password? Run `./velociraptor --config ~/vr-build/server.config.yaml user add admin --role administrator` on `VR-SERVER` and restart `velociraptor_server.service`.)*

---

### Step 5: Deploy Linux & Windows Clients

#### 5.1 Extract Client-Safe Config
```bash
cd ~/vr-build
./velociraptor --config server.config.yaml config client > client.config.yaml
grep -n 'server_urls' -A2 client.config.yaml
```
`client.config.yaml` contains only the CA certificate and server URL (`192.168.56.10:8000`) — no server private keys.

#### 5.2 Deploy `UBU-CLIENT`
On `VR-SERVER`:
```bash
./velociraptor --config client.config.yaml debian client --binary velociraptor
cp velociraptor_client_*.deb ~/vr-share/
scp ~/vr-share/velociraptor_client_*.deb <user>@192.168.56.11:/tmp/
```
*(Ensure `openssh-server` is installed on `UBU-CLIENT`.)*

On `UBU-CLIENT`:
```bash
sudo dpkg -i /tmp/velociraptor_client_*.deb
sudo systemctl status velociraptor_client.service --no-pager
```
If online check fails, test connectivity from `UBU-CLIENT`:
```bash
nc -zv 192.168.56.10 8000
sudo journalctl -u velociraptor_client.service -n 50 --no-pager
```

#### 5.3 Repack & Deploy `WIN-CLIENT`
On `VR-SERVER`:
```bash
cd ~/vr-build
./velociraptor config repack --exe velociraptor-windows.exe client.config.yaml velociraptor-windows-client.exe
mv velociraptor-windows-client.exe ~/vr-share/
ls -l ~/vr-share/
```

On `WIN-CLIENT` (**PowerShell** — transfer via `scp`, never serve `~/vr-build/` over HTTP):
```powershell
scp <ubuntu-username>@192.168.56.10:~/vr-share/velociraptor-windows-client.exe C:\Users\Public\
```
*(Alternative: VirtualBox shared folder, or temporary `cd ~/vr-share && python3 -m http.server 9999 --bind 192.168.56.10` with immediate `Ctrl+C` after download.)*

Install the Windows service from an **Administrator PowerShell**:
```powershell
cd C:\Users\Public
.\velociraptor-windows-client.exe service install
Get-Service Velociraptor
Test-NetConnection 192.168.56.10 -Port 8000
```

| Windows Issue | Fix |
|---|---|
| `Access is denied` | Open PowerShell **Run as Administrator** |
| Defender/SmartScreen flags binary | Verify SHA256 (`Get-FileHash`) against `VR-SERVER`, then allow/exclude **in your isolated lab VM only** |
| Service installed but `Stopped` | Run `Start-Service Velociraptor` |
| Repacked `.exe` flags differ by version | Check `.\velociraptor-windows-client.exe --help`, or pass `--config client.config.yaml service install` |

#### 5.4 Verify Both Clients in GUI
Open `https://127.0.0.1:8889` → click **Search / Show All** in the top search bar. Both `UBU-CLIENT` and `WIN-CLIENT` should appear with green online indicators. Click each client's **Overview** tab to confirm hostname, OS, and IP.

---

### Step 6: Threat Hunting Labs (VQL, Artifacts & Hunts)

> *UI labels and column names can vary slightly by Velociraptor version. Reference: https://docs.velociraptor.app/vql_reference/*

#### Lab 1 — First Server-Side VQL Query
1. Left sidebar → **Notebooks** → **New Notebook**.
2. Add a VQL cell and run:
   ```sql
   SELECT client_id, os_info.hostname AS Host, os_info.system AS OS
   FROM clients()
   ```
3. **Expected:** 2 rows (`Ubuntu` and `Windows`). *(If field names differ in your version, run `SELECT * FROM clients()` to inspect schema.)*

#### Lab 2 — Interrogate Single Host Metadata
1. Select a client → **Collected** → **New Collection**.
2. Search `Generic.Client.Info` → **Launch** → inspect **Results**.

#### Lab 3 — Live Process Enumeration (Linux & Windows)
- `UBU-CLIENT`: collect `Linux.Sys.Pslist`
- `WIN-CLIENT`: collect `Windows.System.Pslist`
- Inspect PID, PPID, binary path, and command-line arguments.

#### Lab 4 — Simulate & Hunt a Masqueraded Binary (Benign Simulation)
On `UBU-CLIENT` only:
```bash
cp /bin/sleep /tmp/evilproc
chmod +x /tmp/evilproc
/tmp/evilproc 900 &
```
*(This is an inert copy of `/bin/sleep`.)*

1. In Velociraptor GUI, collect `Linux.Sys.Pslist` on `UBU-CLIENT`.
2. Open the collection's **Notebook** tab and run:
   ```sql
   SELECT Pid, Name, Exe, CommandLine
   FROM source(artifact="Linux.Sys.Pslist")
   WHERE Exe =~ "^/tmp/"
   ```
3. **Why it matters:** Legitimate services rarely execute from `/tmp/`. Staging payloads in `/tmp/` maps to **MITRE ATT&CK T1036 (Masquerading)** / **T1059 (Execution)** hunting workflows.
4. **Cleanup on `UBU-CLIENT`:**
   ```bash
   pkill evilproc; rm -f /tmp/evilproc
   ```

#### Lab 5 — Fleet-Wide Hunt (`Hunt Manager`)
1. Left sidebar → **Hunt Manager** → **+ New Hunt**.
2. Description: `Baseline process inventory across Linux and Windows`.
3. Select both `Linux.Sys.Pslist` and `Windows.System.Pslist` (or target by OS condition).
4. Launch and **Run** the Hunt, then inspect aggregated results across both hosts.
*(Collection = single endpoint triage; Hunt = fleet-wide IOC/TTP sweep.)*

#### Lab 6 — Network Socket & Process Attribution Hunt
- `UBU-CLIENT`: collect `Linux.Network.Netstat`
- `WIN-CLIENT`: collect `Windows.Network.Netstat`
- Filter for `ESTABLISHED` outbound connections and correlate remote IPs/ports with owning PIDs.

---

## Security Best Practices & Verification

### Hardening Rules
- Protect `server.config.yaml` with `chmod 600`; **never** commit it to Git or expose `~/vr-build/` via HTTP.
- Keep Admin GUI bound to `127.0.0.1` + SSH tunnel (Admin console grants fleet-wide execution).
- Snapshot VMs in a clean state before running attack simulations.
- Never expose port `8000` to the public internet in a self-signed lab setup.

### Verification Checklist
- [ ] `ip -br a` on `VR-SERVER` shows static IP `192.168.56.10/24`
- [ ] `./velociraptor version` outputs installed release version
- [ ] `server.config.yaml` `server_urls` uses `192.168.56.10` (not `localhost`)
- [ ] `systemctl status velociraptor_server.service` shows `active (running)`
- [ ] `ss -tulnp` shows `:8000` and `127.0.0.1:8889` listening
- [ ] `ufw status` allows `22` and `8000` from `192.168.56.0/24` only (not `8889`)
- [ ] SSH tunnel login succeeds at `https://127.0.0.1:8889`
- [ ] `UBU-CLIENT` `velociraptor_client.service` active; `WIN-CLIENT` `Get-Service Velociraptor` running
- [ ] Both clients show online in Velociraptor GUI
- [ ] `clients()` VQL query returns 2 rows
- [ ] `Linux.Sys.Pslist` hunt detects `/tmp/evilproc`

### End-to-End Resilience Tests
1. **Reboot persistence:** Reboot both client VMs and confirm both return online in GUI within 2 minutes.
2. **Server restart:** Run `sudo systemctl restart velociraptor_server.service` and verify client reconnection.
3. **Negative firewall test:** Temporarily run `sudo ufw deny 8000/tcp` on `VR-SERVER`, verify clients go offline, then restore with `sudo ufw delete deny 8000/tcp`.

---

## Evidence to Capture (Redacted for GitHub Portfolio)

- [ ] Architecture diagram + `ip -br a` / `ufw status` screenshot
- [ ] `systemctl status velociraptor_server.service` & `ss -tulnp` proof
- [ ] Velociraptor GUI **Show All** screenshot showing both Ubuntu and Windows clients online
- [ ] VQL Notebook screenshot (`SELECT ... FROM clients()`)
- [ ] Hunt / Collection proof showing `/tmp/evilproc` detection with `Linux.Sys.Pslist`
- [ ] `Windows.Network.Netstat` / `Linux.Network.Netstat` correlation snippet
- [ ] Short incident-hunting write-up mapped to MITRE ATT&CK (`T1036`, `T1059`)

> ⚠️ Never upload `server.config.yaml`, `client.config.yaml` (if tied to a live host), passwords, or real organizational hostnames/IPs to GitHub.

---

## Resume Bullets

### Version 1: DFIR & Endpoint Threat Hunting
> **Multi-OS Threat Hunting Lab (Velociraptor & VQL)**  
> - Deployed and hardened an isolated Velociraptor DFIR server (`systemd`, `ufw`, SSH-tunneled Admin GUI) managing Linux (`Ubuntu 22.04`) and Windows (`Windows 10`) endpoints over a segmented host-only lab network  
> - Authored VQL (Velociraptor Query Language) notebook queries and fleet-wide Hunts across `Linux.Sys.Pslist`, `Windows.System.Pslist`, and `Netstat` artifacts to detect binaries staging from `/tmp/` and suspicious outbound network connections  
> - Verified endpoint service persistence, firewall isolation, and client reconnect resilience through structured positive and negative connectivity tests  

### Version 2: SOC Operations & Detection Engineering
> **Endpoint Telemetry & DFIR Operations Lab**  
> - Built cross-platform endpoint monitoring infrastructure integrating Linux `.deb` and repacked Windows `.exe` Velociraptor agents with TLS/WebSocket transport (`8000/tcp`)  
> - Executed live triage collections (`Generic.Client.Info`, process trees, socket-to-PID mappings) and mapped anomalous execution indicators to MITRE ATT&CK (`T1036`, `T1059`)  
> - Enforced least-exposure security controls including strict key-file separation (`chmod 600`), loopback-only admin console binding, and subnet-scoped firewall rules  

### Version 3: Results & Practical Impact
> **Enterprise Endpoint Hunting Simulation**  
> - Reduced cross-host process and network socket sweep time across Windows and Linux endpoints by running parallel Velociraptor Hunts via VQL instead of manual per-host SSH/PowerShell checks  
> - Eliminated credential/config exposure risks in lab provisioning by separating server PKI artifacts from client distribution packages and automating binary deployment via SCP  

---

## Interview Talking Points

### Question: "How do you hunt for suspicious processes across both Windows and Linux endpoints?"

**STAR Method Answer:**

**Situation:**  
"In a mixed Windows and Linux environment, alert-only monitoring often misses living-off-the-land or masqueraded binaries that haven't triggered vendor signatures yet."

**Task:**  
"I wanted a repeatable way to query live process and network state across multiple OS families simultaneously from one central hunting console."

**Action:**  
"I built a Velociraptor DFIR home lab with an Ubuntu 22.04 server hardened behind `ufw` and an SSH-tunneled admin GUI (`127.0.0.1:8889`), connected to both Ubuntu and Windows 10 clients. To test detection logic safely, I staged a benign `/bin/sleep` binary copy in `/tmp/evilproc` on the Linux host, collected `Linux.Sys.Pslist`, and ran a VQL notebook query filtering `Exe =~ '^/tmp/'`. I then scaled that across both hosts using `Hunt Manager` combining `Linux.Sys.Pslist` and `Windows.System.Pslist`, and cross-checked active sockets using `Linux.Network.Netstat` and `Windows.Network.Netstat`."

**Result:**  
"The VQL filter isolated the anomalous `/tmp/` execution immediately with full PID, binary path, and command-line context, and the multi-OS Hunt proved fleet-wide sweep capability across heterogeneous endpoints in seconds."

---

### Question: "Why did you bind the Velociraptor GUI to `127.0.0.1` instead of `0.0.0.0`?"

**Strong Answer:**  
"The Velociraptor Admin GUI effectively provides fleet-wide remote execution and collection authority over every enrolled endpoint. Binding it to `0.0.0.0` exposes the management plane on both the lab network and the NAT interface. Keeping `bind_address` at `127.0.0.1` and forwarding port `8889` over an authenticated SSH tunnel ensures only an authorized SSH user can reach the admin console, while endpoints only ever talk to the frontend port (`8000/tcp`) scoped to the isolated subnet."

---

## Skills Developed Checklist

**Technical Skills:**
- [ ] VirtualBox / VMware dual-adapter networking (`NAT` + `Host-only`) & Netplan static IP configuration
- [ ] Velociraptor server installation (`debian server`, `systemd`, `ufw`)
- [ ] Secure client provisioning (`config client`, `debian client`, `config repack --exe`)
- [ ] VQL basics (`clients()`, `source(artifact=...)`, regex filtering)
- [ ] Live artifact collection & fleet-wide Hunts (`Pslist`, `Netstat`, `Generic.Client.Info`)
- [ ] SSH local port forwarding (`ssh -L`) and service hardening

**Frameworks & Methodologies:**
- [ ] Hypothesis-driven endpoint threat hunting
- [ ] MITRE ATT&CK process masquerading & execution mapping (`T1036`, `T1059`)
- [ ] Positive and negative control validation testing

---

## Common Mistakes to Avoid

| Mistake | Impact |
|---|---|
| Leaving Frontend DNS as `localhost` in wizard | Clients try to connect to themselves and never appear online |
| Serving `~/vr-build/` over `python3 -m http.server` | Exposes `server.config.yaml` (private keys + admin hash) to the network |
| Running `ufw enable` before allowing port `22` | Locks out your SSH session |
| Opening `http://127.0.0.1:8889` instead of `https://` | Connection fails (GUI requires HTTPS) |
| Running `service install` in non-admin Windows PowerShell | Fails with `Access is denied` |
| Assuming `systemctl status` alone means clients work | Always verify green client status and `clients()` VQL output in GUI |

---

## Next Steps & Expansions

1. **Velociraptor + Windows Sysmon:** Install Sysmon on `WIN-CLIENT` and hunt using `Windows.Sysmon.*` artifacts.
2. **SIEM Integration (Splunk / Wazuh / Elastic):** Forward Velociraptor hunt findings into your Phase 4 SIEM lab.
3. **Adversary Emulation + Hunt:** Run authorized Atomic Red Team tests ([Project 13](Project-13-Template.md)) on `WIN-CLIENT` / `UBU-CLIENT` and validate Velociraptor artifact visibility.
4. **Incident Response Playbook:** Document a complete alert → Velociraptor triage collection → host quarantine workflow.

---

## Learning Resources

- Official Documentation: https://docs.velociraptor.app
- Artifact Exchange: https://docs.velociraptor.app/exchange/
- VQL Reference: https://docs.velociraptor.app/vql_reference/
- Releases & Source Code: https://github.com/Velocidex/velociraptor
- MITRE ATT&CK: https://attack.mitre.org

---

[⬅️ Back to Main Roadmap](../README.md) • [🎯 2027 Master Curriculum](../2027-Job-Ready-Roadmap.md) • [📄 MIT License](../LICENSE)
