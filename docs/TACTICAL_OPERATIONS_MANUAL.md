# 🛡️ IRONCLAD-SOC-IDS: Tactical Operations Manual & Field Guide
### Directorate General of Information Systems (DGIS) & Military Cyber Defense Command

---

## 📋 1. Operational Overview & Mission Context

In modern tactical command structures—such as Indian Army Corps Tactical Operations Centers (TOCs), forward brigade nodes, unmanned sensor relays, and air defense telemetry networks—communications rely on mixed-protocol IP enclaves. State-sponsored Advanced Persistent Threats (APTs) target these enclaves through:
1. **Low-Jitter C2 Beaconing:** Automated implants querying external command relays on millisecond-level schedules.
2. **Covert Exfiltration:** Funneling compressed or encrypted tactical archives over non-standard protocols (e.g. ICMP or DNS tunnels) to bypass standard port firewalls.
3. **Internal Reconnaissance:** Stealthy SYN sweeps across critical military service ports (SSH 22, SMB 445, RDP 3389, Tactical Reverse Shells 4444).

**IRONCLAD-SOC-IDS** is an enterprise-grade tactical Network Intrusion Detection System (NIDS), C2 Threat Hunter, and automated Security Orchestration, Automation, and Response (SOAR) engine engineered to neutralize these threat vectors in real time.

---

## 🏛️ 2. Architectural Blueprint

```
                      [ Tactical IP Network Ingress ]
                                     │
                   ┌─────────────────┴─────────────────┐
                   ▼                                   ▼
          [ Signature Matcher ]             [ Flow Feature Extractor ]
       (Suricata / Snort Engine)            (14-Dimensional Telemetry)
                   │                                   │
                   │                     ┌─────────────┴─────────────┐
                   │                     ▼                           ▼
                   │            [ PyTorch Autoencoder ]     [ Isolation Forest ]
                   │            (Reconstruction Error)     (High-D Tree Outliers)
                   │                     └─────────────┬─────────────┘
                   │                                   ▼
                   └───────────────────► [ Corroborated Ensemble ]
                                                       │
                                     ┌─────────────────┴─────────────────┐
                                     ▼                                   ▼
                         [ MITRE ATT&CK Tagger ]             [ Explainable AI (XAI) ]
                         (T1071, T1046, T1048)              (Per-Feature Error Decomp)
                                     │                                   │
                   ┌─────────────────┴─────────────────┐                 │
                   ▼                                   ▼                 ▼
          [ Automated SOAR ]                 [ Tactical Threat Intel ]
      (iptables, nftables, ACLs)         (STIX 2.1, ArcSight CEF, RFC 5424)
```

---

## 🎮 3. Tactical SOC Console: Operations Desks Reference

The console is accessible at `http://localhost:8501` and is divided into **6 dedicated operations desks**:

### Desk 1: 🚨 Incident Command & Triage
- **Primary Function:** Real-time correlation feed of active threats, displaying severity levels (`CRITICAL`, `HIGH`, `MEDIUM`), MITRE tactics, and DGIS operational directives.
- **Deep Frame Inspection:** Expand any threat to view the raw **Wireshark-style 16-byte Hex & ASCII dump**.
- **TLS Client Fingerprinting:** Identifies known adversary frameworks via passive **JA3 MD5 hashes** (`a0e9f5d64349fb13191bc781f81f42e1` for Cobalt Strike).
- **XAI Feature Signals:** Shows top-3 contributing anomaly drivers (e.g. `SYN_RATIO: +84.2%`).

### Desk 2: 🌐 Tactical Attack Topology
- **Primary Function:** Dynamic SVG attack map dividing the network into three security zones:
  - **Zone A:** Secure Tactical Gateways, TOC DNS, and Border Routers.
  - **Zone B:** Field Sector Squad Radios and Compromised Forward Combat Terminals.
  - **Zone C:** External Adversary Infrastructure, C2 Relays, and Scanning Hosts.
- **Attack Vector Tracing:** Displays glowing crimson directional vectors highlighting ingress and egress paths.

### Desk 3: 📡 C2 Beaconing & ML Forensics
- **Primary Function:** Thermodynamic and mathematical validation of botnet behavior.
- **IAT Jitter Scatter Plot:** Isolates automated C2 implants clustering along $\sigma_{\text{IAT}} \le 0.002\text{s}$.
- **Entropy vs. Asymmetry Plot:** Identifies encrypted exfiltration ($H \ge 7.4$ and Byte Ratio $\ge 12.0$).
- **XAI Feature Attribution Inspector:** Interactive breakdown of neural reconstruction error across all 14 dimensions.

### Desk 4: 🎯 MITRE ATT&CK Kill-Chain Matrix
- **Primary Function:** TTP classification, tactic distribution summaries, and formal DGIS military response procedures.

### Desk 5: 🛡️ Automated Defense (SOAR) & SIEM Exporters
- **Dynamic Firewalls:** Instant rule generation across **Linux iptables**, **nftables**, and **Cisco IOS ACLs**.
- **Rollback Guarantee:** Generates inverse deletion commands (`iptables -D`) for zero operational downtime.
- **Threat Intel Exports:**
  - `📥 Export OASIS STIX 2.1 JSON`
  - `🛡️ Export iptables Containment Script`
  - `🎖️ Export Military SITREP (AAR Markdown)`
  - `📡 Export ArcSight CEF SIEM Feed`
  - `📋 Export RFC 5424 Syslog Records`

### Desk 6: 🔍 Deep Packet & Telemetry Explorer
- **Primary Function:** Comprehensive tabular ledger of all 5-tuple sessions and ingested L2/L3 packet headers.

---

## ⏱️ 4. 5-Minute Evaluation & Demonstration Playbook

### Step 1: Baseline Verification (30 Seconds)
1. In the sidebar, select `🟢 normal_traffic.pcap (Benign C4I Baseline)`.
2. Observe that **CYBERCON 4 (All Channels Secure)** is active.
3. Verify `Threats Intercepted: 0` (0 false alarms across DNS, NTP, and HTTPS C4I traffic).

### Step 2: Ingress Adversary Attack Replay (60 Seconds)
1. In the sidebar, select `🔴 c2_beacon_scan.pcap (Adversary C2 & Port Scan)`.
2. Click **⚡ EXECUTE TACTICAL INSPECTION**.
3. Note **CYBERCON 1: ACTIVE ATTACK / INGRESS MITIGATION IN PROGRESS**.

### Step 3: Spatial Topology & MITRE TTPs (60 Seconds)
1. Switch to **🌐 TACTICAL ATTACK TOPOLOGY** to show the evaluator the compromised field terminal `10.10.2.45` communicating with external C2 node `198.51.100.88`.
2. Point out the glowing curved attack vector tagged with `[T1071.001]`.

### Step 4: Explainable AI & Wireshark Hexdump (60 Seconds)
1. Return to **🚨 INCIDENT COMMAND**.
2. Expand the top alert:
   - Point out **`🔒 TLS Client Fingerprint (JA3)`**.
   - Expand **`🔍 Inspect Raw Frame Payload (Wireshark Hexdump)`** to show the live payload bytes.
   - Point out **`🧠 XAI Feature Attribution Signals`** showing the top 3 contributing telemetry features.

### Step 5: Military SITREP & SOAR Containment (90 Seconds)
1. Switch to **🛡️ AUTOMATED DEFENSE & SOAR CONSOLE**.
2. Expand **`📄 Preview Official Military Situation Report (SITREP / AAR)`** to show the DTG Zulu timestamped operational document.
3. Show the dynamic `iptables -I INPUT 1 -s 10.10.2.45 -j DROP` rule and the companion rollback rule.
4. Click `📡 Export ArcSight CEF SIEM Feed` to show seamless enterprise integration.
