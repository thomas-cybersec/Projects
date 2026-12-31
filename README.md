# Thomas Coria — Blue Team / SOC

Detection and incident analysis. I build the environment, run the attack in a controlled lab, and document what the defence actually saw: the telemetry it produced, the rules that fired, the gaps that stayed open, and the reasoning behind the analysis.

Every project here is written the way work is handed over in a SOC — evidence first, then the detection logic, then what was missing.

---

## Projects

### [Home SOC Lab](./home-soc-lab)

Segmented detection environment built from scratch in VirtualBox: pfSense (firewall + Suricata IDS), an isolated Wazuh SIEM, a Windows Server 2025 endpoint with Sysmon, and a Kali attacker running Sliver C2. Includes the network design, the reason behind each architecture decision, and the problems I had to solve to get it running.

Attack scenarios executed and documented in this lab:

| Scenario | What it covers |
|---|---|
| [Windows telemetry tuning](./home-soc-lab/scenarios/Telemetry-tuneing) | Three visibility gaps in Wazuh, why they were there, and the configuration that closed them. |
| [RDP brute force → initial access](./home-soc-lab/scenarios/rdp-brute-force) | A brute force attack against RDP: which rules fire on their own, and which correlation gap stays open. |
| [Post-exploitation over WinRM](./home-soc-lab/scenarios/winrm-post-exploitation) | A quieter pivot, a blocked privilege escalation, and the visibility gaps both brought up. |
| [Phishing → execution → C2](./home-soc-lab/scenarios/phishing-exec-c2) | A full delivery → execution → Command & Control chain: what the SIEM catches, what it misses, and how each gap was closed. |

### [GhostConnect — Incident Report](./incident-reports/ghostconnect)

Full incident report built in Splunk. A user opened a phishing link and ran four files by hand; the attacker had hands-on-keyboard access for three hours, changed the antivirus settings, failed three times to collect and send out data, and left a remote access service running for persistence. Written as a complete report: executive summary, stakeholder impact, timeline, evidence per stage, IOCs, MITRE ATT&CK mapping and containment recommendations.

---

## Stack

**SIEM / detection** — Wazuh · Splunk (SPL) · Microsoft Sentinel (KQL)
**Endpoint telemetry** — Sysmon · Windows Event Logs
**Network** — pfSense · Suricata · Wireshark
**Analysis** — MITRE ATT&CK mapping · threat hunting · log and traffic analysis · incident reporting
**Attacker side (used to generate detections)** — Kali Linux · Sliver C2 · Hydra

---

## Training

- HTB Certified Defensive Security Analyst (CDSA) — in progress
- Labs and writeups in this repository, built and documented from scratch

---

## Contact

- **Email:** thomascyber7@gmail.com
- Open to remote SOC analyst roles.
