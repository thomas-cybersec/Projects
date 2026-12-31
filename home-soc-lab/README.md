# Home SOC Lab

Personal detection lab built in VirtualBox. The goal was to build an environment with real network segmentation, an isolated SIEM and detailed telemetry on Windows endpoints — the way a defensive architecture would be designed in a small company. Not following a tutorial, but building something I can explain and defend in a technical interview.

---

## Stack

| Component | Version | Role |
|---|---|---|
| pfSense | 2.7.2 | Firewall, NAT, segmentation, Suricata host |
| Wazuh | 4.7.5 (All-in-One) | SIEM (Indexer + Manager + Dashboard) |
| Ubuntu Server | 22.04 LTS | Base OS for the SIEM |
| Windows Server | 2025 | Victim endpoint (`SV-WEB-01`) |
| Sysmon | 15.x + SwiftOnSecurity config | Endpoint telemetry |
| Kali Linux | 2024.x | Attacker machine |
| Sliver | `devel` build | Command & Control framework |
| Suricata | pfSense package | Network IDS |

### IP plan

| Segment | Internal network (VBox) | Gateway (pfSense) | Host | IP |
|---|---|---|---|---|
| ATK | `REDKALI` | 192.168.10.1 | Kali Linux (attacker) | 192.168.10.10 |
| DMZ | `REDDMZ` | 192.168.20.1 | Windows Server 2025 (`SV-WEB-01`) | 192.168.20.10 |
| MGMT | `REDMGMT` | 192.168.30.1 | Wazuh 4.7.5 (SIEM) | 192.168.30.10 |
| WAN | — | DHCP | pfSense to the home router (double NAT) | — |

---

## Lab architecture

```
                        Internet (home router)
                                   │
                          ┌────────┴────────┐  Firewall + NAT + Suricata IDS
                          │     pfSense     │
                          │  Default deny   │
                          └────────┬────────┘
          ┌────────────────────────┼──────────────────────────┐
       REDKALI                   REDDMZ                    REDMGMT
     192.168.10.1             192.168.20.1               192.168.30.1
          │                        │                          │
 ┌────────┴─────────┐   ┌──────────┴───────────┐   ┌──────────┴────────┐
 │ Kali Linux       │   │ Windows Server 2025  │   │ Wazuh 4.7.5       │
 │ 192.168.10.10    │   │ 192.168.20.10        │   │ 192.168.30.10     │
 │ (Attacker)       │   │ (Victim / SV-WEB-01) │   │ (SIEM / MGMT)     │
 │ Sliver C2        │   │ Sysmon + Wazuh agent │   │ Ubuntu 22.04      │
 └──────────────────┘   │ Defender / AMSI      │   └───────────────────┘
  Internal net "ATK"    └──────────────────────┘    Internal net "MGMT"
                         Internal net "DMZ"

Beaconing:  WinSrv(20.10) ── HTTPS/443 ──> pfSense ──> Kali(10.10)   [crosses pfSense → visible to Suricata]
Telemetry:  WinSrv(20.10) ── 1514/1515 ──> pfSense ──> Wazuh(30.10)
```

### Traffic allowed between zones

| Source | Destination | Ports | Purpose |
|---|---|---|---|
| ATK | DMZ | 80, 443, 3389 | Simulate external attacks |
| DMZ | MGMT | 1514, 1515 | Wazuh agent telemetry |
| MGMT | Internet | 80, 443 | SIEM updates (controlled outbound) |

Everything else is blocked by default. In particular, **ATK cannot reach MGMT** — the SIEM has to be invisible to the attacker.

---

## Design decisions

**Why the SIEM is isolated, with no free internet access.** My first idea was to put everything on one flat LAN to keep things simple. Reading about incidents where the attacker takes over the SIEM to delete evidence made the reason clear: MGMT only has controlled outbound access on 80/443 for updates, and nothing else. The system that stores the evidence cannot be reachable from the segment where the attack happens.

**Why rules are applied on the source interface, not the destination one.** In pfSense, a rule like "DMZ → MGMT on 1514" is defined on the **DMZ** interface, because that is where the traffic *enters* the firewall. This connects with pfSense being *stateful*: if the agent starts the connection, the reply traffic comes back on its own, with no need for an explicit return rule.

**Why Wazuh All-in-One and not a distributed setup.** For a lab, All-in-One is enough. In production, Indexer / Manager / Dashboard are split into separate nodes for scaling (the Indexer uses a lot of RAM as the EPS grows) and for fault tolerance; the Indexer is normally clustered on at least 3 nodes to keep quorum.

**Why Sysmon with the SwiftOnSecurity config.** Sysmon with no configuration captures nothing useful. The SwiftOnSecurity config is the de facto standard in blue teams because it filters out system noise and keeps the signals that matter, aligned with MITRE ATT&CK. It is one of the first things any analyst starting in a SOC looks at.

---

## What I learned by breaking things

Each entry follows the format I would use to document troubleshooting in a SOC: the symptom I could see, the root cause, the fix, and the lesson I can reuse somewhere else.

### Full Wazuh reset after *configuration drift*

- **Symptom:** the critical daemons would not start (`wazuh-modulesd`, `wazuh-analysisd`, `wazuh-execd`, `wazuh-remoted`) and the dashboard returned HTTP 500.
- **Root cause:** credentials and certificates out of sync between components after an earlier install attempt — *configuration drift* in a tightly coupled stack.
- **Fix:** instead of patching one component at a time, I uninstalled everything and provisioned it again from scratch.
- **Lesson:** in tightly coupled stacks, provisioning again is faster and safer than patching a broken state. It is the *"cattle, not pets"* idea applied to infrastructure.

### `cloud-init` overwriting the network configuration on every reboot

- **Symptom:** the static IP of the SIEM was reset on every reboot.
- **Root cause:** two netplan files living together (one from the installer, one created by `cloud-init`); the `cloud-init` one overwrote the installer's one on every boot.
- **Fix:** I turned off network management in `cloud-init` with `/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg`.
- **Lesson:** when two systems manage the same resource, one of them wins in a way you cannot predict. You have to decide which one has authority.

### *Block private networks* on the pfSense WAN

- **Symptom:** I could not reach the Wazuh dashboard from my own machine on the home LAN.
- **Root cause:** the *"Block private networks"* rule is enabled by default on the pfSense WAN, to stop private ranges being spoofed from the internet. Because pfSense sits behind a double NAT inside my home LAN, that rule was blocking my own legitimate traffic.
- **Fix:** I disabled it **only for the lab**.
- **Lesson:** a default protection is right until the network context changes. In production that rule is critical and is not touched — understanding *why* it is there is what lets you decide when it applies.

### Credential hygiene on the CLI

- **Symptom:** while debugging I typed a password in `curl -u user:pass`, which stays in the bash history in plain text.
- **Root cause:** the inline `user:password` pattern exposes the secret in `~/.bash_history` and in the process table.
- **Fix:** use `curl -u admin` (no password, it asks for it interactively), or load the secret into a variable with `read -s`.
- **Lesson:** a small habit in a lab becomes a reportable incident once the data is real. The reflex is trained before it matters.

---

## Current status

- Wazuh receives Windows Server events in real time.
- Sysmon captures *process create*, *network connection*, *registry value set* and *DNS query*.
- The MITRE ATT&CK module enriches events with mapped techniques (T1078, T1562.001, T1059.001, among others), both on the baseline activity of the system and on the attack scenarios below.
- The whole chain survives a full reboot (services enabled at boot).

---

## Documented detections

Each writeup follows the same path: attack context → telemetry observed (Event IDs / Wazuh rules) → detection logic → ATT&CK mapping.

| Scenario | What it covers |
|---|---|
| [Windows telemetry tuning](scenarios/Telemetry-tuneing) | Three visibility gaps in Wazuh, why they were there, and the configuration that closed them. |
| [RDP brute force → initial access](scenarios/rdp-brute-force) | A brute force attack against RDP from Kali: which rules fire on their own, and which correlation gap stays open. |
| [Post-exploitation over WinRM](scenarios/winrm-post-exploitation) | The next step in the chain: a quieter pivot, a blocked privilege escalation, and the visibility gaps it brought up. |
| [Phishing → execution → C2](scenarios/phishing-exec-c2) | A full delivery → execution → Command & Control chain, seen from the SOC side: what the SIEM catches, what it misses, and how each gap was closed. |

---

## References

- Official Wazuh and pfSense documentation.
- [SwiftOnSecurity Sysmon Config](https://github.com/SwiftOnSecurity/sysmon-config) — de facto standard config.
- [MITRE ATT&CK](https://attack.mitre.org/) — technique mapping.

---

## About this project

I built this lab as part of my path towards blue team / SOC work. Every architecture decision is justified, and the problems I ran into are written down as Lessons Learned. The goal was not to follow a tutorial, but to build an environment I understand in depth and can defend technically.

During the work I used AI assistance (Claude) for technical debugging, for checking architecture decisions and for putting the documentation together. The design decisions and the technical understanding are my own, and can be verified.

---

**Author:** Thomas Coria
