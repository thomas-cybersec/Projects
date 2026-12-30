# Wazuh Windows Telemetry Tuning — Closing Visibility Gaps

> Three visibility gaps in Wazuh, why they existed, and the code that closed them.

The three blind spots identified in the [WinRM post-exploitation scenario](https://github.com/thomas-cybersec/Projects/tree/main/home-soc-lab/scenarios/winrm-post-exploitation) turned out not to be misconfigurations, but conservative decisions in the default installs of Wazuh and SwiftOnSecurity, which favour initial stability over telemetry depth. This document covers what was changed in each case, the code written to close the gap, and the technical limitations — not obvious ones — that surfaced along the way.

The changes apply to the Wazuh stack and the Windows endpoints defined in the [lab architecture](https://github.com/thomas-cybersec/Projects/tree/main/home-soc-lab).

---

## The underlying problem

During the scenario, an attack was **blocked by Microsoft Defender**, but the SOC received no alert at all: the Wazuh agent was not subscribed to the channel where Defender logs that block. Prevention worked; detection failed. Prevention without detection is a blind wall — an attacker can iterate until he evades the signature and the defensive team never finds out. The same pattern (telemetry that exists but is not collected, or is collected but has no rule to raise it to an alert) repeated in the in-memory PowerShell activity and in the outbound network connections.

---

## Gap 1 — Microsoft Defender channel

Defender blocked the attack and logged it locally (Event ID 1117), but the agent was not subscribed to the `Windows Defender/Operational` channel, so that event never reached the SOC. **No custom rule is needed**: subscribing the channel in the agent's `ossec.conf` is enough. Once subscribed, Wazuh's **built-in** rules 62124 (level 3) and 62123 (level 12) fire on their own.

```xml
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

---

## Gap 2 — PowerShell script-block logging

In-process cmdlets such as `Get-LocalUser` do not create a child process visible to Sysmon, and PowerShell does not log its own code by default: the enumeration stayed invisible. Closing this gap took two parts.

First, enable **Event ID 4104** (script-block logging) in the Windows registry:

```powershell
$regPath = "HKLM:\SOFTWARE\Wow6432Node\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $regPath -Force | Out-Null
New-ItemProperty -Path $regPath -Name "EnableScriptBlockLogging" -Value 1 -PropertyType DWORD -Force
```

Second — and this is where the actual SOC engineering work is — **the only two custom rules in the project**, in `local_rules.xml` (both inside the same `<group name="local,windows,powershell,">` block).

Rule **100100** detects by **content**: it looks for remote download strings inside the script text.

```xml
<rule id="100100" level="10">
  <if_sid>91802</if_sid>
  <field name="win.eventdata.scriptBlockText" type="pcre2">(?i)DownloadString|IEX|Invoke-Expression</field>
  <description>PowerShell: remote download detected via DownloadString</description>
  <mitre>
    <id>T1059.001</id>
    <id>T1105</id>
  </mitre>
</rule>
```

Rule **100102** detects by **metadata**: any process whose parent is `wsmprovhost.exe`, that is, activity originating in a WinRM session.

```xml
<rule id="100102" level="10">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.parentImage" type="pcre2">(?i)wsmprovhost\.exe</field>
  <description>PowerShell running from a remote WinRM session - possible lateral movement</description>
  <mitre>
    <id>T1021.006</id>
    <id>T1059.001</id>
  </mitre>
</rule>
```

The difference between the two is the central idea of the project: 100100 looks at the **content** of the script (fragile — it gets truncated or obfuscated) and 100102 looks at a **metadata field** that always arrives complete (robust). They complement each other: one guarantees the detection, the other supplies the detail of what was attempted.

---

## Gap 3 — Sysmon EID 3 (Network Connect)

The SwiftOnSecurity config had NetworkConnect filtered out, so outbound downloads produced no telemetry. **This one needs no custom rule either**: closing it means reconfiguring Sysmon and **rebooting the host** (the service runs as a *protected process* and does not accept `Restart-Service`).

```powershell
C:\Windows\Sysmon64.exe -c C:\sysmonconfig.xml
Restart-Computer -Force
```

An important finding: EID 3 turned out to be **unreliable for WinRM**. In remote sessions the processes are so short-lived that Sysmon cannot associate process information with them and drops the event. For that reason, real detection of WinRM activity **does not rely on EID 3**, but on Sysmon EID 1 through rule 100102 from Gap 2. What Gap 3 contributed, above all, was the lesson of why EID 3 was not enough.

---

## Consolidated coverage

Detection status before and after the three changes, with the mechanism responsible in each case:

| Attack activity | Before | After | Gap / mechanism |
|---|---|---|---|
| AMSI / Defender block | Invisible to the SOC | Level 12 alert (built-in rules 62123 / 62124) | Gap 1 — channel subscription |
| Enumeration and execution over WinRM (`whoami`, `Get-LocalUser`) | Invisible to the SOC | Level 10 alert (rule 100102) | Gap 2 — `parentImage` metadata |
| In-memory remote download (`IEX` / `DownloadString`) | Only Defender saw it | Level 10 alert (rule 100100) ¹ | Gap 2 — `scriptBlockText` content |
| Outbound connections from the endpoint | Not captured | Sysmon EID 3 visible ² | Gap 3 — Sysmon reconfiguration |

¹ Fails if the script exceeds ~64 KB (see Limitations). &nbsp; ² Inconsistent in WinRM sessions; reliable coverage comes from EID 1.

---

## Technical limitations discovered

What sets this work apart is not the configuration itself, but the real limits that surfaced when validating it end to end:

- **The Wazuh manager's 65,535-byte limit.** Any event larger than that is silently truncated ([issue #17689](https://github.com/wazuh/wazuh/issues/17689)). Scripts such as PowerUp.ps1 (~600 KB) exceed that limit by an order of magnitude, and a rule that depends on the full content (like 100100) can fail with no warning. This is an architectural limitation, not a flag: the right answer is to design rules that do not depend on the complete content — exactly what 100102 does.
- **Sysmon EID 3 requires a reboot and is inconsistent with short-lived processes.** The service runs as a *protected process* (it cannot be restarted without a full reboot), and in WinRM sessions the processes are so short that Sysmon often fails to associate information with them and drops the event. Conclusion: EID 3 is inadequate as the only source for detecting lateral movement over WinRM; reliable coverage combines Sysmon EID 1 (`parentImage=wsmprovhost.exe`) with Windows Event 5156.

---

## Lessons

1. **Enabling a source is not the same as having detection.** Each gap needed two steps: turn the telemetry on *and* verify or write the rule that raises it to an alert. Documenting the first without the second makes for a misleading portfolio.
2. **Metadata-based detection beats content-based detection.** Event metadata (`parentImage`, `processName`, `severity`) always arrives complete; content can be truncated, obfuscated, or missing altogether.
3. **Documenting limitations is worth more than hiding them.** The 64 KB limit and the inconsistency of EID 3 are real detection failures that most analysts are unaware of. Naming them explicitly is what separates "I configured things" from "I understand where and how detection can fail".
4. **Real validation means a real event.** `wazuh-logtest` validates syntax, not semantics; only an event reproduced end to end confirms that a rule works.

---

*Part of the [Home SOC Lab](../../). Related scenario: [Windows post-exploitation over WinRM](../../scenarios/winrm-post-exploitation/). The full technical version — with exact commands, troubleshooting and rollback procedures — is kept as a reproducible reference.*
