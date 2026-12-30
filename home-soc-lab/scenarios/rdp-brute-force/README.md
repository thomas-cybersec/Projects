# RDP Brute Force → Initial Access — Detection Analysis

> A brute force attack against RDP from Kali, caught by Wazuh: which rules fire on their own, and which correlation gap stays open.

A brute force attack against the Windows Server RDP service using Hydra with a controlled wordlist, launched from the ATK zone (Kali Linux) against the endpoint in the DMZ, and analyzed from the SIEM (Wazuh) in the MGMT zone. Wazuh caught both the brute force pattern and the successful logon that followed, and mapped them to MITRE ATT&CK on its own. The analysis also turns up a second gap: there is no default rule that links *brute force + a successful logon by the same user*, so that one needs a custom rule.

The attack crosses the lab from ATK to DMZ; the [architecture and the firewall rules that allow it](https://github.com/thomas-cybersec/Projects/tree/main/home-soc-lab) are documented in the base repo.

---

## Executive summary

**Result:** the attack found a valid credential, and Wazuh caught both the brute force pattern and the successful logon that followed, mapping everything to MITRE ATT&CK automatically. One gap came up along the way: Wazuh's default rules do not connect a brute force with a later successful logon by the same user. Linking those two needs a custom rule.

## MITRE ATT&CK mapping

| Technique | Name | Tactic |
|---|---|---|
| T1110.001 | Brute Force: Password Guessing | Credential Access |
| T1021.001 | Remote Services: Remote Desktop Protocol | Lateral Movement |
| T1078 | Valid Accounts | Defense Evasion / Persistence / Privilege Escalation / Initial Access |

## Lab setup

**1. Turning RDP on in Windows Server**

- System Properties → Remote → "Allow remote connections to this computer".
- NLA was turned off on purpose so Hydra could authenticate (in production NLA must stay on).

**2. Creating a decoy user**

A local user called `soporte` was created with a weak password (`Password123`) through PowerShell, and added to the Remote Desktop Users group.

**3. Checking that logons are audited**

![Captura 01](img/01-rdp-config-windows.png)

*The user confirmed in the RDP group.*

Confirmed: "Logon" is set to "Success and Failure". Without this, Windows would not write Event ID 4625 at all and the attack would be invisible.

## Running the attack

**Wordlist used:**

```
123456
password
admin
qwerty
welcome
letmein
Password123    ← the user's real password
admin123
P@ssw0rd
```

**Hydra command:**

```bash
hydra -t 2 -V -f -l soporte -P /home/kali/wordlist-lab.txt rdp://192.168.20.10
```

### Hydra output

![Captura 02](img/02-hydra-bruteforce-exitosa.png)

**Result:**

```
[3389][rdp] host: 192.168.20.10   login: soporte   password: Password123
[STATUS] attack finished for 192.168.20.10 (valid pair found)
1 of 1 target successfully completed, 1 valid password found
```

Hydra found the password on attempt 8 out of 11.

## Analysis in Wazuh

### Phase 1 — catching the brute force

A run of individual alerts, plus one grouped alert from correlation.

**Individual alerts — Rule 60122 (level 5):**

- Description: *"Logon failure - Unknown user or bad password"*
- Each one matches a Windows Event ID 4625.
- They map to T1078 and T1531.

![Captura 03](img/03-wazuh-cascada-failed-logons.png)

*The run of failed logons.*

**Grouped alert — Rule 60204 (level 10):**

- Description: *"Multiple Windows logon failures"*
- MITRE mapping: **T1110 — Brute Force**.
- Tactic: Credential Access.

This is the key detection: Wazuh **correlates** several failures from the same user inside a short time window and raises a high-level alert. That is the difference between having logs and having a SIEM.

![Captura 04](img/04-wazuh-alerta-correlacion-bruteforce.png)

*The level 10 correlation alert.*

### Phase 2 — catching the successful logon

**Rule 92657 (level 6):**

- Description: *"Successful Remote Logon Detected - User:\soporte - NTLM authentication, possible pass-the-hash attack - Possible RDP connection. Verify that kali is allowed to perform RDP connections"*
- MITRE mapping: T1550.002, T1078.002, T1021.001.

Analyst notes:

1. Wazuh offers "**possible pass-the-hash attack**" as one of several options. **That one is ruled out here:** the brute force alert just before it (rule 60204) shows the attacker used a password he guessed, not a stolen hash. In a real incident, this is the reasoning an analyst follows to label the technique correctly. The last screenshot in this section shows it.
2. The alert names the source machine directly ("kali"), which shows how much context the Sysmon and Windows logs add to an event.

![Captura 05](img/05-wazuh-logon-exitoso-detectado.png)

*The successful logon, detected.*

### Phase 3 — looking at the raw event

Expanding the event in Wazuh to check the fields that matter:

| Field | Value | Meaning |
|---|---|---|
| `data.win.eventdata.ipAddress` | 192.168.10.10 | Source IP of the logon (Kali) |
| `data.win.eventdata.workstationName` | kali | Source hostname |
| `data.win.eventdata.targetUserName` | soporte | Compromised user |
| `data.win.eventdata.logonType` | 10 | RemoteInteractive (RDP) |
| `data.win.eventdata.authenticationPackageName` | NTLM | Authentication protocol |

`logonType: 10` confirms the access came over RDP. NTLM as the package name is normal for local logons with no Active Directory.

![Captura 06](img/06-wazuh-evento-detalle.png)

*The raw event in detail.*

### MITRE overview

![Captura 07](img/07-wazuh-mitre-dashboard.png)

## Kill chain reconstruction

| Phase | MITRE technique | Evidence | Wazuh level |
|---|---|---|---|
| 1. Brute force attempt | T1110.001 | Run of Rule 60122 (Event ID 4625) | 5 (each) |
| 2. Brute force detection | T1110 | Rule 60204 (grouped by correlation) | **10** |
| 3. Successful initial access | T1078, T1021.001 | Rule 92657 (Event ID 4624, logonType 10) | 6 |
| 4. Option ruled out | T1550.002 (PtH) | Mentioned in rule 92657 | N/A |

---

## Mitigation — how to stop this attack in production

The lab was set up on purpose with conditions that favour the attacker (NLA off, a weak password, no lockout policy) so the whole detection chain could be watched. In a real environment none of those conditions would exist. This section covers the controls that would have stopped or caught this attack much earlier.

### 1. Reduce the attack surface

**Do not expose RDP directly.** The most effective control is removing the way in. In production, RDP should not be reachable from any untrusted network. The standard options are:

- Access through a corporate **VPN** (the attacker needs valid VPN credentials first, ideally with MFA).
- Access through a **jump host or bastion**, with every RDP connection going through one audited point.
- **Just-in-Time access** (JIT): the RDP port only opens while an administrator asks for it, and closes again on its own.

In this lab, ATK → DMZ:3389 was allowed on purpose, to stand in for an attacker already inside the network or an RDP service exposed by mistake.

### 2. Harden authentication

**Turn on Network Level Authentication (NLA).** It makes the client authenticate *before* the full RDP session is set up. That makes brute force much more expensive, because every attempt has to complete the authentication handshake. In the lab it was turned off on purpose.

**Multi-Factor Authentication (MFA).** Tools like Duo, Azure MFA or a RADIUS server with a second factor make password brute force almost pointless: even if the attacker guesses the password, he cannot finish the logon without the second factor.

**A strong password policy.** At least 14 characters, real complexity (not `Password123`), sensible rotation, and checking passwords against known breach lists (for example through a HaveIBeenPwned integration).

### 3. Account lockout and throttling

**Account Lockout Policy.** Set through GPO on Windows (`Computer Configuration → Policies → Windows Settings → Security Settings → Account Policies → Account Lockout Policy`). Reasonable values:

- *Account lockout threshold:* 5 failed attempts.
- *Account lockout duration:* 15 minutes (or manual).
- *Reset account lockout counter after:* 15 minutes.

In this scenario there was no lockout, so Hydra tried 11 passwords in a row with nothing slowing it down. With a basic policy the attack would have been blocked on attempt 6, and the account would have been useless to the attacker.

**Worth noting:** aggressive lockouts can become a denial of service (an attacker locks real accounts on purpose). The right balance is a short temporary lockout plus early alerts to the SOC.

### 4. Lower the risk from compromised accounts

**Least privilege.** The compromised user (`soporte`) was a local account. In production, accounts with RDP access should:

- Not have local administrator rights unless there is a clear reason.
- Be managed centrally (Active Directory) so there is full visibility.
- Belong to audited groups, not a generic RDP access group.

**Separate accounts for remote administration.** Keep day-to-day accounts apart from admin accounts, ideally with tiered access (Microsoft's Tier 0/1/2 model). An admin account should never be used for everyday work.

### 5. Detection and proactive response

**Earlier alerts in the SOC.** The brute force was caught *after* several failed attempts. In production, the rules should fire sooner:

- A medium-level alert at 3-5 failures from the same user in under a minute.
- A critical alert at 10 or more failures, or failures coming from several source IPs.
- Correlation: a brute force followed by a successful logon means a confirmed compromised credential. This is the custom rule named in the gap above.

**A response playbook.** A mature SOC has a written procedure: find the source IP → block it on the firewall → reset the target user's password → review that user's later access for lateral movement.

**Threat intelligence.** Known brute force source IPs (from threat intel feeds) can be blocked ahead of time. Wazuh supports feed integration through CDB lists.

### 6. Limit what a compromised account can do

Even once the attacker has the password, some controls limit what he can do inside:

- **Logon time restrictions.** If the `soporte` account should only sign in between 9 and 18, a logon at 3 AM raises an alert.
- **Restriction by source IP or machine.** GPO or policies that limit where each account can sign in from.
- **Conditional Access** (in cloud-integrated environments): block logins from unexpected countries or unknown devices.

### Summary table: controls that apply

| Layer | Control | Effect on this attack |
|---|---|---|
| Network | RDP only through VPN / jump host | The attacker cannot even try |
| Network | Firewall + GeoIP blocking | Filters out unexpected sources |
| Authentication | MFA | Password brute force stops mattering |
| Authentication | NLA on | Makes every attempt more expensive |
| Policy | Account lockout | Stops the attack after N failures |
| Policy | Strong passwords | `Password123` would not exist |
| Identity | Least privilege | Limits the damage from a compromise |
| Detection | Early SIEM alerts | The SOC steps in sooner |
| Response | Written playbook | Consistent, fast action |
| Identity | Logon restrictions | Catches unusual use of the account |

### The lesson on layered defense

No single control is enough. A real attacker can get past any one of them: he phishes the MFA code, finds an account with no lockout, locates the jump host. **Effective defense stacks several controls** in layers, so the attacker has to get past all of them to succeed. That is defense in depth in practice: every layer in the table above works on its own, and together they make the attack far more expensive to pull off.

---

**Author:** Thomas
**Environment:** Home SOC Lab v1 — pfSense / Wazuh / Windows Server / Kali
