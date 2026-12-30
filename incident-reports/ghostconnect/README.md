# GhostConnect — Incident Report

**Incident ID:** FB-2026-0421-001
**Severity:** High
**Status:** Not contained. The attacker's persistence was still active when the available logs end.
**Affected host:** FB-WKS64.fedbridge.local (10.10.11.142)
**Account:** `FEDBRIDGE\chriskarma`

> All network indicators in this document are defanged (`[.]`, `hxxp`). Do not browse to these addresses.

---

## Executive Summary

On 2026-04-21 at 13:38:25, a user opened a link she received by email on the workstation FB-WKS64. The link downloaded a script file. At 13:40:15, after a few more downloads and a manual extraction, the user ran a second file. That file gave the attacker remote access to the host.

Over the next three hours the attacker checked the system and the domain, changed the antivirus settings, and tried to collect files from the user folders. Those attempts failed. At 16:56:47 he installed a commercial remote access client for persistence. It was still active when the logs end.

### Key Findings

- The attacker got in through a link sent by email. No software vulnerability was used. The whole chain depended on four files the user ran by hand.
- The attacker could not install persistence himself. He left the installer in the Downloads folder and the user ran it 22 minutes later.
- Everything after the initial access used normal Windows programs. The only tool the attacker brought in was the implant.
- The attacker tried three times to collect and send out data. All three failed. The archive was never created and no data left the host.
- Persistence was set up as a service running with system privileges. It was still active when the logs end.

### Immediate Actions

No containment was done. The host was not isolated, the service was not stopped, and the external addresses were not blocked. The only automatic reaction was the antivirus deleting one script at 17:10:28. The only human action in the logs is the forensic evidence collection.

### Stakeholder Impact

| Group | Impact |
|---|---|
| **Customers** | No data breach was found. |
| **Employees** | One user affected, `FEDBRIDGE\chriskarma`. The attacker worked inside her session and read her personal folders. |
| **Business Partners** | No impact was found. |
| **Regulatory Bodies** | No access to personal data was found. With this evidence we cannot say there is a duty to notify. |
| **Internal Teams** | The host is still compromised. It needs containment, eradication and a review of the domain. |
| **Shareholders** | The remote access was still in place when the analysis ended. |

---

## Technical Analysis

### Affected Systems & Data

The attacker did not use any software vulnerability. The user downloaded and ran the files by hand after opening a link sent by email.

**FB-WKS64.fedbridge.local (10.10.11.142)** — Daily-use workstation, used by the domain account `FEDBRIDGE\chriskarma`. The attacker was able to run commands for 3 hours and 18 minutes and could read the whole user profile. He targeted the Documents and Desktop folders, but the collection never finished. The host still has a remote access service installed by the attacker. It points to `bumptobabeco[.]top:8041` and the session is active.

### Evidence Sources & Analysis

On April 21, 2026, a FedBridge user got suspicious after opening a link in her inbox. She then ran a manual antivirus scan, which flagged a persistence installer on her workstation. The first triage showed script execution she did not expect, PowerShell activity, and outbound connections to external servers.

#### Initial compromise

At 13:38:44 the user `chriskarma` downloaded `E-INVITE.vbs` from a link sent by email. When she ran it, the script started PowerShell and tried to pull a second file from Google Drive (`gdrive_download_93330ba7.ps1`). That download did not work. The script then opened Chrome against the same cloud service, and `FileServer.7z` was downloaded to `C:\Users\chriskarma\Downloads`.

![E-INVITE.vbs download and execution](images/01-e-invite-download.png)

The user extracted the archive by hand with `7zg.exe`. That produced `FileServer.exe` in `C:\Users\chriskarma\Downloads\FileServer`, and she ran it with a double click at 13:40:15. This file is the implant. Four seconds later it opened the command and control channel to `100.52.220[.]99`, and it carries a PowerShell engine inside it.

![FileServer.exe extraction and execution](images/02-fileserver-execution.png)

#### Host and domain enumeration

Between 14:10:55 and 14:22:53 the attacker ran a first group of recon commands, every two minutes. He looked at the system, the domain accounts, the local administrators group, the network settings, the open connections, the running processes and the auto-start registry keys. These are the commands we found:

```cmd
systeminfo
net user /domain
net localgroup administrators
ipconfig /all
netstat -ano
tasklist /v
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
```

![First recon batch](images/03-first-recon-batch.png)

#### Tools dropped on the host

After the channel was open, the implant wrote two files into the user profile. The first one, `FileR.exe`, ran at 14:52:52. It loaded .NET libraries and closed 24 seconds later. It made no connections and started no child process. The second one, `AF.exe`, is a public Active Directory query tool with a different name.

![Files dropped by the implant](images/04-tools-dropped.png)

`FileR.exe` looks idle in Sysmon, but it is not. Sysmon logs registry writes (event 13) and renames (event 14), but it does not log reads. The activity of this binary only shows up in the Security log, in the object access events.

Those events show `FileR.exe` reading the `InProcServer32` keys of three COM objects under `HKLM\SOFTWARE\Classes\CLSID`. That key holds the path of the DLL that implements the object, so reading it answers one question: is this COM object registered on this host, and does it point to a real DLL. One of the three is `{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`, which is CMSTPLUA. That is the same object used in the UAC bypass two minutes later.

![FileR.exe reading InProcServer32 keys in the Security log](images/05-filer-registry-reads.png)

This is a check, not a search. Three CLSIDs is not enumeration, since a blind sweep would walk through thousands of keys. The attacker already knew which object he wanted and only confirmed it was available before using it. The rest of the registry reads in that window belong to the .NET runtime starting up and are not attacker activity.

A few minutes later it became clear what `AF.exe` was for. Between 15:00:38 and 15:13:50 the attacker built a batch file, `adf.bat`, writing it line by line with `echo` commands. The script called `AF.exe` four times to dump the computers, the users, the OUs and the groups of the domain into text files. It never ran. `AF.exe` does not appear in any process creation event, and the four output files were never created.

He built the script twice, in two different folders. The second folder is the same one where `AF.exe` is, and the script calls it without a full path. That suggests the first try failed because the file was not found.

![adf.bat built line by line](images/06-adf-bat-construction.png)

#### First try at persistence

While he was preparing that enumeration, the attacker tried to get more privileges. At 14:53:14 he got a full token with a UAC bypass, using an auto-elevated COM object. Two seconds later, from that elevated process, he ran one single PowerShell line with the whole operation in it.

![UAC bypass with auto-elevated COM object](images/07-uac-bypass.png)

That line built the name of the antivirus exclusion cmdlet by adding character codes one by one, instead of writing it in plain text. Then it created `C:\Temp`, downloaded `ScreenConnect.ClientSetup.msi` from `bumptobabeco[.]top` with `curl.exe`, and started it with `msiexec`. The download and the installer call are logged at 14:53:32 and 14:53:58.

It did not work. There is no service installation in that window. The only service registration in the whole incident happens more than two hours later.

![MSI download and msiexec call](images/08-failed-msi-download.png)

#### More recon and evasion

Between 15:15:55 and 15:33:50 the attacker came back with a second group of recon commands, this time at irregular intervals. He listed the open connections with their process, the shared folders and the routing table. He also queried a scheduled task by its exact name, and the permissions of the script that task runs.

![Second recon batch](images/09-second-recon-batch.png)

Between 15:34:24 and 15:41:37 he tried three Windows Defender exclusions. None of them worked. They ran at medium integrity, and the host is protected by a third-party antivirus that these exclusions do not touch.

![Windows Defender exclusion attempts](images/10-defender-exclusions.png)

#### Second channel

At 15:47:31, with no persistence and no stable elevation, the attacker opened a new channel. He downloaded code from `34.228.194[.]206` and ran it straight in memory, without writing it to disk. That PowerShell process stayed alive for 45 minutes. It is the parent of everything the attacker did after this point.

![Second C2 channel opened](images/11-second-channel.png)

From this channel he started `rundll32.exe` with no DLL and no function. The process got no code and did nothing. He also read a file that was already on the host, under `C:\Users\Public`.

![rundll32.exe with no arguments](images/12-rundll32-no-arguments.png)

#### Failed collection and exfiltration

From 16:23 on, the operation got messy. The channel wrote `rs.ps1` into the user temp folder, and two minutes later it sent a base64 command that used it.

![rs.ps1 written and executed](images/13-rs-ps1.png)

At 16:29:11 he tried a reverse shell with a Python interpreter. The connection worked, but no child process was created. The shell he asked for belongs to another operating system and does not exist on Windows.

![Failed reverse shell attempt](images/14-failed-reverse-shell.png)

The next three commands all had the same problem. At 16:29:43 he tried to compress the folders of a user profile that does not exist on the host. He fixed the name 43 seconds later. At 16:31:29 he tried to read the archive, encode it in base64 and send it by POST to `52.59.253[.]168` as plain text. All three commands used the Unix line continuation character. PowerShell does not read it that way, it takes it as one more argument. The archive was never created and we found no data exfiltration.

![Failed compression and exfiltration commands](images/15-failed-exfiltration.png)

#### Persistence

After all those failures, the attacker used the user instead. At 16:33:24 he dropped the ScreenConnect installer in the Downloads folder and stopped working.

![Installer dropped in the Downloads folder](images/16-installer-dropped.png)

22 minutes later, at 16:55:45, the user ran the package with a double click. The parent process in the log is `explorer.exe`. At 16:56:47 the service `ScreenConnect Client (cd62491962869afc)` was registered, with automatic start and `bumptobabeco[.]top:8041` as its destination.

![Persistence service registration](images/17-screenconnect-service.png)

The attacker could not install persistence with his own privileges. The victim installed it for him.

---

## Indicators of Compromise (IoCs)

### Network

| Indicator | Role |
|---|---|
| `52.59.253[.]168` | Delivery of `E-INVITE.vbs`, reverse shell attempt, and destination of the exfiltration attempt |
| `100.52.220[.]99` | Command and control (`FileServer.exe`) |
| `34.228.194[.]206` | Command and control (in-memory PowerShell channel) |
| `86.38.225[.]59` | Persistence channel |
| `bumptobabeco[.]top:8041` | Persistence channel (domain) |

### URLs

```
hxxp://52.59.253[.]168/download_invitee.php
hxxp://52.59.253[.]168/E-INVITE.vbs
hxxps://bumptobabeco[.]top/Bin/ScreenConnect.ClientSetup.msi
hxxp://34.228.194[.]206/f
hxxps://52.59.253[.]168/upload
hxxps://drive.google[.]com/uc?export=download&id=1Yqzl-L-1FGWm4iOwieRFv9zr0urEEGWR
hxxp://100.52.220[.]99/en-us/docs.html
hxxp://100.52.220[.]99/en-us/index.html
hxxp://100.52.220[.]99/en-us/test.html
```

### Files

| File | SHA256 |
|---|---|
| `FileServer.exe` | `B8052FF873F5D6DDDB9D9C07A21BB20DD7E941F32BDC03DB3D53FB94F6F7DA20` |
| `FileR.exe` | `8BAB731AC2F7D015B81C2002F518FFF06EA751A34A711907E80E98CF70B557DB` |
| `FileServer.7z` | `6865026DAE53E9520A7BE75094F05084475B6FA43CE73ECC08DCD1517161CBA2` |
| `E-INVITE.vbs` | *pending verification* |
| `AF.exe` | No hash available. The file never ran. |
| `adf.bat` | No hash available. |
| `rs.ps1` | No hash available. The antivirus deleted it at 17:10:28. |
| `0x001900000002b4b5-36.msi` | No hash available. |

### Host

```
C:\Users\chriskarma\Downloads\E-INVITE.vbs
C:\Users\chriskarma\Downloads\FileServer.7z
C:\Users\chriskarma\Downloads\FileServer\FileServer.exe
C:\Users\chriskarma\Downloads\0x001900000002b4b5-36.msi
C:\Users\chriskarma\AppData\Local\FileR.exe
C:\Users\chriskarma\AppData\Roaming\AF.exe
C:\Users\chriskarma\AppData\Roaming\adf.bat
C:\Users\chriskarma\AppData\Local\Temp\rs.ps1
C:\Windows\Temp\adf.bat
C:\Temp\ScreenConnect.ClientSetup.msi
C:\Users\Public\asp.txt
```

`C:\Users\Public\asp.txt` was read by the attacker; we could not confirm who created it.

**Service name:** `ScreenConnect Client (cd62491962869afc)`

### Behavioral indicators

- `wscript.exe` writing a `.ps1` file and running it with the execution policy bypassed.
- Windows Defender exclusion cmdlets sent through PowerShell.
- Integrity level raised through an auto-elevated COM object.
- `powershell.exe` running with `-nop` and `-w hidden` together.
- A `__PSScriptPolicyTest_*.ps1` file created by a process that is not `powershell.exe`. This means the PowerShell engine runs inside that process instead of being started as a separate program.
- A binary in the user profile reading `InProcServer32` values under `HKLM\SOFTWARE\Classes\CLSID`. Normal applications request COM objects, they do not read the registration keys themselves.

---

## Root Cause Analysis

There was no control over running downloaded files, and that is what let four manual executions carry the whole intrusion. The user is not the root cause. The lure still worked across four executions over three hours, which points to a lack of awareness controls against this kind of delivery.

The first file was downloaded over plain HTTP from a server with only an IP address, and nothing filtered it. It ran from the Downloads folder, a place the user can write to that should not be executable. The PowerShell execution policy was bypassed twice with a command-line flag, which shows it is not a security control. The account could also register services, which a daily-use workstation does not need, and that is what allowed persistence. Outbound traffic had no restriction at all, and no stage of the attack raised an alert.

---

## Technical Timeline

### Reconnaissance

We found no recon against the infrastructure before the attack. The Suricata logs and the telemetry of the four monitored hosts show no contact with `52.59.253[.]168` before 13:38:24. The first event is the connection to the decoy page the attacker sent.

### Initial Compromise

**2026-04-21 13:38:25** — A FedBridge employee clicked a link she received by email in Outlook, on the workstation FB-WKS64. Chrome opened a decoy page on `52.59.253[.]168` and downloaded the script `E-INVITE.vbs`. She ran it by hand, and the script pulled a compressed second stage from a cloud storage service, which she then extracted. At 13:40:15 she ran `FileServer.exe` with a double click, and that gave the attacker his foothold on the system.

### C2 Communications

**2026-04-21 13:40:19** — The implant `FileServer.exe` started talking to `100.52.220[.]99` on port 80 from FB-WKS64. The contact continued through the whole intrusion at irregular intervals. The network sensor logged 121 requests over three paths that look like corporate documentation pages. All of them carry the same fixed parameter value, which works as a session ID.

**2026-04-21 15:47:31** — The implant downloaded code from `34.228.194[.]206` and ran it in memory, opening a second channel next to the first one. This channel stayed alive for 45 minutes and is the parent of everything that came after, including the exfiltration attempt and the remote access install.

**2026-04-21 16:29:11** — A reverse shell was attempted to `52.59.253[.]168` on port 4444. The connection worked but no child process was created. The interpreter the attacker asked for belongs to another operating system and does not exist here.

### Enumeration

**2026-04-21 14:10:55 – 14:22:53** — On FB-WKS64 the attacker listed the system, the domain accounts, the local administrators group, the network settings, the open connections, the running processes and the auto-start registry keys.

**2026-04-21 15:15:55 – 15:33:50** — On FB-WKS64 the attacker built a batch file, `adf.bat`, writing it line by line. The script called a directory query tool to dump the computers, the users, the OUs and the groups of the domain into text files. We found no execution of it. The tool does not appear in any process creation event and the output files were never created.

### Lateral Movement

We found no lateral movement. The telemetry of the other three monitored hosts shows no logons, no remote process creation and no connection coming from FB-WKS64 during this period. The domain enumeration the attacker prepared never ran, and he did not touch any credentials.

### Data Access & Exfiltration

The attacker tried to collect and send out the Documents and Desktop folders of the compromised profile on FB-WKS64. He wanted to compress them and send them base64 encoded to `52.59.253[.]168`.

It did not work. The compress and send commands used the Unix line continuation character, which PowerShell does not read that way. The archive was never created and we found no data exfiltration.

### Malware Deployment or Activity

The implant `FileServer.exe` dropped two more files in the user profile. `FileR.exe` read the `InProcServer32` keys of three COM objects, one of them the CMSTPLUA object used in the UAC bypass two minutes later, so its role was to confirm those objects were registered on the host. `AF.exe` is a public directory query tool with a different name. The implant also ran the PowerShell engine inside its own process, so it did not create process creation events.

For evasion he used a UAC bypass with an auto-elevated COM object, plus three Windows Defender exclusions that had no effect. They ran at medium integrity, and the host uses a third-party antivirus.

Persistence was set up with ScreenConnect, a commercial remote access client. The C2 channel dropped the installer `0x001900000002b4b5-36.msi` in the Downloads folder, the user ran it, and the service was registered pointing to `bumptobabeco[.]top:8041`.

### Containment Times

We found no containment actions in the scope of this investigation. When the available logs end, the remote access service was still registered on FB-WKS64 with an active session to the external server.

### Eradication Times

**2026-04-21 17:10:28** — The antivirus on the host deleted the script `rs.ps1` on its own. This is the automatic response of the security software, not an action by the response team. We found no other eradication. The rest of the attacker files were still on the system when the logs end.

### Recovery Times

We found no recovery actions in the scope of this investigation.

---

## Nature of the Attack

This intrusion used no software vulnerability. Every stage after the initial access used normal Windows programs, and the only tool the attacker brought in was the implant. Below are the techniques we saw and what they tell us about how he works.

### The implant runs PowerShell inside itself

`FileServer.exe` came out of `FileServer.7z`, which the user extracted by hand with `7zg.exe`, and the user ran it herself. From that point the C2 channel was open. At 14:52:50 the process wrote a `__PSScriptPolicyTest_*.ps1` file. PowerShell creates that file when it checks the execution policy, and normally `powershell.exe` is the one that writes it. Here `FileServer.exe` wrote it. That means the implant carries a PowerShell engine inside its own process, so it never starts the interpreter and never creates the process events we would look for.

![PSScriptPolicyTest written by FileServer.exe](images/18-psscriptpolicytest.png)

The difference with the attacker himself is clear. The implant avoids leaving traces, but all the recon ran as separate processes, and every one of them is in the logs.

### Hiding the name of the command

The attacker came prepared. Before the bypass, `FileR.exe` checked that the COM object he wanted was registered on this host. He did not look for a way to elevate, he confirmed the one he already had in mind.

At 14:53:14 the attacker got high integrity with an auto-elevated COM object, and the token ended up in `dllhost.exe`. From that process he ran PowerShell to add a Windows Defender exclusion for `.exe` files. The name of the cmdlet, `Add-MpPreference`, is not in the command line. He built it character by character with `[char]`, so a detection rule looking for that string will not find it. Then he downloaded the ScreenConnect installer from `bumptobabeco[.]top`. The download finished. The install did not.

![Cmdlet obfuscated with char concatenation](images/19-obfuscated-cmdlet.png)

### The attacker used the victim to install persistence

That failure shows the pattern of the whole intrusion. He tried to install the remote access client twice. The first time, at 14:53:16, he ran it from a high integrity process and no service was registered. The second time he did not run it at all. At 16:33:24 he dropped the installer in the Downloads folder and stopped working. 22 minutes later the user ran it, and the service was registered as LocalSystem.

So the attacker did not have, or could not use, enough privileges to set up his own persistence. He used the victim to do it for him.

### Unix commands on a Windows host

The attacker used Unix syntax on a Windows host four times. The first one is the reverse shell, which asked for `/bin/sh`. The connection worked but no child process was created, so he never got a shell. The other three are two compress commands and the upload. All of them used the bash line continuation character `\` and PowerShell takes it as one more argument. The three commands failed. The archive was never created and no data left the host.

![Unix syntax in PowerShell commands](images/20-unix-syntax.png)

Together these mistakes look like an operator reusing a template built for another platform, without adapting it to the target.

### Attribution

We did not find enough to link this activity to a known actor. The infrastructure, the use of a commercial remote access client and a public enumeration tool are common in many intrusions, and on their own they do not support attribution.

---

## MITRE ATT&CK

| Tactic | Technique | ID | Evidence |
|---|---|---|---|
| Initial Access | Phishing: Spearphishing Link | T1566.002 | `olk.exe` starts `chrome.exe --single-argument` to `52.59.253[.]168/download_invitee.php` (13:38:25) |
| Execution | User Execution: Malicious File | T1204.002 | User runs `E-INVITE.vbs` (13:38:52) and `FileServer.exe` (13:40:15), parent `explorer.exe` |
| Execution | Command and Scripting Interpreter: Visual Basic | T1059.005 | `E-INVITE.vbs` writes and runs `gdrive_download_93330ba7.ps1` |
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 | `-NoProfile -ExecutionPolicy Bypass` (13:38:52); `IEX downloadstring` to `34.228.194[.]206:80/f` (15:47:31) |
| Defense Evasion | Indicator Removal: File Deletion | T1070.004 | `E-INVITE.vbs` deletes `gdrive_download_93330ba7.ps1` eleven seconds after running it (13:39:03) |
| Privilege Escalation | Abuse Elevation Control Mechanism: Bypass UAC | T1548.002 | Auto-elevated CMSTPLUA COM object `{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`; token in `dllhost.exe` (14:53:14) |
| Defense Evasion | Impair Defenses: Disable or Modify Tools | T1562.001 | `Add-MpPreference` exclusions (14:53:16 and 15:34:24–15:41:37) |
| Defense Evasion | Obfuscated Files or Information | T1027 | Cmdlet name built with `[char]` concatenation |
| Defense Evasion | System Binary Proxy Execution: Msiexec | T1218.007 | `msiexec /i` on the ScreenConnect installer (16:55:45) |
| Discovery | System Information Discovery | T1082 | Two recon batches: 14:10:55–14:22:53 and 15:15:55–15:33:50 |
| Discovery | Query Registry | T1012 | `FileR.exe` reads the `InProcServer32` keys of three CLSIDs, including CMSTPLUA (14:53:14) |
| Discovery | Account Discovery: Domain Account | T1087.002 | `adf.bat` calls `AF.exe` for users, computers, OUs and groups (15:00:38–15:13:50), never executed |
| Command and Control | Application Layer Protocol: Web Protocols | T1071.001 | 121 requests to `100.52.220[.]99:80` over `/en-us/{docs,index,test}.html` at irregular intervals |
| Command and Control | Ingress Tool Transfer | T1105 | `curl.exe` downloads the MSI from `bumptobabeco[.]top` (14:53:35) |
| Persistence | Create or Modify System Process: Windows Service | T1543.003 | Service `ScreenConnect Client (cd62491962869afc)`, automatic start, LocalSystem (16:56:47) |
| Collection | Archive Collected Data: Archive via Utility | T1560.001 | `Compress-Archive` on Documents and Desktop (16:30:26), failed |
| Exfiltration | Exfiltration Over C2 Channel | T1041 | POST to `hxxps://52.59.253[.]168/upload` (16:31:29), failed |

---

## Annex A — Technical Timeline

*All times are UTC.*

| Time | Activity |
|---|---|
| 13:38:25 | The user opens the decoy page `/download_invitee.php`. `olk.exe` starts `chrome.exe` with the URL as a single argument. |
| 13:38:44 | `E-INVITE.vbs` is written to the Downloads folder on FB-WKS64, with its Zone.Identifier stream. |
| 13:38:52 | The user runs `E-INVITE.vbs` with a double click. The parent process is `explorer.exe`. |
| 13:38:52 | `E-INVITE.vbs` writes `gdrive_download_93330ba7.ps1` in `AppData\Local\Temp`. |
| 13:38:52 | `E-INVITE.vbs` runs that script with `-NoProfile -ExecutionPolicy Bypass`. |
| 13:39:03 | `E-INVITE.vbs` deletes `gdrive_download_93330ba7.ps1`. |
| 13:39:04 | `E-INVITE.vbs` starts `chrome.exe` against a Google Drive URL. |
| 13:39:32 | `FileServer.7z` is downloaded from `drive.usercontent.google[.]com`. |
| 13:39:46 | `explorer.exe` starts `7zg.exe`. The user extracts `Downloads\FileServer\FileServer.exe` by hand. |
| 13:40:15 | The user runs `FileServer.exe` with a double click. |
| 13:40:19 | `FileServer.exe` starts beaconing to `100.52.220[.]99:80` with jitter. 121 requests are logged during the intrusion. |
| 14:04:52 | `FileServer.exe` writes `FileR.exe` in `AppData\Local`. |
| 14:10:55 – 14:22:53 | First recon batch on FB-WKS64, every two minutes: system, domain accounts, local administrators group and network settings. |
| 14:32:41 | `FileServer.exe` writes `AF.exe` in `AppData\Roaming`. |
| 14:52:50 | `FileServer.exe` writes `__PSScriptPolicyTest_c0fatm2x.ide.ps1`. This shows it runs the PowerShell engine inside its own process. |
| 14:52:52 – 14:53:16 | `FileR.exe` runs, loads several DLLs and closes 24 seconds later (Event ID 5). It makes no connections and starts no child process. |
| 14:53:14 | `FileR.exe` reads the `InProcServer32` keys of three COM objects under `HKLM\SOFTWARE\Classes\CLSID`, one of them `{3E5FC7F9-9A51-4367-9063-A120244FBEC7}` (CMSTPLUA). Visible only in the Security log, as Sysmon does not log registry reads. |
| 14:53:14 | Privilege escalation with a UAC bypass (auto-elevated CMSTPLUA COM object, CLSID `{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`). `dllhost.exe` is created with a full token. |
| 14:53:16 | Elevated `powershell.exe` (child of `dllhost.exe`) sends a Defender exclusion and downloads ScreenConnect. No service registration is logged. |
| 15:00:38 – 15:04:13 | `C:\Windows\Temp\adf.bat` is built with `echo` commands, line by line. |
| 15:04:44 | A `cd` command is sent through the C2 channel. It has no effect on the execution context. |
| 15:09:15 – 15:13:50 | The same script is built again in `C:\Users\chriskarma\AppData\Roaming\adf.bat`. |
| 15:15:55 – 15:33:50 | Second recon batch on FB-WKS64, at irregular intervals. It partly repeats the first one. |
| 15:18:17 | The scheduled task `vulntask` is queried by name. |
| 15:20:23 | The permissions of `c:\tasks\schtask.bat` are checked. |
| 15:34:24 – 15:41:37 | Three Windows Defender exclusion attempts. None of them work: the process is at medium integrity. |
| 15:47:31 | Code is downloaded from `hxxp://34.228.194[.]206:80/f` and run in memory. This opens a second channel. |
| 16:18:44 | `rundll32.exe` is started with no arguments. The process gets no code and does nothing. |
| 16:20:47 | The content of `C:\Users\Public\asp.txt` is read. |
| 16:23:00 | The second channel writes `rs.ps1` in `AppData\Local\Temp`. |
| 16:25:02 | A base64 PowerShell command that uses `rs.ps1` is sent (`-nop -exec bypass -EncodedCommand`). |
| 16:29:11 | Failed reverse shell attempt to `52.59.253[.]168:4444`. The connection works but no child process is created. |
| 16:29:43 | `Compress-Archive` is run against the profile of a user that does not exist on the host. The command fails. |
| 16:30:26 | `Compress-Archive` is run again on the Documents and Desktop folders of `chriskarma`. The command fails and the archive is never created. |
| 16:31:29 | An upload of the archive in base64 is attempted by POST to `hxxps://52.59.253[.]168/upload`. The command fails. |
| 16:33:24 | The second channel writes `0x001900000002b4b5-36.msi` in the Downloads folder. The attacker stops working. |
| 16:55:45 | The user runs the installer with a double click. The parent process is `explorer.exe`. |
| 16:56:47 | The service `ScreenConnect Client (cd62491962869afc)` is registered, with automatic start, running as LocalSystem, pointing to `bumptobabeco[.]top:8041`. |
| 17:10:28 | The antivirus deletes `rs.ps1`. |
