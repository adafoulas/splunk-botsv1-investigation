# Incident Report: Cerber Ransomware on we8105desk

| | |
|---|---|
| **Dataset** | Splunk Boss of the SOC v1 (BOTSv1), `index=botsv1` |
| **Organization** | Wayne Enterprises (fictional) |
| **Date of incident** | August 24, 2016 |
| **Affected assets** | Bob Smith's Windows 10 workstation `we8105desk` (`192.168.250.100`); file server `192.168.250.20` |
| **Malware** | Cerber ransomware |
| **Analyst** | Alex Dafoulas |
| **Severity** | Critical: files encrypted on a workstation **and** on a shared file server |

---

## 1. Executive Summary

On August 24, 2016, Bob Smith's workstation was infected with Cerber ransomware. A USB drive named `MIRANDA_PRI` was plugged into the workstation, and Bob opened a macro-enabled Word document from it (`Miranda_Tate_unveiled.dotm`), which launched a hidden malicious script. The script downloaded the ransomware from an outside website. The ransomware code was hidden inside a file that looked like an image. It encrypted at least 406 text files in Bob's user profile and 257 PDF files on a shared company file server, so the impact reaches beyond one employee. The workstation should be rebuilt, the file server's data restored from backup, and USB and script controls tightened to prevent a repeat.

## 2. Lab Environment

The investigation was done in my own Splunk Enterprise home lab with the BOTSv1 dataset loaded. See [setup.md](../setup.md) for how it was built.

**Data sources used:**

| Sourcetype | What it gave me |
|---|---|
| `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Process creation (command lines, parent/child processes) and file activity on the workstation |
| `WinRegistry` | USB device history |
| `stream:dns` | Domain lookups from the workstation |
| `stream:http` | Web requests from the workstation (the ransomware download) |
| `stream:smb` | File-sharing traffic between the workstation and servers |
| `WinEventLog:Security` | File-share access on the file server (EventCode 5145) |
| `suricata` | IDS alerts and HTTP downloads |

## 3. Methodology

I followed the **Cyber Kill Chain** to put events in order and mapped findings to **MITRE ATT&CK** (Section 7). For each question I started by identifying the host and IP, then moved between data sources: network (DNS, HTTP, SMB), endpoint (Sysmon, registry) and server logs, so each part of the attack was backed by the log source that would record it.

## 4. Investigation Walkthrough

### 4.1 Identify the infected host's IP address

```spl
index=botsv1 UtcTime=2016-08-24* we8105desk
```

This returned over 100,000 events. In the `src_ip` field, **`192.168.250.100`** accounted for 99.649% of them.

**Finding:** `we8105desk` = `192.168.250.100`.

### 4.2 Confirm the infection with IDS alerts

```spl
index=botsv1 sourcetype=suricata alert.signature="*Cerber*"
| stats count by alert.signature, alert.signature_id
| sort count
```

Three different Cerber signatures fired. The one that fired the fewest times (once) was **ETPRO TROJAN Ransomware/Cerber Checkin 2**, signature ID **`2816763`**, at 16:49:24.

| Signature | SID | First seen |
|---|---|---|
| ETPRO TROJAN Ransomware/Cerber Checkin 2 | 2816763 | 16:49:24 |
| ETPRO TROJAN Ransomware/Cerber Checkin Error ICMP Response (from `85.93.4.54` and `85.93.43.236`) | 2816764 | 16:49:25 |
| ETPRO TROJAN Ransomware/Cerber Onion Domain Lookup | 2820156 | 17:15:12 |

**Finding:** The IDS detected Cerber activity, confirming a ransomware infection.

### 4.3 Initial access: USB drive

Windows records every USB device plugged into a computer in the registry, including a human-readable `FriendlyName` (the drive's label).

```spl
index=botsv1 sourcetype=WinRegistry host=we8105desk friendlyname
| table _time, _raw
| sort _time
```

This returns two registry events, both at **2016-08-24 16:42:17**. The raw event text shows the drive's friendly name. (Listing the raw event is the most reliable way to read these, because in my lab the `registry_value_name` and `registry_value_data` fields came back empty for these events, most likely because the Splunk Add-on for Microsoft Windows isn't installed; see [setup.md](../setup.md).)

**Finding:** A USB drive named **`MIRANDA_PRI`** was plugged into Bob's workstation at 16:42:17. Bob opened a document from it 55 seconds later (Section 4.4).

### 4.4 Execution: The malicious VBScript

Sysmon process-creation events (EventCode 1) record each program's full command line. I looked for any that mention a `.vbs` file:

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" host=we8105desk EventCode=1 CommandLine=*.vbs*
| eval length=len(CommandLine)
| table _time, ParentImage, Image, length, CommandLine
| sort _time
```

The suspicious entry was a command line starting with `cmd.exe` that ran a VBScript. It was **4,490 characters** long. A command line that long is a red flag: legitimate commands are rarely that long, and attackers often pack an entire script into one line.

**Where it came from (found while testing [detection 5](../detections.md)):** At 2016-08-24 16:43:21, the parent process was **`C:\Program Files (x86)\Microsoft Office\Office14\WINWORD.EXE`**. Microsoft Word started `cmd.exe`, which:
1. Set a variable to a random file name in Bob's AppData folder: `set "GSI=%APPDATA%\%RANDOM%.vbs"`.
2. Wrote an obfuscated VBScript into that file line by line with a `for ... do @echo` loop. The code uses random upper/lower case and stores its strings as hex to hide what it does.
3. Ran the script with `start "" "!GSI!"`.

The script contains HTTP request code (`SetRequestHeader`, `Send`, `ResponseBody`) and `SaveToFile`, which fits it being the downloader for `mhtr.jpg`.

**Which document?** I searched for Word starting up on the workstation:

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" host=we8105desk EventCode=1 Image="*\\WINWORD.EXE"
| table _time, ParentImage, Image, CommandLine
| sort _time
```

One event, at 2016-08-24 16:43:12:

| ParentImage | CommandLine |
|---|---|
| `C:\Windows\explorer.exe` | `"C:\Program Files (x86)\Microsoft Office\Office14\WINWORD.EXE" /n /f "D:\Miranda_Tate_unveiled.dotm"` |

- **`explorer.exe` as the parent** means Bob opened the file himself (for example, by double-clicking it), rather than another program launching it.
- **`.dotm`** is a *macro-enabled* Word template, a file type that can carry VBA code. Nine seconds later (16:43:21), Word started `cmd.exe`, which fits the document's macro running as soon as it opened.
- **`D:\`** is a separate drive from Bob's `C:` drive, and the file name, *Miranda_Tate*, matches the USB drive's label, `MIRANDA_PRI`. Together these link the document to the USB drive.

**Finding:** The infection started when Bob opened **`Miranda_Tate_unveiled.dotm`**, a macro-enabled Word document on drive `D:` (the USB drive). Word starting a command shell is almost never legitimate.

### 4.5 Execution: Tracing the process chain for `121214.tmp`

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" host=we8105desk EventCode=1 CommandLine="*121214.tmp*"
| table _time, ParentImage, ParentProcessId, Image, ProcessId, CommandLine
| sort _time
```

Two rows mention `121214.tmp`. The question asks for the parent of the *initial* launch, so the right row isn't simply the one where `121214.tmp` itself is the image. VBScripts run inside the Windows script host (`wscript.exe`), and here the script went through `cmd.exe` in between. At 16:48:21, `C:\Windows\SysWOW64\wscript.exe` started `cmd.exe` with the command line `"C:\Windows\System32\cmd.exe" /C START "" "C:\Users\bob.smith.WAYNECORPINC\AppData\Roaming\121214.tmp"`. That event's `ParentProcessId` is **`3968`**.

**Finding:** Initial launch of `121214.tmp`: ParentProcessId **3968**. Attackers chain programs like this (script → `cmd.exe` → payload) so each step looks harmless on its own.

**What happened next (found while testing [detection 4](../detections.md)):** `121214.tmp` started a second copy of itself at 16:48:29, then at 16:48:41 started a program named **`osk.exe`** from a randomly named folder: `C:\Users\bob.smith.WAYNECORPINC\AppData\Roaming\{35ACA89F-933F-6A5D-2776-A3589FB99832}\osk.exe`. The real `osk.exe` (Windows On-Screen Keyboard) lives in `C:\Windows\System32`, so this copy is using a trusted name to blend in. At 16:49:03 it was also started by `AdapterTroubleshooter.exe` running from a random-looking folder, `C:\Windows\SysWOW64\QqJXZrBKCk72XzRgZs\`, which is suspicious and worth further investigation.

### 4.6 Delivery: First suspicious domain contacted

To reach a website, the computer first looks up its name, and Stream records those lookups in `stream:dns`. I listed every domain the workstation looked up on August 24, filtered out known-good Microsoft and internal domains, and sorted by first time seen:

```spl
index=botsv1 sourcetype=stream:dns src_ip=192.168.250.100 earliest="08/24/2016:00:00:00" latest="08/25/2016:00:00:00"
    NOT (query{}="*microsoft.com" OR query{}="*windows.com" OR query{}="*bing.com" OR query{}="*msftncsi.com" OR query{}="*waynecorpinc.local" OR query{}="wpad" OR query{}="isatap")
| stats min(_time) AS first_seen by query{}
| sort first_seen
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S")
```

The filter didn't remove every routine domain, so I worked down the list by hand. The first suspicious domain was **`solidaritedeproximite.org`**.

### 4.7 Delivery: The ransomware download

Suricata records HTTP requests as well as alerts, so I searched for requests from Bob's workstation to that domain:

```spl
index=botsv1 sourcetype=suricata src_ip=192.168.250.100 http.hostname=solidaritedeproximite.org
| table _time, http.http_method, http.hostname, http.url
```

**Finding:** The workstation downloaded **`/mhtr.jpg`**, the file containing the Cerber encryption code.

### 4.8 Defense evasion: Steganography

`mhtr.jpg` has a picture's file extension but contains ransomware code. Hiding data inside an ordinary-looking file like an image is **steganography**. It helps the download slip past filters that would block an `.exe`.

### 4.9 Impact: Files encrypted on the workstation

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" host=we8105desk TargetFilename="C:\\Users\\bob.smith.WAYNECORPINC\\*.txt"
| stats dc(TargetFilename) AS txt_files
```

`dc()` counts each file path once. This matters because ransomware touches each file several times (open, read, write), so the number of *events* is much higher than the number of *files*.

**Finding:** **406** distinct `.txt` files in Bob's profile were encrypted, between 17:04:31 and 17:10:01. That's 406 files in about five and a half minutes, overlapping with the encryption run on the file server (17:05–17:15).

### 4.10 Impact: Files encrypted on the file server

**Which file server?** Windows file sharing uses SMB, so I looked at SMB traffic from the workstation:

```spl
index=botsv1 sourcetype=stream:smb src_ip=192.168.250.100
| stats count by dest_ip
| sort - count
```

Three IPs appeared; **`192.168.250.20`** had far more events than the other two.

**How many PDFs were encrypted?** The file server's Security log records each file a client accesses on a share (EventCode 5145):

```spl
index=botsv1 sourcetype="WinEventLog:Security" EventCode=5145 Source_Address=192.168.250.100 Relative_Target_Name=*.pdf
| stats dc(Relative_Target_Name) AS distinct_pdfs
```

**Finding:** **257** distinct PDFs on file server `192.168.250.20` were encrypted. The ransomware spread its damage to shared company data, not just Bob's machine.

### 4.11 Actions on objectives: The ransom page

At the end of encryption, Cerber sends the user to a website, which requires a DNS lookup:

```spl
index=botsv1 sourcetype=stream:dns src_ip=192.168.250.100 *cerber*
| stats count by query{}
```

**Finding:** The workstation looked up **`cerberhhyed5frqa.xmfir0.win`** at 17:15:12, right as the main encryption run on the file server ended.

## 5. Attack Timeline

August 24, 2016. Times are as displayed in my Splunk instance.

| Time | Kill Chain phase | Event | Source |
|---|---|---|---|
| 16:42:17 | Delivery | USB drive `MIRANDA_PRI` connected to `we8105desk` (2 registry events) | `WinRegistry` |
| 16:43:12 | Delivery | Bob opens `D:\Miranda_Tate_unveiled.dotm` (macro-enabled Word document) from the USB drive; `explorer.exe` starts `WINWORD.EXE` | Sysmon EventCode 1 |
| 16:43:21 | Exploitation | `WINWORD.EXE` starts `cmd.exe`, which writes and runs an obfuscated VBScript from `%APPDATA%` (4,490-character command line) | Sysmon EventCode 1 |
| 16:48:12 | Delivery | DNS lookup of `solidaritedeproximite.org` | `stream:dns` |
| 16:48:13 | Installation | `mhtr.jpg` (cryptor hidden with steganography) downloaded; the only HTTP request to either Cerber domain | `stream:http`, `suricata` |
| 16:48:21 | Installation | `wscript.exe` starts `cmd.exe`, which launches `121214.tmp` (parent PID 3968) | Sysmon EventCode 1 |
| 16:48:29 | Installation | `121214.tmp` starts a second copy of itself | Sysmon EventCode 1 |
| 16:48:41 | Defense Evasion | `121214.tmp` starts a fake `osk.exe` from `AppData\Roaming\{35ACA89F-...}\` | Sysmon EventCode 1 |
| 16:49 | Actions on Objectives | First burst of file access on the file share from `192.168.250.100` (666 files in one minute, with 50 or fewer written or deleted), probably the ransomware listing files before encrypting them | `WinEventLog:Security` 5145 |
| 16:49:24 | Command & Control | Suricata: Cerber Checkin 2 (SID 2816763); ICMP error responses from `85.93.4.54` and `85.93.43.236` follow | `suricata` |
| 17:04:31–17:10:01 | Actions on Objectives | 406 `.txt` files encrypted in Bob's profile | Sysmon |
| 17:05–17:15 | Actions on Objectives | Main encryption run on file server `192.168.250.20`: 85–715 files written or deleted per minute; 257 PDFs encrypted | `stream:smb`, `WinEventLog:Security` 5145 |
| 17:15:12 | Actions on Objectives | DNS lookup of `cerberhhyed5frqa.xmfir0.win` (ransom page), at the same second as the Suricata Cerber Onion Domain Lookup alert (SID 2820156) | `stream:dns`, `suricata` |

The 16:48:12, 16:48:13 and 17:15:12 times come from searching for the two Cerber domains: first across every sourcetype (see detection 8 in [detections.md](../detections.md)), then in `stream:dns` split by domain.

## 6. Indicators of Compromise (IOCs)

| Type | Indicator | Context |
|---|---|---|
| Domain | `solidaritedeproximite.org` | Hosted the ransomware download |
| Domain | `cerberhhyed5frqa.xmfir0.win` | Ransom page shown after encryption |
| File | `Miranda_Tate_unveiled.dotm` | Macro-enabled Word document that started the infection (on USB drive `D:`) |
| File | `mhtr.jpg` | Cerber cryptor hidden in an image |
| File | `121214.tmp` | Payload launched on the workstation |
| File path | `C:\Users\bob.smith.WAYNECORPINC\AppData\Roaming\121214.tmp` | Payload location |
| File path | `C:\Users\bob.smith.WAYNECORPINC\AppData\Roaming\{35ACA89F-933F-6A5D-2776-A3589FB99832}\osk.exe` | Fake On-Screen Keyboard started by the payload |
| File path | `C:\Windows\SysWOW64\QqJXZrBKCk72XzRgZs\AdapterTroubleshooter.exe` | Suspicious program from a random-named system subfolder; started `osk.exe` |
| IPv4 | `85.93.4.54` | ICMP error response to Cerber check-in (Suricata SID 2816764) |
| IPv4 | `85.93.43.236` | ICMP error response to Cerber check-in (Suricata SID 2816764) |
| USB label | `MIRANDA_PRI` | USB drive connected before infection |
| Suricata SID | `2816763` | ETPRO TROJAN Ransomware/Cerber Checkin 2 |
| Suricata SID | `2816764` | ETPRO TROJAN Ransomware/Cerber Checkin Error ICMP Response |
| Suricata SID | `2820156` | ETPRO TROJAN Ransomware/Cerber Onion Domain Lookup |
| Host | `we8105desk` / `192.168.250.100` | Patient zero |
| Host | `192.168.250.20` | File server with encrypted files |

## 7. MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | T1091 – Replication Through Removable Media | Malicious document delivered on USB drive `MIRANDA_PRI` (drive `D:`) |
| Execution | T1204.002 – User Execution: Malicious File | Bob opened `Miranda_Tate_unveiled.dotm`; `WINWORD.EXE` started `cmd.exe` |
| Execution | T1059.005 – Command and Scripting Interpreter: Visual Basic | Malicious VBScript |
| Execution | T1059.003 – Command and Scripting Interpreter: Windows Command Shell | `cmd.exe` used to run the script and launch `121214.tmp` |
| Defense Evasion | T1027 – Obfuscated Files or Information | VBScript with random letter case and hex-encoded strings |
| Command and Control | T1105 – Ingress Tool Transfer | `mhtr.jpg` downloaded from `solidaritedeproximite.org` |
| Defense Evasion | T1027.003 – Obfuscated Files or Information: Steganography | Cryptor code hidden in a `.jpg` |
| Defense Evasion | T1036.005 – Masquerading: Match Legitimate Resource Name or Location | Malware running as `osk.exe` outside `C:\Windows\System32` |
| Impact | T1486 – Data Encrypted for Impact | 406 `.txt` files locally, 257 PDFs on the file server |

## 8. Detection Opportunities

See [detections.md](../detections.md) for full searches. Points where this attack could have been caught:

- **USB device connected** to a workstation (registry `FriendlyName` changes).
- **Microsoft Word spawning `cmd.exe`**: the earliest point this attack could have been stopped.
- **Script host spawning `cmd.exe`**, or an unusually long command line.
- **DNS lookups to newly seen domains** right after a script runs.
- **Suricata ransomware signatures**, worth an immediate high-priority alert.
- **One client touching hundreds of files on a share in minutes** (EventCode 5145), the clearest sign of ransomware.

## 9. Recommendations

**Immediate (containment and recovery)**
- Disconnect `we8105desk` from the network and rebuild it.
- Restore the encrypted files on `192.168.250.20` and Bob's profile from backups.
- Block the domains in Section 6 at DNS and the proxy.
- Find and quarantine the `MIRANDA_PRI` USB drive.

**Longer term (prevention)**
- Restrict or block USB storage with Group Policy, and disable AutoRun.
- Disable Office macros except digitally signed ones, using Group Policy. The infection started with a macro-enabled Word document.
- Block or restrict Windows Script Host (`wscript.exe` / `cscript.exe`) for users who don't need it.
- Use application allow-listing so files like `121214.tmp` can't run from user folders.
- Limit file-share permissions so one user's account can't modify large amounts of shared data.
- Keep offline or immutable backups of file servers, and test restores.
- Turn the searches in [detections.md](../detections.md) into scheduled Splunk alerts.

## 10. Lessons Learned

- **Count distinct things, not events.** `dc()` was essential for the file counts because ransomware touches each file several times.
- **Follow the process tree.** The answer for `121214.tmp` required tracing parent and child processes, not just taking the first row.
- **Filter out the noise first.** Removing known Microsoft and internal domains from the DNS results made the malicious domain much easier to spot.
- **Each data source answers a different question:** registry for USB, Sysmon for processes and files, DNS for where the machine went, SMB and server Security logs for what it touched on the network.
- **Don't assume a field exists.** A search grouped by a field that wasn't extracted returned nothing, even though the events were there. Listing `_time` and `_raw` is a reliable fallback.
- **Not every answer is in Splunk.** Identifying steganography came from knowing attacker techniques, not from a search.

<details>
<summary><b>Appendix: BOTSv1 Cerber question summary (spoilers)</b></summary>

| Question | Answer |
|---|---|
| IPv4 address of we8105desk on Aug 24, 2016 | `192.168.250.100` |
| Suricata signature ID with the fewest Cerber alerts | `2816763` |
| FQDN the user is directed to after encryption | `cerberhhyed5frqa.xmfir0.win` |
| First suspicious domain visited | `solidaritedeproximite.org` |
| Length of the VBScript command line | 4490 |
| Name of the USB key | `MIRANDA_PRI` |
| IPv4 address of the file server | `192.168.250.20` |
| Distinct PDFs encrypted on the file server | 257 |
| ParentProcessId of the initial launch of 121214.tmp | 3968 |
| `.txt` files encrypted in Bob's profile | 406 |
| File containing the cryptor code | `mhtr.jpg` |
| Obfuscation technique | Steganography |

</details>