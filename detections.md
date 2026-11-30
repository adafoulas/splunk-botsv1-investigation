# Detections

These are searches I wrote after the investigations to catch the same attacks **earlier**, as scheduled Splunk alerts instead of after-the-fact hunting. Each one is based on something I found in the [web defacement](reports/web-defacement.md) or [Cerber ransomware](reports/cerber-ransomware.md) reports.

> **Note:** BOTSv1 is a 2016 dataset, so add `earliest=0` (or set the time picker to *All time*) when testing these. In a real environment they would run on a schedule over a short window (for example, every 5–15 minutes).

| # | Detection | Scenario | MITRE ATT&CK | Tested in BOTSv1 |
|---|---|---|---|---|
| 1 | Web vulnerability scanner | Web defacement | T1595.002 | ✅ Yes – flagged only `40.80.148.42` |
| 2 | Brute force against the Joomla admin login | Web defacement | T1110.001 | ✅ Yes – flagged only `23.22.63.114` (412 attempts) |
| 3 | Same password submitted from multiple IPs | Web defacement | T1078 | ✅ Yes – `batman` from 2 IPs |
| 4 | Executable running from an unusual location | Both | T1105 | ⚠️ Yes – caught both attacks, plus 1 false positive (OneDrive) |
| 5 | Script host spawning a command shell | Cerber | T1059.005, T1059.003 | ✅ Yes – 1 event on `we8105desk` |
| 6 | Ransomware IDS signature | Cerber | T1486 | ✅ Yes – 3 Cerber signatures |
| 7 | Mass file access on a file share | Cerber | T1486 | ✅ Yes – original version also flagged 2 benign sources; tuned version flags only the ransomware |
| 8 | IOC sweep | Both | – | ✅ Yes – hits in 10 sourcetypes |

All searches were tested with the time range set to **All time**.

---

## 1. Web vulnerability scanner

**What it catches:** One IP sending a large number of requests to many different URLs in a short time, which is what tools like Acunetix do.

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70
| bin _time span=5m
| stats count AS requests, dc(uri_path) AS unique_paths by _time, src_ip
| where requests > 500 AND unique_paths > 100
```

**Simpler variant:** look for known scanner names anywhere in the event.

```spl
index=botsv1 sourcetype=stream:http (acunetix OR nikto OR sqlmap OR nessus)
| stats count, min(_time) AS first_seen by src_ip, dest_ip
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S")
```

**Expected result in BOTSv1:** `40.80.148.42`
**Tested result:** One row: `40.80.148.42` sent **2,515 requests to 1,778 different paths** in the 5-minute window starting 2016-08-10 21:35:00. No other IP crossed the thresholds. (The simpler variant has not been tested yet.)
**Tuning:** The thresholds (500 requests, 100 paths) are starting points. Run the first search without the `where` line to see normal traffic levels, then set the thresholds above them. Authorized internal scanners should go on an allow-list.

---

## 2. Brute force against the Joomla admin login

**What it catches:** Many login attempts from one IP in a short window.

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST form_data=*username*passwd*
| bin _time span=5m
| stats count AS attempts by _time, src_ip
| where attempts > 20
```

**Expected result in BOTSv1:** `23.22.63.114`
**Tested result:** One row: `23.22.63.114` made **412 login attempts** in the 5-minute window starting 2016-08-10 21:45:00. The search matched 413 events in total; the extra one is the attacker's real login from `40.80.148.42`, which correctly stayed below the threshold.
**Tuning:** A real admin might mistype a password a few times; 20+ in 5 minutes is not normal human behavior. Adjust for your environment.

---

## 3. Same password submitted from multiple IPs

**What it catches:** The pattern that revealed the correct password in this investigation: an attacker's brute-force tool finds the password from one IP, and the attacker logs in from another.

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST form_data=*username*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| stats dc(src_ip) AS src_count, values(src_ip) AS src_ips, count by password
| where src_count > 1
```

**Expected result in BOTSv1:** `batman`, from `23.22.63.114` and `40.80.148.42`
**Tested result:** One row: `batman`, `src_count` 2, from `23.22.63.114` and `40.80.148.42`. No false positives.
**Tuning / caution:** This only works because Stream captured the login form in cleartext HTTP. In production, passwords should never be logged; the same idea can be applied to *successful logins from an IP that just ran a brute-force attack*, using authentication logs instead.

---

## 4. Executable running from an unusual location

**What it catches:** Programs started from outside standard Windows and Program Files folders, such as `3791.exe` on the web server or `121214.tmp` on the workstation.

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
    NOT (Image="C:\\Windows\\*" OR Image="C:\\Program Files\\*" OR Image="C:\\Program Files (x86)\\*")
| stats count, min(_time) AS first_seen by host, Image, ParentImage
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S")
| sort first_seen
```

**Expected result in BOTSv1:** `3791.exe` and `121214.tmp`
**Tested result:** 7 rows. It caught both attacks, plus one false positive and an extra finding:

| Host | Image | Parent | First seen | Verdict |
|---|---|---|---|---|
| `we8105desk` | `C:\Users\bob.smith\AppData\Local\Microsoft\OneDrive\OneDrive.exe` | `explorer.exe` | 2016-08-10 21:54:47 | False positive: OneDrive normally installs in the user's profile |
| `we1149srv` | `C:\inetpub\wwwroot\joomla\3791.exe` | `C:\Windows\SysWOW64\cmd.exe` | 2016-08-10 21:56:18 | **Malicious:** the executable uploaded to the web server |
| `we8105desk` | `...\AppData\Roaming\121214.tmp` | `C:\Windows\SysWOW64\cmd.exe` | 2016-08-24 16:48:21 | **Malicious:** Cerber payload |
| `we8105desk` | `...\AppData\Roaming\121214.tmp` | `121214.tmp` | 2016-08-24 16:48:29 | **Malicious:** payload starting a copy of itself |
| `we8105desk` | `...\AppData\Roaming\{35ACA89F-933F-6A5D-2776-A3589FB99832}\osk.exe` | `121214.tmp` | 2016-08-24 16:48:41 | **Malicious:** see below |
| `we8105desk` | same `osk.exe` | same `osk.exe` | 2016-08-24 16:48:50 | **Malicious** |
| `we8105desk` | same `osk.exe` | `C:\Windows\SysWOW64\QqJXZrBKCk72XzRgZs\AdapterTroubleshooter.exe` | 2016-08-24 16:49:03 | **Suspicious:** see below |

**New finding from this test:** `121214.tmp` started a program named `osk.exe` from a randomly named folder in Bob's `AppData\Roaming`. The real `osk.exe` (Windows On-Screen Keyboard) lives in `C:\Windows\System32`, so this copy is using a legitimate name to blend in (masquerading). It was later started by `AdapterTroubleshooter.exe` running from a random-looking folder inside `C:\Windows\SysWOW64`, which also deserves investigation.

**Tuning:**
- This one is noisy. Legitimate software such as OneDrive runs from user folders too. Build an allow-list of known-good programs and alert only on new ones. On a web server, any new executable is suspicious.
- **Gap found:** `AdapterTroubleshooter.exe` never appeared as an `Image` because the search excludes everything under `C:\Windows\`. Attackers can hide in system folders, so a second check for executables in *unexpected subfolders* of `C:\Windows` would close this gap.

---

## 5. Script host spawning a command shell

**What it catches:** The Windows script host (`wscript.exe` / `cscript.exe`) starting `cmd.exe` or PowerShell, plus very long command lines. Both appeared in the Cerber infection chain.

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
    (ParentImage="*\\wscript.exe" OR ParentImage="*\\cscript.exe")
    (Image="*\\cmd.exe" OR Image="*\\powershell.exe")
| eval cmd_length=len(CommandLine)
| table _time, host, ParentImage, Image, cmd_length, CommandLine
```

**Long command line variant:**

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| eval cmd_length=len(CommandLine)
| where cmd_length > 1000
| table _time, host, ParentImage, Image, cmd_length, CommandLine
```

**Expected result in BOTSv1:** activity on `we8105desk`
**Tested result (first search):** One row at 2016-08-24 16:48:21 on `we8105desk`: `C:\Windows\SysWOW64\wscript.exe` started `C:\Windows\SysWOW64\cmd.exe` with the command line `"C:\Windows\System32\cmd.exe" /C START "" "C:\Users\bob.smith.WAYNECORPINC\AppData\Roaming\121214.tmp"` (102 characters). No false positives. This confirms the script → `cmd.exe` → payload chain described in the Cerber report.
**Tested result (long command line variant):** One row, no false positives:

| _time | host | ParentImage | Image | cmd_length |
|---|---|---|---|---|
| 2016-08-24 16:43:21 | `we8105desk` | `C:\Program Files (x86)\Microsoft Office\Office14\WINWORD.EXE` | `C:\Windows\SysWOW64\cmd.exe` | 4490 |

The command line starts with `cmd.exe /V /C set "GSI=%APPDATA%\%RANDOM%.vbs"`, uses a `for ... do @echo` loop to write an obfuscated VBScript (random upper/lower case, strings hidden as hex) into a randomly named `.vbs` file in Bob's AppData folder, and then runs it with `start "" "!GSI!"`. The script includes HTTP request code (`SetRequestHeader`, `Send`, `ResponseBody`) and `SaveToFile`, which fits downloading the ransomware.

**New finding from this test:** The parent process is **Microsoft Word**. The infection began when a Word document was opened on Bob's workstation, about five minutes before the payload `121214.tmp` launched at 16:48:21. Word should almost never start `cmd.exe`, which suggests another detection: *Office application spawning a command shell or script host*.
**Tuning:** Some admin and login scripts do this legitimately; allow-list them by command line or host.

---

## 6. Ransomware IDS signature

**What it catches:** Any Suricata alert with "Ransomware" in the signature name. This should go straight to a high-priority alert.

```spl
index=botsv1 sourcetype=suricata alert.signature="*Ransomware*"
| stats count, min(_time) AS first_seen by src_ip, alert.signature, alert.signature_id
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S")
```

**Expected result in BOTSv1:** `192.168.250.100`, Cerber signatures including SID `2816763`
**Tested result:** 5 events, 4 rows, 3 different signatures:

| src_ip | Signature | SID | Count | First seen |
|---|---|---|---|---|
| `192.168.250.100` | ETPRO TROJAN Ransomware/Cerber Checkin 2 | 2816763 | 1 | 2016-08-24 16:49:24 |
| `85.93.4.54` | ETPRO TROJAN Ransomware/Cerber Checkin Error ICMP Response | 2816764 | 1 | 2016-08-24 16:49:25 |
| `85.93.43.236` | ETPRO TROJAN Ransomware/Cerber Checkin Error ICMP Response | 2816764 | 1 | 2016-08-24 16:49:36 |
| `192.168.250.100` | ETPRO TROJAN Ransomware/Cerber Onion Domain Lookup | 2820156 | 2 | 2016-08-24 17:15:12 |

**Tuning:**
- Very low false-positive rate. Alert on every hit.
- **Lesson from testing:** two rows show external IPs as `src_ip` because those alerts are on *responses* coming back to the infected machine. An alert grouped only by `src_ip` could point an analyst at the wrong host. Add `dest_ip` to the `stats ... by` clause so the internal victim is always visible.

---

## 7. Mass file access on a file share

**What it catches:** A single client touching an abnormal number of different files on a network share in a short time, the clearest sign of ransomware encrypting shared data.

```spl
index=botsv1 sourcetype="WinEventLog:Security" EventCode=5145
| bin _time span=1m
| stats dc(Relative_Target_Name) AS files_touched by _time, Source_Address
| where files_touched > 100
```

**Expected result in BOTSv1:** `192.168.250.100`
**Tested result:** 17 rows from 3 different source addresses:

| Source_Address | Time windows (2016-08-24) | Files touched per minute | Verdict |
|---|---|---|---|
| `192.168.250.100` | 16:49, then every minute 17:05–17:15 | 145–928 | **Malicious:** Bob Smith's infected workstation |
| `192.168.2.50` | 16:34–16:37 | 107–967 | **Likely benign:** behaves like an authenticated (credentialed) vulnerability scan. Not related to Cerber. See triage notes below |
| `192.168.69.103` | 17:04 | 1,309 | **Likely benign:** a Mac (macOS Finder) browsing the file share, read-only. Not related to Cerber. See triage notes below |

The detection fired on the ransomware in the **16:49** one-minute window, less than two minutes after `121214.tmp` launched at 16:48:21, and fired again for 11 straight minutes during the main encryption run (17:05–17:15).

**Triage search** for the two other sources (field names may differ; check the field sidebar):

```spl
index=botsv1 sourcetype="WinEventLog:Security" EventCode=5145 (Source_Address=192.168.2.50 OR Source_Address=192.168.69.103)
| stats count, dc(Relative_Target_Name) AS files, values(Account_Name) AS accounts, values(Share_Name) AS shares by Source_Address
```

| Source_Address | Events | Distinct files | Accounts | Shares |
|---|---|---|---|---|
| `192.168.2.50` | 4,551 | 1,236 | `ANONYMOUS LOGON`, `Administrator` | `ADMIN$`, `C$`, `IPC$`, `NETLOGON`, `SYSVOL`, `fileshare` |
| `192.168.69.103` | 2,886 | 1,310 | `Administrator` | `C$` |

#### Triage notes: `192.168.2.50`

| Check | What I found | What it suggests |
|---|---|---|
| Files touched (top 25) | Mostly named pipes: `winreg` (2,215), `samr` (57), `lsarpc` (32), `svcctl` (16). Also system folders and version checks on .NET Framework DLLs, `Sqlncli10.dll`, and the same Lync DLL (`MeetingJoinAxAOC.DLL`) in **every** user profile | Remote registry, account and service queries, plus checking software versions across the whole machine. This is how an authenticated vulnerability scanner checks patch levels |
| Access types | `READ_CONTROL` 4,529, `DELETE` 19, `WriteData (or AddFile)` 3 | Almost entirely read-only. Ransomware would write to and delete large numbers of files, not 22 |
| Where the IP appears | 173,439 events across the workstation (`we8105desk`), the file server (`we9041srv`), the web server (`we1149srv`) and many protocols (SMB, LDAP, SNMP, SIP, MAPI, HTTP) | Talks to many hosts over many protocols, which fits a network-wide scan |
| Logons (EventCode 4624) | `Administrator` logged on 2,382 times; workstation name only shows the domain `waynecorpinc.local` | Thousands of network logons point to an automated tool, not a person. (The matching 2,382 count for `-` is most likely the same events counted twice, because 4624 events include an empty "subject" account name as well as the account that logged on) |
| Suricata alerts | `ET SCAN Behavioral Unusual Port 445` (5) and `Port 135` (1), RDP DoS attempt (13), IIS Integer Overflow DoS CVE-2015-1635 (1), malformed DNS (3). **No Cerber or malware alerts** | Scan-type alerts, and a CVE check, are what vulnerability scanners trigger |
| Timing | 16:34–16:37, **before** the infection began at 16:43:21 | Not part of the ransomware chain |

**Verdict:** Likely benign. The activity matches an authenticated vulnerability scan using the domain `Administrator` account. The version checks on a Lync DLL in every user profile are a strong sign: an attacker has no reason to do that, but a patch scanner does. I can't fully confirm it was *authorized* from logs alone; in a real SOC I'd confirm with the team that runs the scanner.

**Security finding:** Even if authorized, the scanner uses the **domain Administrator** account. A dedicated, limited scanning service account would reduce the risk if those credentials were ever stolen.

**Optional follow-ups:**
- See exactly what was written and deleted:
  ```spl
  index=botsv1 sourcetype="WinEventLog:Security" EventCode=5145 Source_Address=192.168.2.50 (Accesses="DELETE" OR Accesses="WriteData*")
  | stats count by Share_Name, Relative_Target_Name
  ```
- If your lab has Tenable/Nessus data, check whether its scan times overlap 16:34–16:37:
  ```spl
  index=botsv1 sourcetype=nessus*
  | stats count, min(_time) AS first_seen, max(_time) AS last_seen by sourcetype
  | eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S"), last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S")
  ```

#### Triage notes: `192.168.69.103`

This one needed a closer look: 2,886 events touching 1,310 distinct files as `Administrator` on the `C$` admin share, with nearly all of it (1,309 files) in the single minute starting 17:04, one minute before Bob's workstation started its main encryption run. It's on yet another subnet (`192.168.69.x`).

| Check | What I found | What it suggests |
|---|---|---|
| Files touched (top 25) | The `fileshare` folder, `fileshare\.DS_Store`, and `:AFP_AfpInfo` entries on numbered folders (`fileshare\000:AFP_AfpInfo`, `001`, `003`, ...) | `.DS_Store` files and `AFP_AfpInfo` data streams are folder metadata that **macOS Finder** reads and writes when a Mac browses a Windows share |
| Access types | `ReadData (or ListDirectory)` 1,530, `SYNCHRONIZE` 1,355, `ReadAttributes` 1. **No writes or deletes** | Entirely read-only. Ransomware has to write |
| Where the IP appears | Only the file server's Security log (`we9041srv`), the firewall, and network traffic, mostly SMB (16,159 `stream:smb` events) | Talks only to the file server, unlike the scanner, which touched every host |
| Logons (EventCode 4624) | No matching events | Inconclusive; the logon may be recorded under a different field |
| Suricata | 782 events mention the IP, but **no alerts** | No sign of malware or attack traffic |
| Timing | First seen **2016-08-10 21:20:18**, last seen **2016-08-24 18:25:47** on `we9041srv` | Active on the share two weeks before the infection and after it ended, so it's a regular client, not something that appeared with the ransomware |

**Verdict:** Likely benign. This is a Mac browsing the file share in Finder. When Finder opens a folder it reads the metadata of every item, which explains 1,309 files in one minute without any of them being changed. The timing next to the encryption run looks like a coincidence: it only read files, raised no alerts, and had been using the share since August 10.

**Security finding:** The Mac connects to the file server's `C$` admin share as `Administrator` instead of using a normal user account on a regular share. That gives an everyday browsing session full admin rights over the server's drive and should be fixed (least privilege).

**Tuning:**
- Backup software, file indexers and vulnerability scanners also touch many files. Testing showed this: the likely scanner at `192.168.2.50` crossed the threshold.
- Rather than allow-listing a whole IP (which would hide an attacker who took over that machine), filter on **what** was done: ransomware *writes and deletes*, while the scanner was almost entirely read-only. A better version counts only write/delete access:
  ```spl
  index=botsv1 sourcetype="WinEventLog:Security" EventCode=5145 (Accesses="WriteData*" OR Accesses="DELETE")
  | bin _time span=1m
  | stats dc(Relative_Target_Name) AS files_modified by _time, Source_Address
  | where files_modified > 50
  ```
  **Tested result:** 11 rows, **all `192.168.250.100`**, one per minute from 17:05 to 17:15, with 85–715 files written or deleted per minute. Both benign sources (the scanner and the Mac) dropped out because they were read-only.

  **Trade-off:** The 16:49 burst from Bob's workstation (666 files) also dropped out. In that minute it didn't write or delete more than 50 files, so it was probably the ransomware listing files before encrypting them. The tuned search therefore first alerts at **17:05**, 16 minutes later than the original (16:49). Precision costs speed here. A good compromise is to run both: the tuned version as a **high-severity** alert, and the original as a **lower-severity** early warning that an analyst reviews.
- Run without the `where` line first to find a normal baseline.

---

## 8. IOC sweep

**What it catches:** Any future appearance of the indicators found in both investigations.

```spl
index=botsv1 ("40.80.148.42" OR "23.22.63.114" OR "prankglassinebracket.jumpingcrab.com" OR "AAE3F5A29935E6ABCC2C2754D12A9AF0" OR "solidaritedeproximite.org" OR "cerberhhyed5frqa.xmfir0.win")
| stats count, min(_time) AS first_seen, max(_time) AS last_seen by sourcetype
| eval first_seen=strftime(first_seen, "%Y-%m-%d %H:%M:%S"), last_seen=strftime(last_seen, "%Y-%m-%d %H:%M:%S")
```

**Tested result:** 98,392 matching events across 10 sourcetypes:

| Sourcetype | Count | First seen | Last seen |
|---|---|---|---|
| `WinEventLog:Security` | 2 | 2016-08-10 22:11:06 | 2016-08-10 22:11:30 |
| `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | 1,630 | 2016-08-10 21:36:46 | 2016-08-10 22:21:35 |
| `fgt_traffic` | 1,629 | 2016-08-10 21:36:46 | 2016-08-10 22:23:10 |
| `fgt_utm` | 14,300 | 2016-08-10 21:36:45 | 2016-08-24 16:48:13 |
| `iis` | 22,398 | 2016-08-10 21:36:45 | 2016-08-10 22:22:27 |
| `stream:dns` | 11 | 2016-08-10 22:06:21 | 2016-08-24 17:15:12 |
| `stream:http` | 22,463 | 2016-08-10 21:36:45 | 2016-08-24 16:48:13 |
| `stream:ip` | 1,627 | 2016-08-10 21:36:45 | 2016-08-10 22:22:27 |
| `stream:tcp` | 1,630 | 2016-08-10 21:36:45 | 2016-08-10 22:23:09 |
| `suricata` | 32,702 | 2016-08-10 21:36:45 | 2016-08-24 17:15:12 |

The first hit on any indicator was at **2016-08-10 21:36:45**, when the attack on the website began. To confirm the August 24 hits came from the Cerber indicators, I re-ran the sweep with only the two Cerber domains:

| Sourcetype | Count | First seen | Last seen |
|---|---|---|---|
| `fgt_utm` | 2 | 2016-08-24 16:48:12 | 2016-08-24 16:48:13 |
| `stream:dns` | 8 | 2016-08-24 16:48:12 | 2016-08-24 17:15:12 |
| `stream:http` | 1 | 2016-08-24 16:48:13 | 2016-08-24 16:48:13 |
| `suricata` | 13 | 2016-08-24 16:48:12 | 2016-08-24 17:15:12 |

The last-seen times match the full sweep exactly, which confirms the August 24 hits come from the Cerber domains.

**Tuning:** Nearly 100,000 events is far too many for analysts to review one by one, mostly because the scanner IP generated huge amounts of traffic. As an alert, this search should stay summarized (as above) and trigger once per indicator, not once per event.

**Improvement:** In a real SOC, IOCs would live in a lookup file (or a threat intelligence feed) instead of being hard-coded, so the list can be updated without editing the search.

---

## Turning a search into an alert

In Splunk: run the search → **Save As** → **Alert** → set a schedule (for example, every 15 minutes over the last 15 minutes) → trigger when the number of results is greater than 0 → choose an action (email, add to Triggered Alerts).