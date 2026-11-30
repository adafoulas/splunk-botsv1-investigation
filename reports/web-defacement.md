# Incident Report: Web Defacement of imreallynotbatman.com

| | |
|---|---|
| **Dataset** | Splunk Boss of the SOC v1 (BOTSv1), `index=botsv1` |
| **Organization** | Wayne Enterprises (fictional) |
| **Affected asset** | `imreallynotbatman.com`, web server `we1149srv` / `192.168.250.70` (Joomla CMS) |
| **Threat actor** | Po1s0n1vy (fictional APT group) |
| **Analyst** | Alex Dafoulas |
| **Severity** | High: public-facing website defaced, admin credentials compromised, attacker executable run on the server |

---

## 1. Executive Summary

An external attacker took over the company's public website and replaced its content with an image of their own. They first scanned the site for weaknesses, then guessed the administrator password ("batman") by trying more than 400 passwords. They logged in, uploaded and ran a malicious program on the web server, and made the server download the defacement image from a domain they controlled. The administrator password must be changed, the web server should be treated as compromised and rebuilt, and the admin login page should not be reachable from the internet.

## 2. Lab Environment

The investigation was done in my own Splunk Enterprise home lab with the BOTSv1 dataset loaded. See [setup.md](../setup.md) for how it was built.

**Data sources used:**

| Sourcetype | What it gave me |
|---|---|
| `stream:http` | Web requests to and from the web server (scanning, brute force, login, downloads) |
| `suricata` | IDS alerts and HTTP/file metadata |
| `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | Process creation and file hashes on the web server |
| VirusTotal (external) | Threat intelligence on the file hash and attacker IP |

## 3. Methodology

I followed the **Lockheed Martin Cyber Kill Chain** to put the attacker's actions in order (Reconnaissance → Weaponization → Delivery → Exploitation → Installation → Command & Control → Actions on Objectives), and mapped each finding to **MITRE ATT&CK** (Section 7).

My general approach for each question was:
1. Start broad (search for the domain or IP).
2. Narrow to the sourcetype most likely to hold the evidence.
3. Use `stats`, `table` and `rex` to summarize, rather than scrolling through raw events.
4. Confirm a conclusion from a second data source where possible (for example, confirming the scanner IP with Suricata alerts).

## 4. Investigation Walkthrough

### 4.1 Reconnaissance: Who is scanning the website?

**Hypothesis:** Something that scans a website sends a lot of HTTP requests from a single IP.

```spl
index=botsv1 imreallynotbatman.com
```

I opened the `src_ip` field in the sidebar. There were only three values, and one IP, **`40.80.148.42`**, made up about 71% of the events. I then looked at that IP's events:

```spl
index=botsv1 imreallynotbatman.com src_ip="40.80.148.42"
```

The events showed the **Acunetix Web Vulnerability Scanner (Free Edition)**, a commercial web vulnerability scanner.

To confirm with a second source, I checked whether the IDS had alerted on this IP:

```spl
index=botsv1 imreallynotbatman.com src_ip="40.80.148.42" sourcetype=suricata
| stats count by alert.signature
```

Suricata had fired multiple alerts for malicious activity from this IP, which supports the conclusion.

**Finding:** `40.80.148.42` scanned the site with Acunetix.

### 4.2 Reconnaissance: What CMS does the site run?

```spl
index=botsv1 imreallynotbatman.com sourcetype=stream:http
```

The `uri` and `uri_path` values showed the site's pages under `/joomla/` (for example, the admin login at `/joomla/administrator/index.php`).

**Finding:** The site runs **Joomla**.

### 4.3 Exploitation: Brute-force attack on the admin login

**Hypothesis:** A password-guessing attack sends many `POST` requests to the login page, each with a different password.

Joomla's admin login sends the fields `username` and `passwd` in the request body, which Stream records in `form_data`.

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST form_data=*username*passwd*
| table _time, src_ip, form_data
```

Almost every event came from **`23.22.63.114`**.

To look at the passwords themselves, I pulled them out of `form_data` with a regular expression:

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST form_data=*username*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| sort _time
| table _time, src_ip, password
```

`rex` finds `passwd=` and saves everything up to the next `&` as a new field called `password`.

**How big was the attack?**

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST src_ip=23.22.63.114 form_data=*username*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| stats count AS attempts, dc(password) AS unique_passwords
```

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST src_ip=23.22.63.114 form_data=*username*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| eval len=len(password)
| stats avg(len) AS avg_length
| eval avg_length=round(avg_length, 0)
```

| Metric | Value |
|---|---|
| Unique passwords tried | **412** |
| First password tried | **12345678** |
| Average password length (rounded) | **6** |

**Bonus question:** One of the passwords was James Brodsky's favorite Coldplay song, a six-letter word. I made a lookup file (`coldplay.csv`) of Coldplay's released songs, uploaded it to Splunk as a lookup table, and matched it against six-character passwords:

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST form_data=*username*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| eval len=len(password)
| where len=6
| lookup coldplay.csv song AS password OUTPUT song AS coldplay_match
| where isnotnull(coldplay_match)
| table password
```

The only match was **`yellow`**. Using a lookup made the wordlist check repeatable instead of comparing values by eye.

### 4.4 Exploitation: Which password worked?

**Hypothesis:** The correct password would show up twice: once in the brute-force run, and again when the attacker logged in with it.

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST form_data=*username*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| stats count, values(src_ip) AS src_ips, values(http_user_agent) AS user_agents by password
| where count > 1
```

The only result was **`batman`**, used once by the brute-force IP `23.22.63.114` and once by the scanner IP `40.80.148.42`.

**How fast did the attacker use it?**

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70 http_method=POST form_data=*username*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| search password=batman
| stats count, range(_time) AS seconds
| eval seconds=round(seconds, 2)
```

`range(_time)` subtracts the earliest event's time from the latest; `count` confirms there are exactly two events.

**Finding:** The admin password was **`batman`**. The brute-force tool tried it at 21:46:33.689, and the attacker logged in with it from `40.80.148.42` at 21:48:05.858, **92.17 seconds** later. Two different IPs belonging to the same attacker were involved: one for brute force, one for the login.

### 4.5 Installation: What did the attacker upload?

```spl
index=botsv1 sourcetype=suricata dest_ip=192.168.250.70 http.http_method=POST .exe
```

This returned 3 events, all from `40.80.148.42`. The `fileinfo.filename` field had two values: `/_vti_bin/shtml.exe` and `3791.exe`. The first (two events at 21:36:58, during the scan) is a probe checking whether a file exists. The second (21:52:47) is a program being uploaded to the server through the Joomla admin panel (`/joomla/administrator/index.php`), less than five minutes after the attacker logged in.

**Did it run?** I checked Sysmon process-creation events (EventCode 1), which also record the file's hashes:

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image="*3791.exe"
| stats count by Image, Hashes
```

Sysmon recorded `3791.exe` starting, so it was run on the server. When testing my detections, I found it ran from `C:\inetpub\wwwroot\joomla\3791.exe` on host **`we1149srv`** at 2016-08-10 21:56:18, started by `cmd.exe` (see [detections.md](../detections.md), detection 4).

**Finding:** The attacker uploaded and ran **`3791.exe`**, MD5 **`AAE3F5A29935E6ABCC2C2754D12A9AF0`**.

**Threat intelligence:** When I checked it on November 30, 2026, 66 of 71 vendors on VirusTotal flagged the hash as malicious. VirusTotal's Code Insight described it as a trojanized copy of the ApacheBench (`ab.exe`) utility: legitimate-looking metadata wrapped around malicious code.

### 4.6 Actions on Objectives: Defacing the website

**Hypothesis:** To show a new image, the compromised web server would have had to fetch it, so the server would appear as the **source** of an outbound request.

```spl
index=botsv1 sourcetype=stream:http src_ip=192.168.250.70
| stats count by site, uri
```

One row stood out: the server requested **`/poisonivy-is-coming-for-you-batman.jpeg`** from **`prankglassinebracket.jumpingcrab.com`** (the `site` field, minus the port number).

**Where is that domain hosted?**

```spl
index=botsv1 sourcetype=stream:http src_ip=192.168.250.70 site="prankglassinebracket*"
| stats count by site, dest_ip
```

It resolved to **`23.22.63.114`**, the same IP that ran the brute-force attack. The server downloaded the image twice, at 22:06:21 and 22:13:46, both times on **port 1337**, an unusual port for web traffic. This links the brute force and the defacement to the same attacker infrastructure.

### 4.7 Threat intelligence: Po1s0n1vy's backup plan

The scenario's intelligence from GCPD said that when Po1s0n1vy's initial compromise fails, the group typically sends a spear-phishing email with custom malware tied to its attack infrastructure. So I looked up the attacker IP `23.22.63.114` on VirusTotal and checked the **Relations** tab for files linked to it. One file had an innocent-sounding name that fit a phishing lure:

| Item | Value |
|---|---|
| File | `MirandaTateScreensaver.scr.exe` |
| SHA256 | `9709473ab351387aab9e816eff3910b9f28a7a70202e250ed46dba8f820f34a8` |
| Decoded hex (ASCII) | *Steve Brant's Beard is a powerful thing. Find this message and ask him to buy you a beer!!!* |
| Special hex code (from a VirusTotal community comment by R00T_X) | 53 74 65 76 65 20 42 72 61 6e 74 27 73 20 42 65 61 72 64 20 69 73 20 61 20 70 6f 77 65 72 66 75 6c 20 74 68 69 6e 67 2e 20 46 69 6e 64 20 74 68 69 73 20 6d 65 73 73 61 67 65 20 61 6e 64 20 61 73 6b 20 68 69 6d 20 74 6f 20 62 75 79 20 79 6f 75 20 61 20 62 65 65 72 21 21 21 |

This malware was **not** seen in the Wayne Enterprises logs. It's listed as an indicator to block in case the group tries again.

## 5. Attack Timeline
 
August 10, 2016. Times are as displayed in my Splunk instance.
 
| Time | Kill Chain phase | Event | Source |
|---|---|---|---|
| 21:36:45 | Reconnaissance | `40.80.148.42` starts scanning `imreallynotbatman.com` with Acunetix (2,515 requests to 1,778 paths in the 21:35–21:40 window). This IP stays active until 22:22:27 (20,996 web requests in total) | `stream:http`, `suricata`, `iis` |
| 21:36:58 | Reconnaissance | Scanner probes for `/_vti_bin/shtml.exe`, a Microsoft FrontPage file, checking whether the server has it | `suricata` |
| 21:45:21–21:46:51 | Exploitation | `23.22.63.114` brute-forces the Joomla admin login: 412 attempts in 90 seconds (about 4–5 per second), first password `12345678` | `stream:http` |
| 21:46:33.689 | Exploitation | Brute force tries `batman`, the correct password. The tool keeps going for roughly another 17 seconds | `stream:http` |
| 21:48:05.858 (+92.17 s) | Exploitation | `40.80.148.42` logs in as admin with `batman` | `stream:http` |
| 21:52:47 | Installation | `40.80.148.42` uploads `3791.exe` through the Joomla admin panel (HTTP POST to `/joomla/administrator/index.php`) | `suricata` |
| 21:56:18 | Installation | `3791.exe` executed on the web server `we1149srv` from `C:\inetpub\wwwroot\joomla\`, started by `cmd.exe` | Sysmon EventCode 1 |
| 22:06:21 | Actions on Objectives | Web server downloads `poisonivy-is-coming-for-you-batman.jpeg` from `prankglassinebracket.jumpingcrab.com` on **port 1337** (`23.22.63.114`); site defaced | `stream:http` |
| 22:13:46 | Actions on Objectives | Web server downloads the same image a second time | `stream:http` |
 
**Elapsed time:** just under **30 minutes** (29 min 36 s) from the first scan (21:36:45) to the defacement (22:06:21), and about 18 minutes (18 min 15 s) from logging in to the defacement.
 
## 6. Indicators of Compromise (IOCs)
 
| Type | Indicator | Context |
|---|---|---|
| IPv4 | `40.80.148.42` | Acunetix scanning; admin login with stolen password |
| IPv4 | `23.22.63.114` | Brute-force attack; hosts the defacement domain |
| Domain | `prankglassinebracket.jumpingcrab.com` (port 1337) | Hosted the defacement image |
| File | `poisonivy-is-coming-for-you-batman.jpeg` | Defacement image |
| File | `3791.exe` | Malicious executable uploaded and run on the web server (`C:\inetpub\wwwroot\joomla\3791.exe` on `we1149srv`) |
| MD5 | `AAE3F5A29935E6ABCC2C2754D12A9AF0` | `3791.exe` |
| File | `MirandaTateScreensaver.scr.exe` | Po1s0n1vy spear-phishing malware (threat intel; not observed in logs) |
| SHA256 | `9709473ab351387aab9e816eff3910b9f28a7a70202e250ed46dba8f820f34a8` | `MirandaTateScreensaver.scr.exe` |
| Credential | `admin` / `batman` | Compromised Joomla admin password |
 
## 7. MITRE ATT&CK Mapping
 
| Tactic | Technique | Evidence |
|---|---|---|
| Resource Development | T1583 – Acquire Infrastructure | Attacker-controlled domain `prankglassinebracket.jumpingcrab.com` staged on `23.22.63.114` |
| Reconnaissance | T1595.002 – Active Scanning: Vulnerability Scanning | Acunetix scan from `40.80.148.42` |
| Credential Access | T1110.001 – Brute Force: Password Guessing | 412 unique passwords tried against the Joomla admin login |
| Initial Access / Persistence | T1078 – Valid Accounts | Login with the guessed admin password |
| Command and Control | T1105 – Ingress Tool Transfer | `3791.exe` uploaded; defacement image downloaded to the server |
| Impact | T1491.002 – Defacement: External Defacement | Public website content replaced |
 
## 8. Detection Opportunities
 
See [detections.md](../detections.md) for full searches. In short, this attack could have been caught at several points:
 
- **Scanner activity:** one source IP sending a very high number of requests to many different URLs.
- **Brute force:** many `POST` requests to the Joomla admin login from one IP in a short time.
- **Credential reuse across IPs:** the same password submitted from two different source IPs.
- **Unusual executable on the web server:** Sysmon process creation for a program outside normal system folders.
- **Web server making outbound requests** to an unknown domain.

## 9. Recommendations
 
**Immediate (containment and recovery)**
- Change the Joomla admin password and review all CMS accounts.
- Treat the web server as compromised: isolate it, preserve evidence, and rebuild it from a known-good image.
- Block the IOCs in Section 6 at the firewall, proxy and DNS.

**Longer term (prevention)**
- Require strong passwords and multi-factor authentication for the Joomla admin panel.
- Restrict `/joomla/administrator/` to internal or VPN IP addresses.
- Add account lockout or rate limiting on the login page, or put a web application firewall (WAF) in front of the site.
- Restrict outbound internet access from the web server; it shouldn't need to download files from arbitrary domains.
- Turn the searches in [detections.md](../detections.md) into scheduled Splunk alerts.

## 10. Lessons Learned
 
- **Confirm with a second source.** I was fairly sure `40.80.148.42` was malicious from the web logs, but checking Suricata alerts made the conclusion much stronger.
- **Think about the direction of traffic.** For the defacement, the key was searching for the web server as the *source* of a request, not the destination.
- **`rex` turns messy fields into usable data.** Extracting `password` from `form_data` made most of the brute-force questions a single `stats` command.
- **Look for things that appear twice.** The correct password stood out because it was used from two IPs, which is a pattern that could become a detection.
- **Lookups make checks repeatable.** Building `coldplay.csv` was faster and more reliable than comparing values by eye.

<details>
<summary><b>Appendix: BOTSv1 web defacement question summary (spoilers)</b></summary>

| Question | Answer |
|---|---|
| IP scanning the site for vulnerabilities | `40.80.148.42` |
| Company that made the scanner | Acunetix |
| IP of the web server | `192.168.250.70` |
| CMS in use | Joomla |
| File used to deface the site | `poisonivy-is-coming-for-you-batman.jpeg` |
| FQDN associated with the attack | `prankglassinebracket.jumpingcrab.com` |
| IP tied to pre-staged domains | `23.22.63.114` |
| IP doing the brute-force attack | `23.22.63.114` |
| Executable uploaded | `3791.exe` |
| MD5 of the executable | `AAE3F5A29935E6ABCC2C2754D12A9AF0` |
| SHA256 of the spear-phishing malware | `9709473ab351387aab9e816eff3910b9f28a7a70202e250ed46dba8f820f34a8` |
| Special hex code | 53 74 65 76 65 20 42 72 61 6e 74 27 73 20 42 65 61 72 64 20 69 73 20 61 20 70 6f 77 65 72 66 75 6c 20 74 68 69 6e 67 2e 20 46 69 6e 64 20 74 68 69 73 20 6d 65 73 73 61 67 65 20 61 6e 64 20 61 73 6b 20 68 69 6d 20 74 6f 20 62 75 79 20 79 6f 75 20 61 20 62 65 65 72 21 21 21 |
| First brute-force password | `12345678` |
| Coldplay song password | `yellow` |
| Correct admin password | `batman` |
| Average brute-force password length | 6 |
| Seconds between finding the password and logging in | 92.17 |
| Unique passwords tried | 412 |
 
</details>