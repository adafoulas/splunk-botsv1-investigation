# Splunk SIEM Home Lab: Boss of the SOC v1 Investigation

I built a Splunk Enterprise home lab and investigated two simulated security incidents from Splunk's **Boss of the SOC v1 (BOTSv1)** dataset: a **website defacement** by an APT group and a **Cerber ransomware** infection. For each one I wrote an incident report with an attack timeline, indicators of compromise and a MITRE ATT&CK mapping. Afterwards I wrote detection searches that would catch the same attacks earlier.

## Repository contents

| File | What's in it |
|---|---|
| [setup.md](setup.md) | How I built the lab: Splunk install, dataset, add-ons, problems I solved |
| [reports/web-defacement.md](reports/web-defacement.md) | Incident report: Po1s0n1vy scans, brute-forces and defaces `imreallynotbatman.com` |
| [reports/cerber-ransomware.md](reports/cerber-ransomware.md) | Incident report: Cerber ransomware spreads from a USB drive to a shared file server |
| [detections.md](detections.md) | 8 detection searches based on the investigations, with tuning notes |

## Incident summaries

### Web defacement: `imreallynotbatman.com`
- Attacker scanned the site with **Acunetix** from `40.80.148.42`.
- Brute-forced the **Joomla** admin login from `23.22.63.114` (412 unique passwords) and found the password `batman`.
- Logged in from a second IP **92.17 seconds** later, uploaded and ran a malicious executable (`3791.exe`).
- Made the web server download a defacement image from an attacker-controlled domain hosted on the same IP as the brute force.

➡️ [Read the full report](reports/web-defacement.md)

### Cerber ransomware: `we8105desk`
- A USB drive (`MIRANDA_PRI`) was connected to an employee's workstation, and opening a macro-enabled Word document from it launched a hidden VBScript.
- The workstation downloaded the ransomware from `solidaritedeproximite.org`, hidden inside an image file (**steganography**).
- Cerber encrypted **406** text files on the workstation and **257** PDFs on a shared **file server**.

➡️ [Read the full report](reports/cerber-ransomware.md)

## Skills demonstrated

- **Splunk administration:** installing Splunk Enterprise, loading a pre-indexed dataset, installing technology add-ons, creating lookup tables
- **SPL (Search Processing Language):** `stats`, `dc`, `eval`, `where`, `rex`, `lookup`, `bin`, `range`, `strftime`, filtering and sorting
- **Log analysis across sources:** web traffic (Stream HTTP), DNS, SMB, IDS alerts (Suricata), endpoint logs (Sysmon), Windows Security events, Windows registry
- **Incident investigation:** tracing process trees, correlating network and endpoint evidence, building timelines
- **Threat intelligence:** pivoting on hashes and IPs in VirusTotal
- **Frameworks:** Cyber Kill Chain, MITRE ATT&CK
- **Detection engineering:** turning investigation findings into alert searches with tuning notes
- **Reporting:** writing incident reports for technical and non-technical readers

## Tools and data

| | |
|---|---|
| SIEM | Splunk Enterprise 10.6.0.5 |
| Dataset | [BOTSv1](https://github.com/splunk/botsv1) (`index=botsv1`) |
| Data sources | `stream:http`, `stream:dns`, `stream:smb`, `suricata`, Sysmon, `WinEventLog:Security`, `WinRegistry` |
| External | VirusTotal |

## Reproducing this lab

See [setup.md](setup.md).

## Notes

- **Spoiler warning:** The reports include the answers to the BOTSv1 questions.
- All companies, people and incidents in the dataset are fictional. BOTSv1 was created by Ryan Kovar, David Herrald and James Brodsky at Splunk and released under CC0-1.0.