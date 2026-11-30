# Lab Setup

How I built the Splunk home lab used for this investigation. Anyone with a computer that has enough disk space can rebuild it.

## Environment

| Component | Details |
|---|---|
| Host machine | Desktop computer, Intel(R) Core(TM) i5-8500 CPU, 32 GB RAM |
| Virtualization | VirtualBox |
| Operating system | Windows 11 (host), Ubuntu 22.04 (VirtualBox VM) |
| Splunk | Splunk Enterprise 10.6.0.5 (free trial license) |
| Dataset | BOTSv1 full dataset `botsv1_data_set.tgz`, ~6.1 GB compressed |

## Apps and add-ons

The BOTSv1 README lists the add-ons and versions used to create the dataset in 2016. I didn't install all of them. Here's what's installed in my lab (from *Apps → Manage Apps*):

| App / Add-on | Version listed in README | Installed in my lab |
|---|---|---|
| Fortinet FortiGate Add-on for Splunk | 1.3 | 1.3 |
| Microsoft Sysmon Add-on | 3.2.3 | 3.2.3 |
| URL Toolbox | 1.6 | 1.9.4 |
| Splunk Stream Knowledge Objects for Wire Data | Not listed | 8.1.6 |
| Splunk Add-on for Tenable | 5.0.0 | Not installed |
| Splunk Stream Add-on | 6.6.1 (no longer available; README says use 7.1.1) | Not installed |
| Splunk App for Stream | 6.6.1 (no longer available; README says use 7.1.1) | Not installed |
| Splunk Add-on for Microsoft Windows | 4.8.3 | Not installed |
| TA-Suricata | 2.3 | Not installed |

Add-ons tell Splunk how to pull fields out of each log type. Even without the full set, almost every search worked:
- **Suricata and Stream** events are stored as JSON, so Splunk extracts their fields automatically. That's why field names look like `alert.signature`, `http.hostname` and `query{}`.
- **Sysmon** fields such as `CommandLine`, `Image` and `ParentImage` come from the Microsoft Sysmon Add-on.
- **Windows Security** fields such as `Source_Address` and `Relative_Target_Name` were extracted by Splunk's built-in handling of Windows event logs.

The one gap I hit was the USB registry events (see the troubleshooting table below).

## Installation steps

1. **Install Splunk Enterprise** and log in to the web interface at `http://localhost:8000`.
2. **Download the BOTSv1 dataset** from the [splunk/botsv1 GitHub repository](https://github.com/splunk/botsv1).
3. **Install the dataset app.** The dataset comes already indexed as a Splunk app. Extract it into Splunk's apps folder:
   ```bash
   tar -xzf botsv1_data_set.tgz -C $SPLUNK_HOME/etc/apps/
   ```
4. **Install the add-ons** (from Splunkbase, via *Apps → Find More Apps* or *Install app from file*). I installed the four marked as installed in the table above.
5. **Restart Splunk.**
6. **Verify the data loaded:**
   ```spl
   index=botsv1 earliest=0
   ```
   `earliest=0` is needed because the data is from 2016 and Splunk's default time range would show nothing.
7. **Take an inventory of the data sources:**
   ```spl
   index=botsv1 earliest=0
   | stats count by sourcetype
   | sort -count
   ```

## Custom lookup

For one question I made a lookup file, `coldplay.csv`, with a single column `song` containing Coldplay's released song titles. To add it: *Settings → Lookups → Lookup table files → New Lookup Table File*, upload the CSV, then use it in a search with `| lookup coldplay.csv song AS password OUTPUT song AS coldplay_match`.

## Problems I ran into and how I fixed them

| Problem | Cause | Fix |
|---|---|---|
| search returned 0 events | Time picker set to "Last 24 hours" | Set the time range to "All time" |
| Grouping USB registry events by `registry_value_data` returned no results | Those fields aren't extracted for these `WinRegistry` events, most likely because the Splunk Add-on for Microsoft Windows isn't installed | Listed `_time` and `_raw` instead, which shows the full event text |