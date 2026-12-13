# Dashboard

The brief asks for a dashboard showing **alerts by severity**, **top source IPs**, and **failed logins over time**. In Wazuh you build this from saved searches/visualizations on the `wazuh-alerts-*` index. You don't import a JSON blob for this lab - you build the panels once and screenshot them, which also teaches you the query language. Save the screenshot to `screenshots/dashboard.png`.

## Build it (Wazuh dashboard > Visualize > Create)

All panels filter to your custom detections first: add a filter `rule.groups is lab_detection` (or omit it for an all-up SOC view).

### Panel 1 - Alerts by severity
- Type: **Donut** or **Vertical bar**
- Metric: Count
- Bucket: split by `rule.level` (or group into bands: 0-6 low, 7-11 medium, 12-14 high, 15 critical using a range aggregation)
- Shows the mix of severities at a glance.

### Panel 2 - Top source IPs
- Type: **Data table** or **Horizontal bar**
- Metric: Count
- Bucket: Terms on `data.srcip` (Linux) - add a second table on `data.win.eventdata.ipAddress` (Windows) or combine with a scripted field.
- Size: top 10. This surfaces the busiest attacker/source.

### Panel 3 - Failed logins over time
- Type: **Area** or **Line**
- Metric: Count
- Bucket: Date histogram on `timestamp` (auto interval)
- Filter: `rule.id is one of 100100, 100110` or the broader built-in auth failure rules (5710, 5760, 60122) for a fuller picture.
- Shows brute-force spikes clearly.

### Panel 4 (bonus) - Detections by ATT&CK technique
- Type: **Data table**
- Bucket: Terms on `rule.mitre.id`
- Ties the dashboard back to the Navigator layer.

## Assemble
*Dashboard > Create > Add* each visualization, arrange, set the time picker to "Last 24 hours", and save as **"SOC Lab - Overview"**. Screenshot after running the simulations so the panels have data.

## Queries you'll reuse (Discover / DQL)
```
rule.groups: lab_detection                         # all your custom alerts
rule.level >= 12                                    # high + critical only
rule.id: 100100 or rule.id: 100101                  # brute force chain
data.win.eventdata.targetImage: *lsass.exe*         # LSASS access
rule.mitre.id: "T1003.001"                          # by technique
```
