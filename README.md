# SOC Analyst Assistant

A command-line assistant for **SOC Tier 1** work. Give it logs and it runs the T1 workflow:
**triage → containment → eradication → recovery → lessons learned**, and writes an incident report with a timeline, IOCs and MITRE ATT&CK mapping.

Built in Python with no required dependencies. A local LLM through [Ollama](https://ollama.com) is optional.

## How it works

1. **Detection (rules + statistics, no AI):** repeatable and explainable. Every finding keeps the raw log lines as evidence.
2. **Playbooks:** each finding type has a response checklist, filled in with the real IPs, users and hosts found in the logs.
3. **Optional local LLM:** receives only the structured findings (never free logs) and writes the summary, likely attack chain and TP/FP reasoning. It is told not to invent anything. If Ollama is not running, the tool still works.

## What it detects

| Detection | MITRE ATT&CK |
|---|---|
| Brute force, password spray | T1110 |
| Successful login after many failures (possible compromise) | T1110 / T1078 |
| Web attacks: SQL injection, XSS, path traversal, scanners | T1190 |
| C2 beaconing (regular-interval outbound connections) | T1071 |
| Impossible travel (needs GeoIP) | T1078 |
| Logins from sources never seen in a baseline log | T1078 |
| Event-rate spikes (statistical), off-hours logins | T1498 / T1078 |
| Encoded PowerShell, LOLBins, reverse shells | T1059 / T1105 |
| Credential dumping, log clearing, shadow-copy deletion | T1003 / T1070 / T1490 |
| New accounts, admin group changes, new services / scheduled tasks | T1136 / T1098 / T1543 / T1053 |

## Supported log formats

Plain text (syslog, auth.log, Apache/Nginx, firewall, Windows events as text), JSON / NDJSON (Wazuh alerts, Splunk / Elastic exports), and CSV.
Windows events as CSV with IPs and users:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625} | Select TimeCreated,Id,MachineName,Message | Export-Csv sec.csv -NoTypeInformation
```

## Quick start
## Example output


![Report containment](screenshots/Containment.png)
![Report timeline](screenshots/time-line.png.png)
![Report verdict](screenshots/verdict.png)
```bash
git clone https://github.com/Ahme-fahd/soc-analyst-assistant.git
cd soc-analyst-assistant
python soc_assistant.py --logs scenarios/01_bruteforce_to_compromise.log --no-llm
```

Output goes to `soc_out/`: `incident_report.md`, `iocs.csv`, `findings.json`.

### More examples

```bash
# with a local LLM (install Ollama, then: ollama pull llama3.2:3b)
python soc_assistant.py --logs scenarios/01_bruteforce_to_compromise.log --model llama3.2:3b

# ask follow-up questions after the report
python soc_assistant.py --logs scenarios/01_bruteforce_to_compromise.log --model llama3.2:3b --chat

# impossible travel with an offline IP -> location list
python soc_assistant.py --logs scenarios/04_impossible_travel.log --geo-csv scenarios/geo.csv

# compare against a log of normal activity (flags logins from never-seen sources)
python soc_assistant.py --logs today.log --baseline normal_week.log

# several files, JSON / CSV
python soc_assistant.py --logs auth.log web.log
python soc_assistant.py --logs scenarios/06_wazuh_style.json
python soc_assistant.py --logs scenarios/07_windows_events.csv
```

GeoIP options: `--geo-csv` (your own list: `ip,country,city,lat,lon`), `--geoip GeoLite2-City.mmdb` (needs `pip install geoip2`), or `--geo-online` (queries ip-api.com, which sends public IPs to a third party: do not use on sensitive logs).

## Practice scenarios

Each file in `scenarios/` is one incident hidden among normal activity:

| File | Scenario |
|---|---|
| `01_bruteforce_to_compromise.log` | Brute force, successful login, encoded PowerShell, new admin user, log cleared |
| `02_web_sqli.log` | SQL injection against `/login` with sqlmap |
| `03_c2_beacon.log` | Host beaconing to an external IP every ~60 s |
| `04_impossible_travel.log` | Same user logs in from Cairo, then Amsterdam, 42 minutes later |
| `05_normal_day.log` | A normal day (should produce no findings; good for spotting false positives) |
| `06_wazuh_style.json` | Wazuh-style NDJSON brute force |
| `07_windows_events.csv` | Windows event export (RDP brute force) |

Example reports are in `examples/`.

## Limitations

- Rule-based detection tested on **synthetic** logs, not production data. Expect to tune thresholds (`--threshold`, `--window`) and parsers for your environment.
- Not a SIEM replacement. It is a triage helper for a single batch of logs.
- Timestamps are used as written in the logs (no time zone conversion).
- VPN, proxy and cloud IPs cause impossible-travel false positives. The report says so.
- The IPs and accounts in the sample logs are illustrative, not threat intelligence.
- The LLM output is a suggestion. Always verify findings against the evidence lines.

## License

MIT
