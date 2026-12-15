# 🛡️ SOC Log Analyzer – SSH Threat Detection

A beginner-friendly Security Operations Center (SOC) project. It parses Linux SSH
authentication logs, detects common attacks, maps them to **MITRE ATT&CK**, and shows
the results in a Streamlit dashboard.

## Detections
| Alert | Logic | MITRE ATT&CK | Severity |
|---|---|---|---|
| Brute Force | ≥ N failed logins from one IP in a time window | T1110.001 | Medium / High |
| Password Spraying | One IP failing against ≥ N different usernames | T1110.003 | High |
| Possible Compromise | Successful login after many failures from same IP | T1078 | Critical |

## New: Windows support + ML anomaly detection
- **Windows**: analyses Security log Event 4625 (failed) / 4624 (success) exported as CSV.
- **ML**: Isolation Forest on per-IP, per-10-minute behaviour (failed count, distinct users, fail ratio).

Export Windows events (run PowerShell **as Administrator**):
```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625} -MaxEvents 5000 | ForEach-Object {
  $x=[xml]$_.ToXml(); $d=$x.Event.EventData.Data
  [pscustomobject]@{TimeCreated=$_.TimeCreated; EventID=$_.Id
    TargetUserName=($d|?{$_.Name -eq 'TargetUserName'}).'#text'
    IpAddress=($d|?{$_.Name -eq 'IpAddress'}).'#text'
    LogonType=($d|?{$_.Name -eq 'LogonType'}).'#text'}
} | Export-Csv events.csv -NoTypeInformation
```

## Project structure
```
soc-log-analyzer/
├── app.py                  # Streamlit dashboard
├── detector.py             # parsing + detection rules (CLI too)
├── ml_anomaly.py           # Isolation Forest anomaly detection
├── generate_sample_logs.py # fake Linux attack logs
├── generate_sample_windows_logs.py # fake Windows attack logs
├── data/sample_auth.log    # sample data (fake IPs)
├── tests/                  # pytest unit tests
└── docs/                   # ![dashboard](docs/dashboard.png)
![ml](docs/ml.png)
```

## Run it
```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python generate_sample_logs.py  # optional, regenerates sample data
python detector.py              # Linux CLI -> reports/alerts.csv
python detector.py --type windows --ml   # Windows + ML
streamlit run app.py            # dashboard
pytest                          # run tests
```

## Screenshots
_Add dashboard screenshot here: `/Users/admin/Documents/SOC`_

## Future improvements
- GeoIP lookup of attacker IPs
- Slack / Telegram alerts
- Label real data and compare ML vs rules (precision / recall)
- Deploy on Streamlit Community Cloud

## Disclaimer
Educational project. Sample data is synthetic and uses RFC 5737 documentation IPs.
