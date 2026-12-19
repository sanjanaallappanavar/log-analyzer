# 🛡️ Log File Analyzer and Cyber Attack Detection System

A beginner-friendly cybersecurity project that analyzes SSH authentication logs, detects
brute-force attacks and suspicious logins, and shows the results in an interactive dashboard.

Built with **Python, Streamlit, Pandas and Plotly**.

![Dashboard](screenshot.png)

## Features

- Upload `.log` / `.txt` files (or try the included sample files)
- Extracts timestamp, IP address, username and login status
- Detects brute-force attacks, password spraying, success-after-brute-force and odd-hour logins
- Alerts with severity levels: Critical, High, Medium, Low
- Dashboard statistics and interactive Plotly charts (all calculated from the uploaded file)
- Download alerts and parsed data as CSV
- Safe handling of empty, invalid and malformed files

## Installation

```bash
git clone <your-repo-url>
cd log-analyzer
python -m venv venv
venv\Scripts\activate          # Windows   (Mac/Linux: source venv/bin/activate)
pip install -r requirements.txt
streamlit run app.py
```

Run the tests:

```bash
python -m pytest
```

## Supported log formats

1. **Linux auth.log (SSH)**
   ```
   Dec 10 11:05:10 webserver sshd[2201]: Failed password for invalid user admin from 203.0.113.5 port 52114 ssh2
   Dec 10 11:07:20 webserver sshd[2201]: Accepted password for alice from 192.0.2.10 port 49822 ssh2
   ```
   (auth.log has no year, so the current year is assumed.)
2. **Simple custom format**: `timestamp,ip,username,status`
   ```
   2026-12-10 08:15:01,203.0.113.5,admin,failed
   ```

## Detection rules

| Rule | Condition | Severity |
|------|-----------|----------|
| Brute force | 5+ failed logins from one IP within 5 minutes | Medium (5-9), High (10+) |
| Password spraying | 5+ different usernames tried from one IP | High |
| Success after brute force | Successful login after 5+ failures from the same IP in 5 minutes | Critical |
| Odd-hour login | Successful login between 00:00 and 05:00 | Low |

All thresholds can be changed in `config.py`.

## Project structure

```
log-analyzer/
├── app.py              Streamlit dashboard (run this)
├── config.py           Thresholds, severity levels, colors
├── modules/
│   ├── parser.py       Reads log text -> Pandas table
│   ├── detector.py     The detection rules
│   ├── alerts.py       Builds alerts table + statistics
│   └── charts.py       Plotly charts
├── sample_logs/        Synthetic logs for testing
├── tests/              pytest tests
├── requirements.txt
├── LICENSE
└── .gitignore
```

## How each module works

- **config.py** - Stores every setting (thresholds, colors, severity order) so you can tune the system without touching the logic.
- **parser.py** - Goes through the file line by line using regular expressions. Valid login lines become rows (timestamp, ip, username, status); everything else is counted as skipped. It never crashes on bad input.
- **detector.py** - Each rule is a small function that takes the table and returns alerts. Brute force uses a *sliding window*: failed attempts per IP are sorted by time, and the busiest 5-minute window is counted.
- **alerts.py** - Combines all rule results into one table sorted by severity, and calculates the dashboard numbers (totals, unique IPs, failure rate, alerts per level).
- **charts.py** - Creates four Plotly charts: events over time, successful vs failed, top IPs by failed logins, alerts by severity.
- **app.py** - Connects everything: choose file -> parse -> detect -> show metrics, charts, alerts and CSV downloads.

## Sample logs

| File | Purpose |
|------|---------|
| `normal.log` | Normal activity, no alerts |
| `suspicious.log` | Triggers all four rules |
| `custom_format.log` | Demonstrates the CSV-style format |
| `malformed.log` | Mixed valid and invalid lines |

All sample data is **synthetic**. IP addresses come from the reserved documentation ranges
(`192.0.2.x`, `198.51.100.x`, `203.0.113.x`). If you use real logs, anonymize IPs before sharing.

## Limitations

- Only SSH login events in the two formats above are parsed
- Rule-based detection only (no machine learning), so thresholds may need tuning
- Analyzes uploaded files; no real-time monitoring
- auth.log has no year, so the current year is assumed
- Large files are loaded fully into memory

## License

MIT
