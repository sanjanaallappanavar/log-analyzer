"""
alerts.py - Builds the alerts table and calculates dashboard statistics.
All numbers come from the uploaded data (nothing is hard-coded).
"""
import pandas as pd

import config
from modules.detector import run_all_detections

ALERT_COLUMNS = ["Severity", "Alert Type", "IP Address", "Username", "Time", "Details"]


def build_alerts(df):
    """Run detections and return a sorted alerts DataFrame (most serious first)."""
    alerts = run_all_detections(df)
    if not alerts:
        return pd.DataFrame(columns=ALERT_COLUMNS)

    alerts_df = pd.DataFrame(alerts).rename(columns={
        "severity": "Severity", "alert_type": "Alert Type", "ip": "IP Address",
        "username": "Username", "time": "Time", "details": "Details",
    })[ALERT_COLUMNS]

    rank = {name: i for i, name in enumerate(config.SEVERITY_ORDER)}
    alerts_df["_rank"] = alerts_df["Severity"].map(rank)
    alerts_df = alerts_df.sort_values(["_rank", "Time"]).drop(columns="_rank")
    return alerts_df.reset_index(drop=True)


def compute_statistics(df, alerts_df):
    """Return a dictionary of numbers for the dashboard cards."""
    total = len(df)
    failed = int((df["status"] == "failed").sum()) if total else 0
    stats = {
        "total_events": total,
        "failed": failed,
        "successful": total - failed,
        "unique_ips": int(df["ip"].nunique()) if total else 0,
        "unique_users": int(df["username"].nunique()) if total else 0,
        "failure_rate": round(failed / total * 100, 1) if total else 0.0,
        "total_alerts": len(alerts_df),
    }
    for level in config.SEVERITY_ORDER:
        stats[level] = int((alerts_df["Severity"] == level).sum()) if len(alerts_df) else 0
    return stats
