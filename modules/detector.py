"""
detector.py - The detection rules.

Every rule takes the parsed DataFrame and returns a list of alert dictionaries:
    {"severity", "alert_type", "ip", "username", "time", "details"}
"""
from datetime import timedelta

import pandas as pd

import config


def _make_alert(severity, alert_type, ip, username, time, details):
    return {
        "severity": severity,
        "alert_type": alert_type,
        "ip": ip,
        "username": username,
        "time": time,
        "details": details,
    }


def _busiest_window(times, window):
    """
    Sliding window: find the most failures inside any `window` period.
    `times` must be sorted. Returns (count, first_time, last_time).
    """
    best_count, best_start, best_end = 0, None, None
    start = 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        count = end - start + 1
        if count > best_count:
            best_count, best_start, best_end = count, times[start], times[end]
    return best_count, best_start, best_end


def detect_brute_force(df):
    """Rule 1: many failed logins from one IP in a short time."""
    alerts = []
    if df.empty:
        return alerts
    window = timedelta(minutes=config.BRUTE_FORCE_WINDOW_MINUTES)
    failed = df[df["status"] == "failed"]

    for ip, group in failed.groupby("ip"):
        times = sorted(group["timestamp"].tolist())
        count, first, last = _busiest_window(times, window)
        if count >= config.BRUTE_FORCE_THRESHOLD:
            severity = "High" if count >= config.BRUTE_FORCE_HIGH_THRESHOLD else "Medium"
            alerts.append(_make_alert(
                severity, "Brute-force attempt", ip, "-", first,
                f"{count} failed logins within {config.BRUTE_FORCE_WINDOW_MINUTES} minutes "
                f"({first:%H:%M:%S} to {last:%H:%M:%S})",
            ))
    return alerts


def detect_password_spraying(df):
    """Rule 2: one IP trying many different usernames."""
    alerts = []
    if df.empty:
        return alerts
    failed = df[df["status"] == "failed"]
    for ip, group in failed.groupby("ip"):
        users = group["username"].nunique()
        if users >= config.SPRAY_THRESHOLD:
            alerts.append(_make_alert(
                "High", "Password spraying", ip, "-", group["timestamp"].min(),
                f"{users} different usernames tried from this IP",
            ))
    return alerts


def detect_success_after_failures(df):
    """Rule 3: a successful login right after a brute-force burst (possible break-in)."""
    alerts = []
    if df.empty:
        return alerts
    window = timedelta(minutes=config.BRUTE_FORCE_WINDOW_MINUTES)
    failed = df[df["status"] == "failed"]
    successes = df[df["status"] == "success"]

    for _, row in successes.iterrows():
        earlier = failed[
            (failed["ip"] == row["ip"])
            & (failed["timestamp"] <= row["timestamp"])
            & (failed["timestamp"] >= row["timestamp"] - window)
        ]
        if len(earlier) >= config.BRUTE_FORCE_THRESHOLD:
            alerts.append(_make_alert(
                "Critical", "Success after brute force", row["ip"], row["username"],
                row["timestamp"],
                f"Login succeeded after {len(earlier)} failed attempts from the same IP "
                f"- account may be compromised",
            ))
    return alerts


def detect_odd_hour_logins(df):
    """Rule 4: successful logins during unusual hours."""
    alerts = []
    if df.empty:
        return alerts
    successes = df[df["status"] == "success"]
    for _, row in successes.iterrows():
        hour = row["timestamp"].hour
        if config.ODD_HOURS_START <= hour < config.ODD_HOURS_END:
            alerts.append(_make_alert(
                "Low", "Odd-hour login", row["ip"], row["username"], row["timestamp"],
                f"Successful login at {row['timestamp']:%H:%M} "
                f"(between {config.ODD_HOURS_START:02d}:00 and {config.ODD_HOURS_END:02d}:00)",
            ))
    return alerts


def run_all_detections(df):
    """Run every rule and return all alerts in one list."""
    return (
        detect_brute_force(df)
        + detect_password_spraying(df)
        + detect_success_after_failures(df)
        + detect_odd_hour_logins(df)
    )
