from pathlib import Path

import pandas as pd

import config
from modules.alerts import build_alerts, compute_statistics
from modules.detector import (
    detect_brute_force, detect_odd_hour_logins,
    detect_password_spraying, detect_success_after_failures,
)
from modules.parser import parse_log_text

SAMPLES = Path(__file__).parent.parent / "sample_logs"
BASE = pd.Timestamp("2026-12-10 10:00:00")


def make_df(rows):
    """rows = [(seconds_offset, ip, username, status), ...]"""
    return pd.DataFrame(
        [{"timestamp": BASE + pd.Timedelta(seconds=s), "ip": ip, "username": u, "status": st}
         for s, ip, u, st in rows]
    )


def test_brute_force_medium():
    df = make_df([(i * 10, "203.0.113.1", "root", "failed") for i in range(5)])
    alerts = detect_brute_force(df)
    assert len(alerts) == 1 and alerts[0]["severity"] == "Medium"


def test_brute_force_high():
    df = make_df([(i * 10, "203.0.113.1", "root", "failed") for i in range(10)])
    assert detect_brute_force(df)[0]["severity"] == "High"


def test_no_brute_force_when_spread_out():
    # 5 failures but 10 minutes apart -> never 5 inside one 5-minute window
    df = make_df([(i * 600, "203.0.113.1", "root", "failed") for i in range(5)])
    assert detect_brute_force(df) == []


def test_no_brute_force_below_threshold():
    df = make_df([(i, "203.0.113.1", "root", "failed") for i in range(4)])
    assert detect_brute_force(df) == []


def test_password_spraying():
    users = ["a", "b", "c", "d", "e"]
    df = make_df([(i * 30, "198.51.100.2", u, "failed") for i, u in enumerate(users)])
    alerts = detect_password_spraying(df)
    assert len(alerts) == 1 and alerts[0]["severity"] == "High"


def test_success_after_brute_force_is_critical():
    rows = [(i * 10, "203.0.113.1", "root", "failed") for i in range(6)]
    rows.append((100, "203.0.113.1", "root", "success"))
    alerts = detect_success_after_failures(make_df(rows))
    assert len(alerts) == 1 and alerts[0]["severity"] == "Critical"


def test_success_after_few_failures_is_not_critical():
    rows = [(0, "192.0.2.5", "bob", "failed"), (10, "192.0.2.5", "bob", "success")]
    assert detect_success_after_failures(make_df(rows)) == []


def test_odd_hour_login():
    df = pd.DataFrame([
        {"timestamp": pd.Timestamp("2026-12-10 02:30:00"), "ip": "192.0.2.5", "username": "a", "status": "success"},
        {"timestamp": pd.Timestamp("2026-12-10 12:30:00"), "ip": "192.0.2.5", "username": "a", "status": "success"},
    ])
    alerts = detect_odd_hour_logins(df)
    assert len(alerts) == 1 and alerts[0]["severity"] == "Low"


def test_empty_dataframe_is_safe():
    empty = pd.DataFrame(columns=["timestamp", "ip", "username", "status"])
    assert build_alerts(empty).empty
    assert compute_statistics(empty, build_alerts(empty))["total_events"] == 0


def test_normal_sample_has_no_serious_alerts():
    df, _ = parse_log_text((SAMPLES / "normal.log").read_text(), year=2026)
    alerts = build_alerts(df)
    assert alerts.empty


def test_suspicious_sample_triggers_all_rules():
    df, _ = parse_log_text((SAMPLES / "suspicious.log").read_text(), year=2026)
    alerts = build_alerts(df)
    types = set(alerts["Alert Type"])
    assert types == {"Brute-force attempt", "Password spraying", "Success after brute force", "Odd-hour login"}
    assert set(alerts["Severity"]) == {"Critical", "High", "Medium", "Low"}
    assert alerts.iloc[0]["Severity"] == "Critical"   # sorted most serious first


def test_statistics_come_from_data():
    df, _ = parse_log_text((SAMPLES / "suspicious.log").read_text(), year=2026)
    stats = compute_statistics(df, build_alerts(df))
    assert stats["total_events"] == len(df)
    assert stats["failed"] + stats["successful"] == stats["total_events"]


def test_threshold_is_configurable(monkeypatch):
    df = make_df([(i * 10, "203.0.113.1", "root", "failed") for i in range(3)])
    assert detect_brute_force(df) == []
    monkeypatch.setattr(config, "BRUTE_FORCE_THRESHOLD", 3)
    assert len(detect_brute_force(df)) == 1
