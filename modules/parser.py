"""
parser.py - Turns raw log text into a clean Pandas table.

Two formats are supported:
  1. Linux auth.log (SSH), e.g.
     Dec 10 08:15:01 server sshd[1234]: Failed password for invalid user admin from 203.0.113.5 port 22 ssh2
     Dec 10 08:15:09 server sshd[1234]: Accepted password for alice from 192.0.2.10 port 22 ssh2
  2. Simple custom format: timestamp,ip,username,status
     2026-12-10 08:15:01,203.0.113.5,admin,failed

Lines that cannot be understood are skipped and counted (never crash).
"""
import ipaddress
import re
from datetime import datetime

import pandas as pd

COLUMNS = ["timestamp", "ip", "username", "status"]

# Regular expressions (patterns used to pull data out of text)
SYSLOG_RE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+sshd(?:\[\d+\])?:\s+(.*)$"
)
FAILED_RE = re.compile(r"Failed \S+ for (?:invalid user )?(\S+) from (\S+)")
ACCEPTED_RE = re.compile(r"Accepted \S+ for (\S+) from (\S+)")


def _valid_ip(text):
    """Return True if text is a real IPv4/IPv6 address."""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _parse_syslog_line(line, year):
    """Parse one auth.log line. Returns a dict or None."""
    match = SYSLOG_RE.match(line)
    if not match:
        return None
    month, day, clock, message = match.groups()

    # auth.log has no year, so we use the given year.
    try:
        timestamp = datetime.strptime(f"{year} {month} {day} {clock}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None

    failed = FAILED_RE.search(message)
    accepted = ACCEPTED_RE.search(message)
    if failed:
        username, ip, status = failed.group(1), failed.group(2), "failed"
    elif accepted:
        username, ip, status = accepted.group(1), accepted.group(2), "success"
    else:
        return None  # not a login line

    if not _valid_ip(ip):
        return None
    return {"timestamp": timestamp, "ip": ip, "username": username, "status": status}


def _parse_custom_line(line):
    """Parse one 'timestamp,ip,username,status' line. Returns a dict or None."""
    parts = [p.strip() for p in line.split(",")]
    if len(parts) != 4:
        return None
    time_text, ip, username, status = parts
    status = status.lower()
    if status in ("failure", "fail"):
        status = "failed"
    if status in ("accepted", "ok"):
        status = "success"
    if status not in ("failed", "success") or not username or not _valid_ip(ip):
        return None
    try:
        timestamp = pd.to_datetime(time_text).to_pydatetime()
    except (ValueError, TypeError):
        return None
    return {"timestamp": timestamp, "ip": ip, "username": username, "status": status}


def parse_line(line, year):
    """Try the auth.log format first, then the custom format."""
    line = line.strip()
    if not line:
        return None
    return _parse_syslog_line(line, year) or _parse_custom_line(line)


def parse_log_text(text, year=None):
    """
    Parse a whole log file (as text).
    Returns (DataFrame, info) where info = {"total_lines", "parsed", "skipped"}.
    """
    if year is None:
        year = datetime.now().year

    records = []
    total_lines = 0
    for line in (text or "").splitlines():
        if not line.strip():
            continue  # ignore blank lines
        total_lines += 1
        record = parse_line(line, year)
        if record:
            records.append(record)

    df = pd.DataFrame(records, columns=COLUMNS)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"])
        df = df.sort_values("timestamp").reset_index(drop=True)

    info = {
        "total_lines": total_lines,
        "parsed": len(df),
        "skipped": total_lines - len(df),
    }
    return df, info
