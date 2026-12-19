"""
config.py - All settings in one place.
Change a number here and the whole app changes (no need to edit other files).
"""

# ---------- Detection thresholds ----------
BRUTE_FORCE_THRESHOLD = 5        # failed logins from one IP ...
BRUTE_FORCE_WINDOW_MINUTES = 5   # ... within this many minutes = brute force
BRUTE_FORCE_HIGH_THRESHOLD = 10  # this many failures in the window = High severity

SPRAY_THRESHOLD = 5              # one IP trying this many different usernames = password spraying

ODD_HOURS_START = 0              # logins from 00:00 ...
ODD_HOURS_END = 5                # ... up to (not including) 05:00 are "odd hours"

# ---------- Severity ----------
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]   # most serious first

SEVERITY_COLORS = {
    "Critical": "#DC2626",
    "High": "#F97316",
    "Medium": "#FBBF24",
    "Low": "#60A5FA",
}

# ---------- Theme colors (navy + teal) ----------
NAVY = "#0A1F44"
NAVY_LIGHT = "#16336B"
TEAL = "#14B8A6"
TEAL_DARK = "#0F766E"
BACKGROUND = "#F4F7FA"
FAILED_COLOR = "#EF6461"
SUCCESS_COLOR = TEAL

# ---------- Files ----------
ALLOWED_EXTENSIONS = ["log", "txt"]
