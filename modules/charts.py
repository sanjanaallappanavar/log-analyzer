"""
charts.py - Plotly charts for the dashboard.
Each function returns a figure, or None when there is nothing to draw.
"""
import pandas as pd
import plotly.express as px

import config


def _style(fig, title):
    fig.update_layout(
        title=dict(text=title, font=dict(size=16, color=config.NAVY)),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=config.NAVY),
        margin=dict(l=10, r=10, t=50, b=10),
        legend_title_text="",
    )
    return fig


def events_over_time(df):
    """Stacked bars: failed vs successful logins over time."""
    if df.empty:
        return None
    span = df["timestamp"].max() - df["timestamp"].min()
    if span <= pd.Timedelta(hours=2):
        freq = "1min"
    elif span <= pd.Timedelta(days=2):
        freq = "1h"
    else:
        freq = "1D"

    counts = (
        df.groupby([pd.Grouper(key="timestamp", freq=freq), "status"])
        .size().reset_index(name="count")
    )
    fig = px.bar(
        counts, x="timestamp", y="count", color="status",
        color_discrete_map={"failed": config.FAILED_COLOR, "success": config.SUCCESS_COLOR},
        labels={"timestamp": "Time", "count": "Events"},
    )
    return _style(fig, "Login Events Over Time")


def top_failed_ips(df, top_n=10):
    """Horizontal bars: IPs with the most failed logins."""
    failed = df[df["status"] == "failed"]
    if failed.empty:
        return None
    counts = failed["ip"].value_counts().head(top_n).reset_index()
    counts.columns = ["ip", "failed_logins"]
    fig = px.bar(
        counts.sort_values("failed_logins"), x="failed_logins", y="ip", orientation="h",
        labels={"failed_logins": "Failed logins", "ip": "IP address"},
    )
    fig.update_traces(marker_color=config.FAILED_COLOR)
    return _style(fig, "Top IPs by Failed Logins")


def severity_chart(alerts_df):
    """Bar chart: number of alerts per severity level."""
    if alerts_df.empty:
        return None
    counts = (
        alerts_df["Severity"].value_counts()
        .reindex(config.SEVERITY_ORDER, fill_value=0).reset_index()
    )
    counts.columns = ["Severity", "Alerts"]
    fig = px.bar(
        counts, x="Severity", y="Alerts", color="Severity",
        color_discrete_map=config.SEVERITY_COLORS,
    )
    fig.update_layout(showlegend=False)
    return _style(fig, "Alerts by Severity")


def status_donut(df):
    """Donut chart: successful vs failed logins."""
    if df.empty:
        return None
    counts = df["status"].value_counts().reset_index()
    counts.columns = ["status", "count"]
    fig = px.pie(
        counts, names="status", values="count", hole=0.55,
        color="status",
        color_discrete_map={"failed": config.FAILED_COLOR, "success": config.SUCCESS_COLOR},
    )
    return _style(fig, "Successful vs Failed Logins")
