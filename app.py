"""
app.py - Streamlit dashboard (the file you run).
    streamlit run app.py
"""
from pathlib import Path

import streamlit as st

import config
from modules import charts
from modules.alerts import build_alerts, compute_statistics
from modules.parser import parse_log_text

SAMPLE_DIR = Path(__file__).parent / "sample_logs"

st.set_page_config(page_title="Log Analyzer & Attack Detection", page_icon="🛡️", layout="wide")

# ---------- Styling (navy + teal) ----------
st.markdown(f"""
<style>
.stApp {{ background-color: {config.BACKGROUND}; }}
.banner {{
    background: linear-gradient(90deg, {config.NAVY} 0%, {config.NAVY_LIGHT} 60%, {config.TEAL_DARK} 100%);
    padding: 1.4rem 1.6rem; border-radius: 12px; margin-bottom: 1.2rem;
}}
.banner h1 {{ color: white; margin: 0; font-size: 1.8rem; }}
.banner p {{ color: #B7F0E8; margin: 0.3rem 0 0 0; }}
[data-testid="stSidebar"] {{ background-color: {config.NAVY}; }}
[data-testid="stSidebar"] * {{ color: white !important; }}
[data-testid="stMetric"] {{
    background: white; border-left: 5px solid {config.TEAL}; border-radius: 10px;
    padding: 0.8rem 1rem; box-shadow: 0 1px 4px rgba(10,31,68,0.12);
}}
[data-testid="stMetricLabel"] p {{ color: {config.NAVY}; font-weight: 600; }}
[data-testid="stMetricValue"] {{ color: {config.TEAL_DARK}; }}
h2, h3 {{ color: {config.NAVY}; }}
.stButton button, .stDownloadButton button {{
    background-color: {config.TEAL}; color: white; border: none; border-radius: 8px;
}}
.stButton button:hover, .stDownloadButton button:hover {{ background-color: {config.TEAL_DARK}; color: white; }}
</style>
<div class="banner">
  <h1>🛡️ Log File Analyzer &amp; Cyber Attack Detection</h1>
  <p>Upload an SSH authentication log to find brute-force attacks and suspicious logins.</p>
</div>
""", unsafe_allow_html=True)

# ---------- Sidebar: detection rules (values come from config.py) ----------
with st.sidebar:
    st.header("Detection Rules")
    st.markdown(f"""
**Brute force**  
{config.BRUTE_FORCE_THRESHOLD}+ failed logins from one IP within {config.BRUTE_FORCE_WINDOW_MINUTES} min  
(High at {config.BRUTE_FORCE_HIGH_THRESHOLD}+)

**Password spraying**  
{config.SPRAY_THRESHOLD}+ different usernames from one IP

**Success after brute force**  
Login succeeds after a brute-force burst

**Odd-hour login**  
Successful login between {config.ODD_HOURS_START:02d}:00 and {config.ODD_HOURS_END:02d}:00
""")
    st.divider()
    st.caption("Severity: Critical > High > Medium > Low")

# ---------- Step 1: get the log text ----------
source = st.radio("Log source", ["Upload a file", "Use a sample file"], horizontal=True)

log_text, file_name = None, None
if source == "Upload a file":
    uploaded = st.file_uploader("Upload a .log or .txt file", type=config.ALLOWED_EXTENSIONS)
    if uploaded is not None:
        file_name = uploaded.name
        log_text = uploaded.getvalue().decode("utf-8", errors="ignore")
else:
    samples = sorted(p.name for p in SAMPLE_DIR.glob("*") if p.suffix in (".log", ".txt"))
    if samples:
        choice = st.selectbox("Sample file", samples)
        file_name = choice
        log_text = (SAMPLE_DIR / choice).read_text(encoding="utf-8", errors="ignore")
    else:
        st.warning("No sample files found in the sample_logs folder.")

if log_text is None:
    st.info("Choose a log file to start the analysis.")
    st.stop()

# ---------- Step 2: parse ----------
df, info = parse_log_text(log_text)

if info["total_lines"] == 0:
    st.error("The file is empty. Please upload a log file with content.")
    st.stop()
if df.empty:
    st.error(
        f"No valid login records found. {info['skipped']} lines were skipped. "
        "Supported formats: Linux auth.log (SSH) or 'timestamp,ip,username,status'."
    )
    st.stop()

st.success(
    f"**{file_name}** - {info['parsed']} login records parsed, "
    f"{info['skipped']} lines skipped (not login events or malformed)."
)

# ---------- Step 3: detect + statistics ----------
alerts_df = build_alerts(df)
stats = compute_statistics(df, alerts_df)

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total Events", stats["total_events"])
c2.metric("Failed Logins", stats["failed"], f"{stats['failure_rate']}% of events", delta_color="off")
c3.metric("Successful Logins", stats["successful"])
c4.metric("Unique IPs", stats["unique_ips"])
c5.metric("Security Alerts", stats["total_alerts"])

s1, s2, s3, s4 = st.columns(4)
s1.metric("Critical", stats["Critical"])
s2.metric("High", stats["High"])
s3.metric("Medium", stats["Medium"])
s4.metric("Low", stats["Low"])

# ---------- Step 4: tabs ----------
tab_overview, tab_alerts, tab_data = st.tabs(["📊 Overview", "🚨 Alerts", "📄 Parsed Data"])

with tab_overview:
    left, right = st.columns(2)
    for column, figure in [
        (left, charts.events_over_time(df)),
        (right, charts.status_donut(df)),
        (left, charts.top_failed_ips(df)),
        (right, charts.severity_chart(alerts_df)),
    ]:
        with column:
            if figure is None:
                st.info("Not enough data for this chart.")
            else:
                st.plotly_chart(figure, width="stretch")

with tab_alerts:
    if alerts_df.empty:
        st.success("No suspicious activity detected in this file.")
    else:
        chosen = st.multiselect("Filter by severity", config.SEVERITY_ORDER, default=config.SEVERITY_ORDER)
        shown = alerts_df[alerts_df["Severity"].isin(chosen)]
        st.dataframe(shown, width="stretch", hide_index=True)
        st.download_button(
            "⬇ Download alerts (CSV)", shown.to_csv(index=False).encode("utf-8"),
            file_name="security_alerts.csv", mime="text/csv",
        )

with tab_data:
    st.dataframe(df, width="stretch", hide_index=True)
    st.download_button(
        "⬇ Download parsed data (CSV)", df.to_csv(index=False).encode("utf-8"),
        file_name="parsed_logs.csv", mime="text/csv",
    )
