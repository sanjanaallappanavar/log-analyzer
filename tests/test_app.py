"""Starts the real Streamlit app (headless) and checks it runs without errors."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).parent.parent / "app.py")


def test_app_loads_without_upload():
    at = AppTest.from_file(APP, default_timeout=30).run()
    assert not at.exception


def test_app_with_each_sample_file():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.radio[0].set_value("Use a sample file").run()
    for name in ["normal.log", "suspicious.log", "custom_format.log", "malformed.log"]:
        at.selectbox[0].set_value(name).run()
        assert not at.exception, name
    # last one is malformed.log: dashboard still shows (2 valid lines)
    assert any("login records parsed" in s.value for s in at.success)


def test_suspicious_sample_shows_alert_metrics():
    at = AppTest.from_file(APP, default_timeout=30).run()
    at.radio[0].set_value("Use a sample file").run()
    at.selectbox[0].set_value("suspicious.log").run()
    assert not at.exception
    values = {m.label: m.value for m in at.metric}
    assert int(values["Critical"]) >= 1
