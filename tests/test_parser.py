from pathlib import Path

from modules.parser import parse_log_text

SAMPLES = Path(__file__).parent.parent / "sample_logs"


def test_parses_failed_and_accepted_authlog_lines():
    text = (
        "Dec 10 08:15:01 srv sshd[1]: Failed password for invalid user admin from 203.0.113.5 port 22 ssh2\n"
        "Dec 10 08:15:09 srv sshd[1]: Accepted password for alice from 192.0.2.10 port 22 ssh2\n"
    )
    df, info = parse_log_text(text, year=2026)
    assert len(df) == 2
    assert df.loc[0, "status"] == "failed" and df.loc[0, "username"] == "admin"
    assert df.loc[1, "status"] == "success" and df.loc[1, "ip"] == "192.0.2.10"
    assert info["skipped"] == 0


def test_parses_custom_format():
    df, _ = parse_log_text("2026-12-10 08:00:00,192.0.2.5,bob,failed\n")
    assert len(df) == 1 and df.loc[0, "username"] == "bob"


def test_empty_and_garbage_do_not_crash():
    for text in ["", "   \n\n", "garbage\nmore garbage", None]:
        df, info = parse_log_text(text)
        assert df.empty
        assert info["parsed"] == 0


def test_invalid_ip_and_bad_date_are_skipped():
    text = (
        "Dec 10 09:00:05 srv sshd[1]: Failed password for bob from 999.999.1.1 port 22 ssh2\n"
        "2026-13-45 99:99:99,192.0.2.5,eve,failed\n"
    )
    df, info = parse_log_text(text, year=2026)
    assert df.empty and info["skipped"] == 2


def test_malformed_sample_file():
    df, info = parse_log_text((SAMPLES / "malformed.log").read_text(), year=2026)
    assert info["parsed"] == 2 and info["skipped"] == 5
