import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from detector import parse_lines, run_all


def make(n, ip="1.2.3.4"):
    return [f"Dec 15 10:00:{i:02d} srv sshd[1]: Failed password for root from {ip} port 22 ssh2" for i in range(n)]


def test_bruteforce_detected():
    alerts = run_all(parse_lines(make(10)))
    assert "Brute Force" in alerts.alert_type.values


def test_no_alert_for_few_failures():
    assert run_all(parse_lines(make(2))).empty


def test_compromise_detected():
    lines = make(8) + ["Dec 15 10:01:30 srv sshd[1]: Accepted password for root from 1.2.3.4 port 22 ssh2"]
    assert "Possible Compromise" in run_all(parse_lines(lines)).alert_type.values


def test_windows_parser_filters_local_and_maps_events(tmp_path):
    from detector import parse_windows_csv
    p = tmp_path / "w.csv"
    p.write_text(
        "TimeCreated,EventID,TargetUserName,IpAddress,LogonType\n"
        "2026-12-15 10:00:00,4625,admin,203.0.113.5,10\n"
        "2026-12-15 10:00:05,4624,SYSTEM,-,5\n"
        "2026-12-15 10:00:09,4624,alice,10.0.0.5,3\n"
        "2026-12-15 10:00:10,4688,alice,10.0.0.5,3\n")
    df = parse_windows_csv(str(p))
    assert list(df.event) == ["FAILED", "SUCCESS"]


def test_ml_flags_attacker():
    import subprocess, sys, pandas as pd
    from ml_anomaly import detect_anomalies
    from detector import parse_file
    df = parse_file("data/sample_auth.log")
    ml = detect_anomalies(df)
    assert "203.0.113.45" in set(ml[ml.is_anomaly].ip)
