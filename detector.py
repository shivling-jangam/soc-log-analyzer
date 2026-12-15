"""Core detection logic for the SOC Log Analyzer."""
import argparse
import re
from datetime import timedelta

import pandas as pd

FAILED_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s+\S+\s+sshd\[\d+\]:\s+Failed password for "
    r"(?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)
ACCEPT_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s+\S+\s+sshd\[\d+\]:\s+Accepted \w+ for "
    r"(?P<user>\S+) from (?P<ip>[\d.]+)"
)


def parse_lines(lines, year=2026):
    """Turn raw log lines into a DataFrame: time, event, user, ip."""
    rows = []
    for line in lines:
        for regex, event in ((FAILED_RE, "FAILED"), (ACCEPT_RE, "SUCCESS")):
            m = regex.match(line.strip())
            if m:
                ts = " ".join(m["ts"].split())
                rows.append({
                    "time": pd.to_datetime(f"{year} {ts}", format="%Y %b %d %H:%M:%S"),
                    "event": event, "user": m["user"], "ip": m["ip"],
                })
                break
    return pd.DataFrame(rows, columns=["time", "event", "user", "ip"])


def parse_file(path, year=2026):
    with open(path, errors="ignore") as f:
        return parse_lines(f, year)


def detect_bruteforce(df, threshold=5, window_min=5):
    """>= threshold failed logins from one IP inside a sliding window. MITRE T1110.001"""
    alerts = []
    fails = df[df.event == "FAILED"]
    for ip, g in fails.groupby("ip"):
        times = g["time"].sort_values().tolist()
        best, best_range, i = 0, None, 0
        for j, t in enumerate(times):
            while t - times[i] > timedelta(minutes=window_min):
                i += 1
            if j - i + 1 > best:
                best, best_range = j - i + 1, (times[i], t)
        if best >= threshold:
            alerts.append({
                "alert_type": "Brute Force", "severity": "High" if best >= 20 else "Medium",
                "ip": ip, "count": best, "first_seen": best_range[0], "last_seen": best_range[1],
                "mitre": "T1110.001 Password Guessing",
                "recommendation": "Block IP at firewall, enable fail2ban / rate limiting.",
            })
    return alerts


def detect_spraying(df, min_users=5):
    """One IP failing against many different usernames. MITRE T1110.003"""
    alerts = []
    fails = df[df.event == "FAILED"]
    for ip, g in fails.groupby("ip"):
        n = g["user"].nunique()
        if n >= min_users:
            alerts.append({
                "alert_type": "Password Spraying", "severity": "High", "ip": ip, "count": n,
                "first_seen": g["time"].min(), "last_seen": g["time"].max(),
                "mitre": "T1110.003 Password Spraying",
                "recommendation": "Block IP, enforce MFA, review targeted accounts.",
            })
    return alerts


def detect_compromise(df, threshold=5, lookback_min=10):
    """Successful login right after many failures from the same IP. MITRE T1078"""
    alerts = []
    for _, s in df[df.event == "SUCCESS"].iterrows():
        prior = df[(df.event == "FAILED") & (df.ip == s.ip) &
                   (df.time < s.time) & (df.time >= s.time - timedelta(minutes=lookback_min))]
        if len(prior) >= threshold:
            alerts.append({
                "alert_type": "Possible Compromise", "severity": "Critical", "ip": s.ip,
                "count": len(prior), "first_seen": prior.time.min(), "last_seen": s.time,
                "mitre": "T1078 Valid Accounts",
                "recommendation": f"Disable account '{s.user}', reset credentials, investigate session.",
            })
    return alerts


def run_all(df, threshold=5, window_min=5, min_users=5):
    alerts = detect_bruteforce(df, threshold, window_min) + detect_spraying(df, min_users) \
        + detect_compromise(df, threshold)
    order = {"Critical": 0, "High": 1, "Medium": 2}
    out = pd.DataFrame(alerts)
    if not out.empty:
        out = out.sort_values("severity", key=lambda s: s.map(order)).reset_index(drop=True)
    return out


def parse_windows_csv(path_or_buffer):
    """Parse a Windows Security CSV export (Event 4625 failed / 4624 success).

    Required columns: TimeCreated, EventID, TargetUserName, IpAddress. Optional: LogonType.
    Local logons (no remote IP) and non-network logon types are dropped.
    """
    raw = pd.read_csv(path_or_buffer)
    raw = raw[raw["EventID"].isin([4624, 4625])].copy()
    if "LogonType" in raw.columns:  # keep network(3) and RDP(10) for successes
        raw = raw[(raw["EventID"] == 4625) | (raw["LogonType"].isin([3, 10]))]
    raw["IpAddress"] = raw["IpAddress"].astype(str).str.strip()
    raw = raw[~raw["IpAddress"].isin(["-", "", "nan", "::1", "127.0.0.1"])]
    out = pd.DataFrame({
        "time": pd.to_datetime(raw["TimeCreated"]),
        "event": raw["EventID"].map({4625: "FAILED", 4624: "SUCCESS"}),
        "user": raw["TargetUserName"].astype(str),
        "ip": raw["IpAddress"],
    })
    return out.sort_values("time").reset_index(drop=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="SOC log analyzer (Linux SSH / Windows Security)")
    ap.add_argument("logfile", nargs="?", default=None)
    ap.add_argument("--type", choices=["linux", "windows"], default="linux")
    ap.add_argument("--ml", action="store_true", help="also run ML anomaly detection")
    ap.add_argument("--out", default="reports/alerts.csv")
    a = ap.parse_args()
    if a.type == "windows":
        df = parse_windows_csv(a.logfile or "data/sample_windows_events.csv")
    else:
        df = parse_file(a.logfile or "data/sample_auth.log")
    alerts = run_all(df)
    alerts.to_csv(a.out, index=False)
    print(f"Parsed {len(df)} events -> {len(alerts)} rule-based alerts saved to {a.out}")
    if not alerts.empty:
        print(alerts[["severity", "alert_type", "ip", "count"]].to_string(index=False))
    if a.ml:
        from ml_anomaly import detect_anomalies
        ml = detect_anomalies(df)
        flagged = ml[ml.is_anomaly]
        ml.to_csv("reports/ml_anomalies.csv", index=False)
        print(f"\nML: {len(flagged)} anomalous IP-windows out of {len(ml)}")
        print(flagged[["ip", "window_start", "failed", "distinct_users", "anomaly_score", "reason"]].to_string(index=False))
