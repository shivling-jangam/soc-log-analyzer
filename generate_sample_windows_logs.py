"""Generate a fake Windows Security log export (CSV) with simulated attacks.
Event 4625 = failed logon, 4624 = successful logon. IPs are RFC 5737 doc ranges."""
import random
from datetime import datetime, timedelta

import pandas as pd

random.seed(7)
START = datetime(2026, 12, 15, 8, 0, 0)
USERS = ["alice", "bob", "carol", "dave"]
rows = []


def add(t, eid, user, ip, ltype):
    rows.append({"TimeCreated": t.strftime("%Y-%m-%d %H:%M:%S"), "EventID": eid,
                 "TargetUserName": user, "IpAddress": ip, "LogonType": ltype})


# Normal activity (+ occasional typo) and noisy local logons (no IP) that must be ignored
for _ in range(120):
    t = START + timedelta(minutes=random.randint(0, 600), seconds=random.randint(0, 59))
    u, ip = random.choice(USERS), f"10.0.0.{random.randint(2, 30)}"
    if random.random() < 0.1:
        add(t, 4625, u, ip, 3)
    add(t + timedelta(seconds=5), 4624, u, ip, random.choice([3, 10]))
for _ in range(30):
    add(START + timedelta(minutes=random.randint(0, 600)), 4624, "SYSTEM", "-", 5)

# 1) Brute force on Administrator via RDP
t0 = START + timedelta(hours=3)
for i in range(40):
    add(t0 + timedelta(seconds=i * 4), 4625, "Administrator", "203.0.113.45", 10)
# 2) Password spraying
t0 = START + timedelta(hours=5)
for i, u in enumerate(["admin", "test", "sql", "backup", "svc_web", "helpdesk", "guest", "user1", "scanner", "demo", "it", "support"]):
    add(t0 + timedelta(seconds=i * 20), 4625, u, "198.51.100.23", 3)
# 3) Failures then success = possible compromise
t0 = START + timedelta(hours=7)
for i in range(20):
    add(t0 + timedelta(seconds=i * 10), 4625, "svc_backup", "192.0.2.77", 10)
add(t0 + timedelta(seconds=215), 4624, "svc_backup", "192.0.2.77", 10)

df = pd.DataFrame(rows).sort_values("TimeCreated")
df.to_csv("data/sample_windows_events.csv", index=False)
print(f"Wrote {len(df)} events to data/sample_windows_events.csv")
