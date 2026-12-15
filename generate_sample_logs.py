"""Generate a fake SSH auth log (syslog style) with simulated attacks.
All IPs are from documentation ranges (RFC 5737) - nothing real."""
import random
from datetime import datetime, timedelta

random.seed(42)
START = datetime(2026, 12, 15, 8, 0, 0)
USERS = ["alice", "bob", "carol", "dave"]
lines = []


def add(t, msg):
    stamp = f"{t:%b} {t.day:>2} {t:%H:%M:%S}"
    lines.append((t, f"{stamp} server sshd[{random.randint(1000, 9999)}]: {msg}"))


# 1) Normal activity (+ occasional typo)
for _ in range(120):
    t = START + timedelta(minutes=random.randint(0, 600), seconds=random.randint(0, 59))
    u, ip = random.choice(USERS), f"10.0.0.{random.randint(2, 30)}"
    if random.random() < 0.1:
        add(t, f"Failed password for {u} from {ip} port {random.randint(30000, 60000)} ssh2")
    add(t + timedelta(seconds=5), f"Accepted password for {u} from {ip} port {random.randint(30000, 60000)} ssh2")

# 2) Brute force on root
t0 = START + timedelta(hours=3)
for i in range(40):
    add(t0 + timedelta(seconds=i * 4),
        f"Failed password for invalid user root from 203.0.113.45 port {random.randint(30000, 60000)} ssh2")

# 3) Password spraying: one IP, many usernames
t0 = START + timedelta(hours=5)
for i, u in enumerate(["admin", "test", "oracle", "ubuntu", "git", "postgres", "guest", "pi", "user", "ftp", "demo", "support"]):
    add(t0 + timedelta(seconds=i * 20),
        f"Failed password for invalid user {u} from 198.51.100.23 port {random.randint(30000, 60000)} ssh2")

# 4) Possible compromise: many failures then success
t0 = START + timedelta(hours=7)
for i in range(20):
    add(t0 + timedelta(seconds=i * 10),
        f"Failed password for admin from 192.0.2.77 port {random.randint(30000, 60000)} ssh2")
add(t0 + timedelta(seconds=215), "Accepted password for admin from 192.0.2.77 port 41234 ssh2")

lines.sort(key=lambda x: x[0])
with open("data/sample_auth.log", "w") as f:
    f.write("\n".join(l for _, l in lines) + "\n")
print(f"Wrote {len(lines)} log lines to data/sample_auth.log")
