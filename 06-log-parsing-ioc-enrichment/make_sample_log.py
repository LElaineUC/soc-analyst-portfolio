"""Generate a SYNTHETIC Windows-style authentication log for practice."""
import random
from datetime import datetime, timedelta

random.seed(42)
base = datetime(2026, 12, 11, 9, 0, 0)
rows = []


def add(ts, eid, user, ip, ltype=3, status="0xC000006D"):
    rows.append((ts, f"{ts:%Y-%m-%dT%H:%M:%SZ} EventID={eid} TargetUser={user} "
                     f"LogonType={ltype} SourceIP={ip} Status={status}"))


staff = ["jdoe", "m.santos", "r.delacruz", "a.reyes", "k.tan"]
internal = ["10.0.1.15", "10.0.1.22", "10.0.2.8"]

# 1) Background noise: normal logons and a few single typos from internal hosts
for _ in range(25):
    add(base + timedelta(seconds=random.randint(0, 10800)), 4624,
        random.choice(staff), random.choice(internal), ltype=2, status="0x0")
for _ in range(10):
    add(base + timedelta(seconds=random.randint(0, 10800)), 4625,
        random.choice(staff), random.choice(internal), ltype=2)

# 2) Password spraying from a Tor exit relay: 8 accounts x 2 tries, 5 s apart
spray_users = ["jdoe", "m.santos", "r.delacruz", "a.reyes", "k.tan", "admin", "svc_backup", "guest"]
start = base + timedelta(minutes=90)
for i in range(16):
    add(start + timedelta(seconds=5 * i), 4625, spray_users[i % 8], "185.220.101.45")

# 3) Brute force on one account from another source, then a successful logon
start = base + timedelta(minutes=120)
for i in range(12):
    add(start + timedelta(seconds=3 * i), 4625, "admin", "45.33.32.156")
add(start + timedelta(seconds=45), 4624, "admin", "45.33.32.156", status="0x0")

rows.sort(key=lambda r: r[0])
with open("sample_auth.log", "w", encoding="utf-8") as f:
    f.write("\n".join(line for _, line in rows) + "\n")
print(f"Wrote {len(rows)} synthetic events to sample_auth.log")