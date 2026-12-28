"""Public AEGIS educational preview: synthetic SSH log detection, no response actions."""
import argparse
import ipaddress
import json
import re
import sqlite3
import unittest
from collections import defaultdict, deque
from datetime import datetime, timezone

# Simplified authentication parser adapted from the private AEGIS sensor design.
FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?\S+ from (\S+) port \d+")
THRESHOLD, WINDOW = 5, 60


def parse(line):
    match = FAIL.search(line)
    if not match:
        return None
    try:
        stamp = datetime.fromisoformat(line.split()[0].replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            return None
        ip = str(ipaddress.ip_address(match.group(1)))
    except (ValueError, IndexError):
        return None
    return stamp.timestamp(), ip


def analyze(lines):
    """Track per-IP failures in an inclusive 60-second rolling window."""
    events = sorted(event for line in lines if (event := parse(line)) is not None)
    windows = defaultdict(deque)
    alerts = []
    with sqlite3.connect(":memory:") as db:
        db.execute("CREATE TABLE events(ts REAL, ip TEXT)")
        db.execute("CREATE TABLE alerts(ts REAL, ip TEXT, failures INTEGER)")
        for ts, ip in events:
            db.execute("INSERT INTO events VALUES (?, ?)", (ts, ip))
            q = windows[ip]
            while q and ts - q[0] > WINDOW:
                q.popleft()
            q.append(ts)
            if len(q) == THRESHOLD:
                db.execute("INSERT INTO alerts VALUES (?, ?, ?)", (ts, ip, len(q)))
                alerts.append({"rule": "DEMO-001", "ip": ip, "failed_logins": len(q),
                               "timestamp": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
                               "assessment": "Possible brute force; analyst review required"})
        return {"events": db.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                "alerts": alerts, "response": "none (read-only demo)"}


def sample(count=5, ip="192.0.2.10", start=0):
    return [f"2026-01-01T00:{(start+i*5)//60:02d}:{(start+i*5)%60:02d}Z demo sshd: Failed password for demo from {ip} port 22222 ssh2"
            for i in range(count)]


class Tests(unittest.TestCase):
    def test_threshold(self):
        self.assertEqual(len(analyze(sample())["alerts"]), 1)

    def test_below_threshold(self):
        self.assertEqual(analyze(sample(4))["alerts"], [])

    def test_independent_ips(self):
        self.assertEqual(analyze(sample(3) + sample(3, "192.0.2.11"))["alerts"], [])

    def test_expiry(self):
        self.assertEqual(analyze(sample(4) + sample(1, start=120))["alerts"], [])

    def test_invalid(self):
        self.assertEqual(analyze(["invalid log"])["events"], 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=["siem_demo.py"], verbosity=2)
    else:
        print(json.dumps(analyze(sample()), indent=2))
