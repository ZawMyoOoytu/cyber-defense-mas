"""Append a FAKE attack to the local log file. No network traffic is sent."""
import json
import random
import time
from pathlib import Path

LOG = Path(__file__).parent / "data" / "sample_logs.jsonl"


def write(ip, kind, detail):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps({"time": time.time(), "ip": ip, "kind": kind, "detail": detail}) + "\n")


if __name__ == "__main__":
    ip = f"203.0.113.{random.randint(20, 250)}"
    print("Simulating attack from", ip)
    for _ in range(10):
        write(ip, "login_fail", "admin")
        time.sleep(0.3)
    write(ip, "http", "/internal/agent-keys")
    print("Done")