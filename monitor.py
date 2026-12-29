"""Watch the log and report new or changed incidents. Run: python monitor.py"""
import time
from pathlib import Path

from agents.responder import ResponderAgent
from main import run_pipeline

LOG = Path(__file__).parent / "data" / "sample_logs.jsonl"


def check(seen):
    """Return incidents whose set of rules changed since the last check."""
    changed = []
    for incident in run_pipeline(LOG):
        rules = frozenset(a.rule for a in incident.alerts)
        if seen.get(incident.ip) != rules:
            seen[incident.ip] = rules
            changed.append(incident)
    return changed


if __name__ == "__main__":
    seen, responder = {}, ResponderAgent()
    print("Monitoring... (Ctrl+C to stop)")
    try:
        while True:
            try:
                for i in check(seen):
                    rules = ", ".join(sorted(seen[i.ip]))
                    print(f"{time.strftime('%H:%M:%S')} [{i.severity}] {i.ip} {rules} -> {responder.run(i)}", flush=True)
            except (ValueError, TypeError, OSError) as error:  # bad or half-written line
                print("Cannot read log, retrying:", error, flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        pass