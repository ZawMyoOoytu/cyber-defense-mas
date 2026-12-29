import re
from collections import defaultdict
from .models import Alert

SQLI = re.compile(r"(union\s+select|'\s*or\s+'?1'?\s*=\s*'?1|;\s*drop\s+table)", re.I)
CANARY_PATHS = {"/.env.backup", "/internal/agent-keys"}  # no real user needs these


def by_ip(events):
    groups = defaultdict(list)
    for e in events:
        groups[e.ip].append(e)
    return groups


class BruteForceAgent:
    def run(self, events, limit=5, window=60):
        alerts = []
        for ip, items in by_ip(events).items():
            times = [e.time for e in items if e.kind == "login_fail"]
            for i in range(len(times) - limit + 1):
                if times[i + limit - 1] - times[i] <= window:
                    alerts.append(Alert(ip, "brute_force", 40, f"{limit}+ failed logins in {window}s"))
                    break
        return alerts


class WebAttackAgent:
    def run(self, events):
        alerts = []
        for ip, items in by_ip(events).items():
            hit = next((e for e in items if e.kind == "http" and SQLI.search(e.detail)), None)
            if hit:
                alerts.append(Alert(ip, "sql_injection", 50, hit.detail))
        return alerts


class CanaryAgent:
    def run(self, events):
        alerts = []
        for ip, items in by_ip(events).items():
            hit = next((e for e in items if e.detail in CANARY_PATHS), None)
            if hit:
                alerts.append(Alert(ip, "canary_access", 60, hit.detail))
        return alerts


class MachineSpeedAgent:
    """Hint of an automated/AI attacker: many requests with sub-second gaps."""

    def run(self, events, count=8, max_gap=0.5):
        alerts = []
        for ip, items in by_ip(events).items():
            streak = 1
            for a, b in zip(items, items[1:]):
                streak = streak + 1 if b.time - a.time <= max_gap else 1
                if streak >= count:
                    alerts.append(Alert(ip, "machine_speed", 25, f"{count}+ events, gaps <= {max_gap}s"))
                    break
        return alerts
