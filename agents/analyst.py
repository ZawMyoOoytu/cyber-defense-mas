from collections import defaultdict
from .models import Incident


class AnalystAgent:
    """Combine alerts per IP into one scored incident."""

    def run(self, alerts):
        groups = defaultdict(list)
        for a in alerts:
            groups[a.ip].append(a)
        incidents = []
        for ip, items in groups.items():
            score = min(100, sum(a.score for a in items))
            severity = "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"
            incidents.append(Incident(ip, score, severity, items))
        return sorted(incidents, key=lambda i: -i.score)
