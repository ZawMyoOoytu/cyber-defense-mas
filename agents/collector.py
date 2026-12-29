import json
from .models import Event


class Collector:
    """Read a JSON-lines log and return events sorted by time."""

    def run(self, path):
        with open(path, encoding="utf-8") as f:
            events = [Event(**json.loads(line)) for line in f if line.strip()]
        return sorted(events, key=lambda e: e.time)
