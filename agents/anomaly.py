
from collections import defaultdict

from .models import Alert


class BehavioralAnomalyAgent:
    """
    Detect unusually high HTTP request bursts from a single IP.

    This is a deterministic behavioral heuristic, not a trained ML model.
    Events are evaluated using a sliding time window.
    """

    def __init__(self, threshold=12, window=10.0, score=20):
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
        if window <= 0:
            raise ValueError("window must be greater than 0")

        self.threshold = threshold
        self.window = window
        self.score = score

    def run(self, events):
        groups = defaultdict(list)

        for event in events:
            if event.kind == "http":
                groups[event.ip].append(event.time)

        alerts = []

        for ip, timestamps in groups.items():
            timestamps.sort()

            left = 0
            max_count = 0
            max_start = 0
            max_end = 0

            for right in range(len(timestamps)):
                while (
                    timestamps[right] - timestamps[left] > self.window
                ):
                    left += 1

                count = right - left + 1

                if count > max_count:
                    max_count = count
                    max_start = timestamps[left]
                    max_end = timestamps[right]

            if max_count >= self.threshold:
                alerts.append(
                    Alert(
                        ip=ip,
                        rule="http_request_burst",
                        score=self.score,
                        evidence=(
                            f"{max_count} HTTP requests within "
                            f"{self.window}s "
                            f"(from {max_start:.3f}s "
                            f"to {max_end:.3f}s)"
                        ),
                    )
                )

        return alerts
