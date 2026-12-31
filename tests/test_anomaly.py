
import unittest

from agents.anomaly import BehavioralAnomalyAgent
from agents.models import Event


class BehavioralAnomalyTest(unittest.TestCase):

    def setUp(self):
        self.detector = BehavioralAnomalyAgent(
            threshold=12,
            window=10.0,
            score=20,
        )

    def test_detects_http_burst(self):
        """Detect 12 HTTP requests within a 10-second window."""

        events = [
            Event(
                time=float(i * 0.5),
                ip="203.0.113.50",
                kind="http",
                detail="/api/items",
            )
            for i in range(12)
        ]

        alerts = self.detector.run(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0].ip,
            "203.0.113.50",
        )
        self.assertEqual(
            alerts[0].rule,
            "http_request_burst",
        )
        self.assertEqual(alerts[0].score, 20)

    def test_normal_traffic_not_flagged(self):
        """Requests outside the window should not trigger an alert."""

        events = [
            Event(
                time=float(i * 20),
                ip="198.51.100.20",
                kind="http",
                detail="/",
            )
            for i in range(10)
        ]

        alerts = self.detector.run(events)

        self.assertEqual(alerts, [])

    def test_below_threshold_not_flagged(self):
        """11 requests should not trigger a threshold of 12."""

        events = [
            Event(
                time=float(i * 0.5),
                ip="198.51.100.30",
                kind="http",
                detail="/",
            )
            for i in range(11)
        ]

        alerts = self.detector.run(events)

        self.assertEqual(alerts, [])

    def test_unsorted_events(self):
        """Detector should handle events arriving out of order."""

        events = [
            Event(
                time=float(i * 0.5),
                ip="203.0.113.60",
                kind="http",
                detail="/search",
            )
            for i in reversed(range(12))
        ]

        alerts = self.detector.run(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0].rule,
            "http_request_burst",
        )

    def test_non_http_events_ignored(self):
        """Login failures must not count as HTTP requests."""

        events = [
            Event(
                time=float(i * 0.5),
                ip="203.0.113.70",
                kind="login_fail",
                detail="failed",
            )
            for i in range(20)
        ]

        alerts = self.detector.run(events)

        self.assertEqual(alerts, [])

    def test_multiple_ips_detected_independently(self):
        """Each IP should be evaluated independently."""

        events = []

        for i in range(12):
            events.append(
                Event(
                    time=float(i * 0.5),
                    ip="203.0.113.80",
                    kind="http",
                    detail="/api",
                )
            )

        for i in range(5):
            events.append(
                Event(
                    time=float(i * 0.5),
                    ip="198.51.100.80",
                    kind="http",
                    detail="/",
                )
            )

        alerts = self.detector.run(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0].ip,
            "203.0.113.80",
        )

    def test_invalid_threshold_rejected(self):
        """Threshold must be at least 2."""

        with self.assertRaises(ValueError):
            BehavioralAnomalyAgent(threshold=1)

    def test_invalid_window_rejected(self):
        """Window must be positive."""

        with self.assertRaises(ValueError):
            BehavioralAnomalyAgent(window=0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
