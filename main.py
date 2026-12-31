
import sys

from agents.analyst import AnalystAgent
from agents.collector import Collector
from agents.detectors import (
    BruteForceAgent,
    CanaryAgent,
    MachineSpeedAgent,
    WebAttackAgent,
)
from agents.anomaly import BehavioralAnomalyAgent
from agents.responder import ResponderAgent


def run_pipeline(path):
    events = Collector().run(path)

    detectors = [
        BruteForceAgent(),
        WebAttackAgent(),
        CanaryAgent(),
        MachineSpeedAgent(),
        BehavioralAnomalyAgent(),
    ]

    alerts = [
        alert
        for detector in detectors
        for alert in detector.run(events)
    ]

    return AnalystAgent().run(alerts)


if __name__ == "__main__":
    path = (
        sys.argv[1]
        if len(sys.argv) > 1
        else "data/sample_logs.jsonl"
    )

    responder = ResponderAgent()

    for incident in run_pipeline(path):
        print(
            f"[{incident.severity}] "
            f"{incident.ip} "
            f"score={incident.score} "
            f"-> {responder.run(incident)}"
        )

        for alert in incident.alerts:
            print(f"    - {alert.rule}: {alert.evidence}")
