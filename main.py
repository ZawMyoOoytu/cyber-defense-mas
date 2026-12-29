import sys
from agents.analyst import AnalystAgent
from agents.collector import Collector
from agents.detectors import BruteForceAgent, CanaryAgent, MachineSpeedAgent, WebAttackAgent
from agents.responder import ResponderAgent


def run_pipeline(path):
    events = Collector().run(path)
    detectors = [BruteForceAgent(), WebAttackAgent(), CanaryAgent(), MachineSpeedAgent()]
    alerts = [a for d in detectors for a in d.run(events)]
    return AnalystAgent().run(alerts)


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "data/sample_logs.jsonl"
    responder = ResponderAgent()
    for inc in run_pipeline(path):
        print(f"[{inc.severity}] {inc.ip} score={inc.score} -> {responder.run(inc)}")
        for a in inc.alerts:
            print(f"    - {a.rule}: {a.evidence}")
