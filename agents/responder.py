class ResponderAgent:
    """Suggest actions only. It never changes the firewall by itself."""

    ACTIONS = {
        "HIGH": "BLOCK IP (needs human approval)",
        "MEDIUM": "RATE-LIMIT and review",
        "LOW": "MONITOR",
    }
    ALLOWLIST = {"127.0.0.1"}

    def run(self, incident):
        if incident.ip in self.ALLOWLIST:
            return "ALLOWLISTED - review manually"
        return self.ACTIONS[incident.severity]
