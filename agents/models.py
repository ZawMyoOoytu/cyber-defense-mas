from dataclasses import dataclass, field


@dataclass
class Event:
    time: float
    ip: str
    kind: str      # "login_fail" | "http"
    detail: str = ""


@dataclass
class Alert:
    ip: str
    rule: str
    score: int
    evidence: str


@dataclass
class Incident:
    ip: str
    score: int
    severity: str
    alerts: list = field(default_factory=list)
