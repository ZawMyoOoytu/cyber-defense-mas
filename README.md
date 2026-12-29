# Cyber Defense Multi-Agent System (prototype)

Rule-based agents detect attacks in web logs. A local LLM explains each incident.

Flow: Log -> Detector agents -> Analyst -> Responder -> Monitor / Dashboard

| Agent | Detects or does |
|---|---|
| BruteForce | 5+ failed logins within 60 seconds |
| WebAttack | SQL injection patterns |
| Canary | access to hidden trap paths |
| MachineSpeed | requests faster than a person can act |
| Analyst | combines alerts into a score and severity |
| Responder | suggests an action (never blocks by itself) |

## Run

Needs Python 3.9+. No packages to install.

    python main.py            # analyse the sample log once
    python -m unittest        # test with the sample log
    python monitor.py         # live alerts
    python dashboard.py       # http://127.0.0.1:8000
    python simulate.py        # add a fake attack

## Web server log (Nginx/Apache format)

    python weblog.py serve             # practice server on port 8080
    python weblog.py watch access.log  # second terminal

`watch` replaces `data/sample_logs.jsonl` and saves a copy as `data/sample_logs.backup.jsonl`.

## LLM explanations (optional)

Install Ollama, then `ollama pull llama3.2:1b` and set `OLLAMA_MODEL=llama3.2:1b`.

## Limits

- Prototype for learning; not for production use.
- Detection is rule-based and easy to evade.
- The small local model can state things wrongly. Trust the evidence column.
- The dashboard has no login, so it listens on 127.0.0.1 only.
