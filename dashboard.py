"""Local dashboard: python dashboard.py, then open http://127.0.0.1:8000"""
import threading
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agents.responder import ResponderAgent
from explain import ask, build_prompt
from main import run_pipeline

LOG = Path(__file__).parent / "data" / "sample_logs.jsonl"
COLORS = {"HIGH": "#c62828", "MEDIUM": "#e65100", "LOW": "#2e7d32"}


# The model is slow, so it runs in the background, one incident at a time.
cache, lock = {}, threading.Lock()


def worker(key, prompt):
    try:
        cache[key] = ask(prompt)
    except (OSError, ValueError, KeyError) as error:
        cache[key] = f"LLM not available ({error}). Restart the dashboard to retry."
    finally:
        lock.release()


def explanation(incident):
    key = (incident.ip, tuple(sorted(a.rule for a in incident.alerts)))
    if key not in cache and lock.acquire(blocking=False):
        threading.Thread(target=worker, args=(key, build_prompt(incident)), daemon=True).start()
    return cache.get(key, "Waiting for the LLM...")


def render():
    incidents = run_pipeline(LOG)
    responder = ResponderAgent()
    cards = "".join(
        f"<div class='n' style='border-color:{color}'><b>{sum(i.severity == level for i in incidents)}</b>{level}</div>"
        for level, color in COLORS.items()
    )
    rows = ""
    for i in incidents:
        # Log text comes from the attacker, so always escape it.
        evidence = "".join(f"<li><b>{escape(a.rule)}</b>: {escape(a.evidence)}</li>" for a in i.alerts)
        rows += (
            f"<tr><td style='color:{COLORS[i.severity]}'><b>{i.severity}</b></td><td>{escape(i.ip)}</td>"
            f"<td>{i.score}</td><td><ul>{evidence}</ul></td><td>{escape(responder.run(i))}</td><td>{escape(explanation(i))}</td></tr>"
        )
    return f"""<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<title>Cyber Defense Dashboard</title><style>
body{{font-family:system-ui,sans-serif;margin:24px;background:#fafafa;color:#222}}
.n{{display:inline-block;background:#fff;border-top:5px solid;padding:12px 28px;margin-right:12px}}
.n b{{display:block;font-size:32px}}
table{{border-collapse:collapse;width:100%;background:#fff;margin-top:20px}}
th,td{{border:1px solid #ddd;padding:10px;text-align:left;vertical-align:top}}
ul{{margin:0;padding-left:18px}}</style></head><body>
<h1>Cyber Defense Dashboard</h1><p>Simulated data. Refreshes every 5 seconds.</p>{cards}
<table><tr><th>Severity</th><th>IP</th><th>Score</th><th>Evidence</th><th>Suggested action</th><th>LLM explanation</th></tr>{rows}</table>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            status, page = 200, render()
        except Exception as error:  # e.g. a half-written log line
            status, page = 500, f"<pre>{escape(str(error))}</pre>"
        body = page.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print("Open http://127.0.0.1:8000  (Ctrl+C to stop)")
    try:
        ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
    except KeyboardInterrupt:
        pass