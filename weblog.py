"""Feed a real web server log (Nginx/Apache format) into the system.

    python weblog.py serve               practice web server, writes access.log
    python weblog.py watch access.log    send that log to monitor.py / dashboard.py
"""
import json
import re
import shutil
import sys
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote_plus

HERE = Path(__file__).parent
EVENTS = HERE / "data" / "sample_logs.jsonl"
BACKUP = HERE / "data" / "sample_logs.backup.jsonl"
LINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3})')
STATIC = (".css", ".js", ".png", ".jpg", ".gif", ".ico", ".svg", ".woff2")


def parse(line):
    """Return an event dict, or None for lines we skip."""
    match = LINE.match(line)
    if not match:
        return None
    ip, stamp, method, target, status = match.groups()
    path = target.split("?")[0]
    if path.lower().endswith(STATIC):
        return None  # a normal page loads many of these at once
    when = datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    failed_login = method == "POST" and "login" in path.lower() and status in ("401", "403")
    kind = "login_fail" if failed_login else "http"
    return {"time": when, "ip": ip, "kind": kind, "detail": unquote_plus(target)}


def watch(log_path):
    if EVENTS.exists() and not BACKUP.exists():
        shutil.copy(EVENTS, BACKUP)  # keep the sample data
    EVENTS.write_text("", encoding="utf-8")
    print(f"Watching {log_path} (Ctrl+C to stop)")
    with open(log_path, encoding="utf-8", errors="replace") as source:
        pending = ""
        while True:
            chunk = source.readline()
            if not chunk:
                time.sleep(0.5)
                continue
            pending += chunk
            if not pending.endswith("\n"):
                continue  # the server has not finished this line yet
            event, pending = parse(pending), ""
            if event:
                with open(EVENTS, "a", encoding="utf-8") as out:
                    out.write(json.dumps(event) + "\n")
                print(event["ip"], event["kind"], ascii(event["detail"][:80]))


class Practice(BaseHTTPRequestHandler):
    def reply(self, status):
        stamp = datetime.now().astimezone().strftime("%d/%b/%Y:%H:%M:%S %z")
        with open(HERE / "access.log", "a", encoding="utf-8") as log:
            log.write(f'{self.client_address[0]} - - [{stamp}] "{self.requestline}" {status} -\n')
        self.send_response(status)
        self.end_headers()
        self.wfile.write(f"Practice server: {status}\n".encode())

    def do_GET(self):
        self.reply(200 if self.path == "/" else 404)

    def do_POST(self):
        self.reply(401)  # every practice login fails


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["serve"]:
            print("Practice server on http://127.0.0.1:8080")
            ThreadingHTTPServer(("127.0.0.1", 8080), Practice).serve_forever()
        elif len(sys.argv) == 3 and sys.argv[1] == "watch":
            watch(sys.argv[2])
        else:
            print(__doc__)
    except KeyboardInterrupt:
        pass