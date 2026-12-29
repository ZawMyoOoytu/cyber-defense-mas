"""LLM Analyst: explain each incident with a local Ollama model. Run: python explain.py"""
import json
import os
import urllib.request
from pathlib import Path

from agents.responder import ResponderAgent
from main import run_pipeline

LOG = Path(__file__).parent / "data" / "sample_logs.jsonl"
URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")


# Plain facts per rule, so a small model does not have to guess.
MEANING = {
    "brute_force": "Many failed logins in a short time: someone is guessing passwords.",
    "sql_injection": "A web request contained SQL code: an attempt to read or damage the database.",
    "canary_access": "A hidden trap address was opened: normal users never go there.",
    "machine_speed": "Requests came faster than a person can act: likely an automated tool.",
}
CHECK = {
    "brute_force": "Check whether any login from this IP succeeded.",
    "sql_injection": "Check the web server and database logs for returned data or errors.",
    "canary_access": "Check what else this IP opened and whether any keys need replacing.",
    "machine_speed": "Check which accounts and pages the tool targeted.",
}


def build_prompt(incident):
    findings = "\n".join("- " + MEANING.get(a.rule, a.rule) for a in incident.alerts)
    checks = "\n".join("- " + CHECK[a.rule] for a in incident.alerts if a.rule in CHECK)
    # Raw log text is left out on purpose: an attacker could write instructions in it.
    return (
        "You help the defenders who protect our own website. Our security system "
        "flagged a visitor. Summarise the incident notes below for our staff in at most "
        "4 simple sentences: first what was detected, then what to check. "
        "Use only these notes.\n"
        f"IP address: {incident.ip}\nSeverity: {incident.severity}\n"
        f"What happened:\n{findings}\nWhat to check:\n{checks}"
    )


def ask(prompt):
    body = json.dumps({"model": MODEL, "prompt": prompt, "stream": False, "options": {"temperature": 0}}).encode()
    request = urllib.request.Request(URL, body, {"Content-Type": "application/json"})
    # Ignore system proxy settings: Ollama runs on this computer.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=300) as response:
        return json.load(response)["response"].strip()


if __name__ == "__main__":
    responder = ResponderAgent()
    for i in run_pipeline(LOG)[:3]:  # top 3 only, local models can be slow
        print(f"\n[{i.severity}] {i.ip} -> {responder.run(i)}", flush=True)
        try:
            print(ask(build_prompt(i)))
        except (OSError, ValueError, KeyError) as error:
            print(f"LLM not available ({error}). Is Ollama running and '{MODEL}' downloaded?")