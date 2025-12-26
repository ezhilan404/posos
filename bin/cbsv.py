#!/usr/bin/env python3

import json
import os
import sys
from collections import defaultdict

BASELINE_PATH = os.path.expanduser("~/posos/cbsv/baseline.json")


# -------------------------------------------------
# Helpers
# -------------------------------------------------
def load_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r") as f:
            return json.load(f)
    except Exception:
        return default

def get_cbsv_score(behavior):
    baseline = load_json(BASELINE_PATH, None)
    if baseline is None or baseline.get("samples", 0) == 0:
        return {"score": 0, "reasons": []}

    score = 0
    reasons = []

    for sc in behavior.get("process_syscalls", []):
        if sc not in baseline["syscalls"]:
            score += 10
            reasons.append(f"Unknown syscall observed: {sc}")

    for event in behavior.get("file_activity", []):
        path = event.get("path")
        op = event.get("operation")

        if path and path not in baseline["files"]:
            score += 15
            reasons.append(f"New file accessed: {path}")

        if op and op not in baseline["operations"]:
            score += 5
            reasons.append(f"New operation observed: {op}")

    return {"score": score, "reasons": reasons}


def save_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


# -------------------------------------------------
# Baseline initialization
# -------------------------------------------------
def init_baseline():
    if os.path.exists(BASELINE_PATH):
        print("[!] Baseline already exists")
        return

    baseline = {
        "samples": 0,
        "syscalls": {},
        "files": {},
        "operations": {}
    }

    save_json(BASELINE_PATH, baseline)
    print("[+] CBSV baseline initialized")


# -------------------------------------------------
# Learning mode
# -------------------------------------------------
def learn_behavior(behavior):
    baseline = load_json(BASELINE_PATH, None)
    if baseline is None:
        print("[!] Baseline not initialized. Run `cbsv.py init`")
        return

    baseline["samples"] += 1

    # Syscalls
    for sc in behavior.get("process_syscalls", []):
        baseline["syscalls"][sc] = baseline["syscalls"].get(sc, 0) + 1

    # File activity
    for event in behavior.get("file_activity", []):
        path = event.get("path")
        op = event.get("operation")

        if path:
            baseline["files"][path] = baseline["files"].get(path, 0) + 1
        if op:
            baseline["operations"][op] = baseline["operations"].get(op, 0) + 1

    save_json(BASELINE_PATH, baseline)
    print("[+] Behavior learned")


# -------------------------------------------------
# Deviation scoring
# -------------------------------------------------
def score_deviation(behavior):
    baseline = load_json(BASELINE_PATH, None)
    if baseline is None or baseline.get("samples", 0) == 0:
        print("[!] No baseline data. Run learn mode first.")
        return

    deviation = {
        "score": 0,
        "reasons": []
    }

    # ---- Syscall deviation ----
    for sc in behavior.get("process_syscalls", []):
        if sc not in baseline["syscalls"]:
            deviation["score"] += 10
            deviation["reasons"].append(f"Unknown syscall observed: {sc}")

    # ---- File deviation ----
    for event in behavior.get("file_activity", []):
        path = event.get("path")
        op = event.get("operation")

        if path and path not in baseline["files"]:
            deviation["score"] += 15
            deviation["reasons"].append(f"New file accessed: {path}")

        if op and op not in baseline["operations"]:
            deviation["score"] += 5
            deviation["reasons"].append(f"New operation observed: {op}")

    print(json.dumps(deviation, indent=2))


# -------------------------------------------------
# CLI
# -------------------------------------------------
def main():
    if len(sys.argv) < 2:
        print("Usage: cbsv.py <init|learn|check> [behavior.json]")
        sys.exit(1)

    cmd = sys.argv[1]

    if cmd == "init":
        init_baseline()

    elif cmd in ("learn", "check") and len(sys.argv) == 3:
        behavior_path = sys.argv[2]
        try:
            with open(behavior_path, "r") as f:
                behavior = json.load(f)
        except Exception as e:
            print(f"Failed to load behavior file: {e}")
            return

        if cmd == "learn":
            learn_behavior(behavior)
        else:
            score_deviation(behavior)

    else:
        print("Invalid command")


if __name__ == "__main__":
    main()
