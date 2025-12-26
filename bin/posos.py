#!/usr/bin/env python3


# --trace to trace syscalls during command execution and log outputs


import os
import sys
import json
import subprocess
import hashlib
from datetime import datetime, timezone

BASE_DIR = os.path.expanduser("~/posos")
LOG_DIR = os.path.join(BASE_DIR, "logs")
EVIDENCE_DIR = os.path.join(BASE_DIR, "evidence")

os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(EVIDENCE_DIR, exist_ok=True)


# -------------------------------------------------
# Load operator context from PHS (READ ONLY)
# -------------------------------------------------
def load_operator_context():
    phs_state_path = os.path.expanduser("~/posos/phs/state.json")

    if not os.path.exists(phs_state_path):
        return None

    try:
        with open(phs_state_path, "r") as f:
            state = json.load(f)
            return {
                "goal": state.get("active_goal"),
                "phase": state.get("active_phase")
            }
    except Exception:
        return None


# -------------------------------------------------
# Hash helper (stdout / stderr integrity)
# -------------------------------------------------
def hash_data(data: str):
    return hashlib.sha256(data.encode()).hexdigest()


# -------------------------------------------------
# Execute command (with optional syscall tracing)
# -------------------------------------------------
def execute_command(command, trace=False):
    timestamp = datetime.now(timezone.utc).isoformat()
    date_str = datetime.now(timezone.utc).date().isoformat()

    evidence_path = os.path.join(EVIDENCE_DIR, date_str)
    os.makedirs(evidence_path, exist_ok=True)

    stdout = ""
    stderr = ""
    syscalls_file = None

    if trace:
        syscalls_file = os.path.join(
            evidence_path, f"cmd_{int(datetime.now().timestamp()*1000)}.syscalls"
        )

        full_cmd = ["strace", "-f", "-tt", "-o", syscalls_file] + command
    else:
        full_cmd = command

    try:
        result = subprocess.run(
            full_cmd,
            capture_output=True,
            text=True
        )
        stdout = result.stdout
        stderr = result.stderr

    except Exception as e:
        stderr = str(e)

    operator_context = load_operator_context()

    log_entry = {
        "timestamp": timestamp,
        "command": command,
        "trace_enabled": trace,
        "stdout_hash": hash_data(stdout),
        "stderr_hash": hash_data(stderr),
        "stdout": stdout,
        "stderr": stderr,
        "syscalls_file": syscalls_file,
    }

    if operator_context:
        log_entry["operator_context"] = operator_context

    log_file = os.path.join(LOG_DIR, f"{date_str}.json")

    logs = []

    if os.path.exists(log_file):
        try:
            with open(log_file, "r") as f:
                logs = json.load(f)
                if not isinstance(logs, list):
                    logs = []
        except Exception:
        
            logs = []


    logs.append(log_entry)

    with open(log_file, "w") as f:
        json.dump(logs, f, indent=2)

    print(stdout, end="")
    if stderr:
        print(stderr, file=sys.stderr)


# -------------------------------------------------
# CLI entry
# -------------------------------------------------
def main():
    if len(sys.argv) < 2:
        print("Usage: posos.py [--trace] <command> [args...]")
        sys.exit(1)

    trace = False
    args = sys.argv[1:]

    if args[0] == "--trace":
        trace = True
        args = args[1:]

    execute_command(args, trace=trace)


if __name__ == "__main__":
    main()
