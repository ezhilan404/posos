#!/usr/bin/env python3
import subprocess
import json
import datetime
import os
import sys
import re

def get_network_snapshot():
    # Use ss to get socket info with PIDs
    cmd = ["ss", "-tunp"]  # tcp + udp + numeric + process mapping
    output = subprocess.check_output(cmd, text=True)

    connections = []
    listeners = []
    timestamp = datetime.datetime.now(datetime.UTC).isoformat()

    for line in output.split("\n"):
        # Skip header lines
        if line.startswith("Netid") or not line.strip():
            continue

        parts = re.split(r"\s+", line)
        netid = parts[0]
        local = parts[4] if len(parts) > 4 else ""
        remote = parts[5] if len(parts) > 5 else ""
        state = parts[1] if len(parts) > 1 else ""
        process_info = " ".join(parts[6:]) if len(parts) > 6 else ""

        # Extract PID and binary from process info like users:(("python3",pid=14696,fd=3))
        pid_match = re.search(r"pid=(\d+)", process_info)
        bin_match = re.search(r'\(\("([^"]+)"', process_info)

        pid = int(pid_match.group(1)) if pid_match else None
        binary = bin_match.group(1) if bin_match else None

        event = {
            "pid": pid,
            "binary": binary,
            "local": local,
            "remote": remote,
            "protocol": "udp" if netid.startswith("u") else "tcp",
            "state": state,
            "timestamp": timestamp
        }

        # If it's listening, store in listeners
        if state == "LISTEN":
            listeners.append(event)
        else:
            connections.append(event)

    return {
        "timestamp": timestamp,
        "connections": connections,
        "listeners": listeners
    }

def main():
    # No need for extra questions — CLI only
    snapshot = get_network_snapshot()
    print(json.dumps(snapshot, indent=2))

if __name__ == "__main__":
    main()
