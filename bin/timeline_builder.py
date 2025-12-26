#!/usr/bin/env python3

import sys
import json
import re
from collections import defaultdict

# -------------------------------------------------
# Parse a single syscall line
# -------------------------------------------------
def parse_syscall_line(line):
  
    m = re.match(r"(\d+)\s+([\d:.]+)\s+(\w+)\((.*)\)", line)
    if not m:
        return None

    pid = int(m.group(1))
    timestamp = m.group(2)
    syscall = m.group(3)
    args = m.group(4)

    event = {
        "pid": pid,
        "timestamp": timestamp,
        "syscall": syscall
    }

    # execve → exec event
    if syscall == "execve":
        path_match = re.search(r'"([^"]+)"', args)
        if path_match:
            event["type"] = "exec"
            event["binary"] = path_match.group(1)
            return event

    # openat → file read/write
    if syscall == "openat":
        path_match = re.search(r'"([^"]+)"', args)
        flags_match = re.search(r"O_[A-Z|_]+", args)

        if path_match and flags_match:
            flags = flags_match.group(0)

            if "O_WRONLY" in flags or "O_RDWR" in flags:
                event["type"] = "file_write"
            else:
                event["type"] = "file_read"

            event["path"] = path_match.group(1)
            return event

    # exit
    if syscall in ("exit", "exit_group"):
        event["type"] = "exit"
        return event

    return None


# -------------------------------------------------
# Build timelines
# -------------------------------------------------
def build_timeline(syscall_file):
    timelines = defaultdict(list)

    with open(syscall_file, "r") as f:
        for line in f:
            event = parse_syscall_line(line)
            if event:
                timelines[event["pid"]].append(event)

    # Sort each PID timeline by timestamp
    for pid in timelines:
        timelines[pid].sort(key=lambda e: e["timestamp"])

    return timelines


# -------------------------------------------------
# CLI
# -------------------------------------------------
def main():
    if len(sys.argv) != 2:
        print("Usage: timeline_builder.py <cmd_*.syscalls>")
        sys.exit(1)

    syscall_file = sys.argv[1]
    timeline = build_timeline(syscall_file)

    print(json.dumps(timeline, indent=2))


if __name__ == "__main__":
    main()
