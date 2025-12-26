#!/usr/bin/env python3

import sys
import json
import re
from collections import Counter

# -------------------------
# Syscall categories
# -------------------------
PROCESS_SYSCALLS = {
    "execve", "fork", "vfork", "clone", "exit", "exit_group", "wait4"
}

FILE_SYSCALLS = {
    "open", "openat", "read", "write", "close",
    "stat", "fstat", "lstat", "unlink", "rename",
    "chmod", "chown", "access"
}

NETWORK_SYSCALLS = {
    "socket", "connect", "accept", "bind",
    "listen", "sendto", "recvfrom", "sendmsg", "recvmsg"
}

PRIV_ESC_SYSCALLS = {
    "setuid", "setgid", "setresuid", "setresgid",
    "capset", "prctl"
}

# -------------------------
# Helpers
# -------------------------
def extract_syscall(line: str):
    """
    Extract syscall name from an strace line.
    Works with:
    PID TIMESTAMP syscall(...)
    """
    match = re.search(r"\s([a-zA-Z_][a-zA-Z0-9_]*)\(", line)
    if match:
        return match.group(1)
    return None

# -------------------------
# Main
# -------------------------
def main():
    if len(sys.argv) != 2:
        print("Usage: syscall_analyzer.py <syscall_file>")
        sys.exit(1)

    syscall_file = sys.argv[1]

    try:
        with open(syscall_file, "r") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"File not found: {syscall_file}")
        sys.exit(1)

    syscall_counts = Counter()
    categorized = {
        "process": set(),
        "file": set(),
        "network": set(),
        "privilege": set(),
        "unknown": set(),
    }

    executed_binaries = set()
    file_activity = []


    for line in lines:
        syscall = extract_syscall(line)
        if not syscall:
            continue
        
        # Capture executed binary paths from execve
        if syscall == "execve":
            match = re.search(r'execve\("([^"]+)"', line)
            if match:
                executed_binaries.add(match.group(1))

        if syscall == "openat":
            pid_match = re.match(r"^(\d+)", line)
            path_match = re.search(r'"([^"]+)"', line)
            flags_match = re.search(r"O_[A-Z|_]+", line)

            if pid_match and path_match and flags_match:
                pid = int(pid_match.group(1))
                path = path_match.group(1)
                flags = flags_match.group(0)

                if "O_WRONLY" in flags or "O_RDWR" in flags:
                    operation = "write"
                else:
                    operation = "read"

                file_activity.append({
                    "pid": pid,
                    "path": path,
                    "operation": operation
                })


        syscall_counts[syscall] += 1

        if syscall in PROCESS_SYSCALLS:
            categorized["process"].add(syscall)
        elif syscall in FILE_SYSCALLS:
            categorized["file"].add(syscall)
        elif syscall in NETWORK_SYSCALLS:
            categorized["network"].add(syscall)
        elif syscall in PRIV_ESC_SYSCALLS:
            categorized["privilege"].add(syscall)
        else:
            categorized["unknown"].add(syscall)

    result = {
        "summary": {
            "total_syscalls": sum(syscall_counts.values()),
            "process_activity": len(categorized["process"]),
            "file_activity": len(categorized["file"]),
            "network_activity": len(categorized["network"]),
            "privilege_activity": len(categorized["privilege"]),
            "unknown_activity": len(categorized["unknown"])
        },
        "process_syscalls": sorted(categorized["process"]),
        "executed_binaries": sorted(executed_binaries),
        "file_syscalls": sorted(categorized["file"]),
        "file_activity": file_activity,
        "network_syscalls": sorted(categorized["network"]),
        "privilege_syscalls": sorted(categorized["privilege"]),
        "unknown_syscalls": sorted(categorized["unknown"]),
    }

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
