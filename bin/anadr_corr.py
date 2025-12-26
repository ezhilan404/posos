#!/usr/bin/env python3
import json, sys, datetime, os
from collections import defaultdict

def load_json(p, d):
    try:
        return json.load(open(os.path.expanduser(p)))
    except:
        return d

def correlate(timeline, net):
    sensitive = load_json("~/posos/config/sensitive_paths.json", [])
    setuid = load_json("~/posos/config/setuid_binaries.json", [])

    hits = []
    for pid, evs in timeline.items():
        pid = int(pid)
        for i, e in enumerate(evs):
            if not isinstance(e, dict):
                continue

            # Sensitive file write/read + outbound connection in 5 sec
            if e.get("type") in ("file_write","file_read") and e.get("path"):
                p = e["path"]
                if any((s.endswith("/") and p.startswith(s)) or p==s for s in sensitive):
                    t1 = datetime.datetime.fromisoformat(e["timestamp"])
                    for c in net.get("connections", []):
                        if c.get("pid")==pid:
                            t2 = datetime.datetime.fromisoformat(c["timestamp"])
                            if 0 <= (t2 - t1).total_seconds() <= 5:
                                hits.append({
                                    "pid": pid,
                                    "binary": c.get("binary"),
                                    "protocol": c.get("protocol"),
                                    "local": c.get("local"),
                                    "remote": c.get("remote"),
                                    "file": p,
                                    "file_time": e["timestamp"],
                                    "conn_time": c["timestamp"],
                                    "reason": "Sensitive file access followed by outbound connection within 5s"
                                })

            # Rule 1: setuid binary exec + outbound conn
            if e.get("type")=="exec" and e.get("binary") in setuid:
                t1 = datetime.datetime.fromisoformat(e["timestamp"])
                for c in net.get("connections", []):
                    if c.get("pid")==pid:
                        t2 = datetime.datetime.fromisoformat(c["timestamp"])
                        if 0 <= (t2 - t1).total_seconds() <= 5:
                            hits.append({
                                "pid": pid,
                                "binary": e["binary"],
                                "remote": c.get("remote"),
                                "reason": "Setuid binary execution followed by outbound connection within 5s"
                            })
    return hits

def main():
    if len(sys.argv)!=3:
        print("Usage: anadr_corr.py <timeline.json> <network_activity.json>")
        sys.exit(1)
    tl = load_json(sys.argv[1], {})
    net = load_json(sys.argv[2], {})
    h = correlate(tl, net)
    print(json.dumps({"time":datetime.datetime.now(datetime.UTC).isoformat(),"suspicious":h},indent=2))

if __name__=="__main__":
    main()
