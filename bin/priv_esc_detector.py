#!/usr/bin/env python3

from cbsv import get_cbsv_score
import json
import os
import sys


# -------------------------------------------------
# Load config helpers
# -------------------------------------------------
def load_setuid_binaries():
    path = os.path.expanduser("~/posos/config/setuid_binaries.json")
    try:
        with open(path, "r") as f:
            return set(json.load(f))
    except Exception:
        return set()


def load_sensitive_paths():
    path = os.path.expanduser("~/posos/config/sensitive_paths.json")
    try:
        with open(path, "r") as f:
            return json.load(f)
    except Exception:
        return []


# -------------------------------------------------
# Core detection logic
# -------------------------------------------------
def detect_privilege_escalation(behavior,timeline=None):
    result = {
        "escalation_detected": False,
        "confidence": {
            "explicit": 0,
            "implicit": 0,
            "contextual": 0
        },
        "score": 0,
        "indicators": [],
        "evidence": {}
    }

    # -------------------------------------------------
    # Rule #1 — Explicit privilege escalation
    # -------------------------------------------------
    explicit_priv_syscalls = {
        "setuid",
        "setgid",
        "setresuid",
        "setresgid",
        "capset"
    }

    privilege_syscalls = set(behavior.get("privilege_syscalls", []))
    explicit_hits = list(privilege_syscalls & explicit_priv_syscalls)

    if explicit_hits:
        result["confidence"]["explicit"] = 1
        result["score"] += 70
        result["indicators"].append("explicit_privilege_escalation")
        result["evidence"]["explicit_syscalls"] = explicit_hits
        result["escalation_detected"] = True  # alert immediately, but continue


    # -------------------------------------------------
    # Rule #2 — Implicit privilege capability (setuid)
    # -------------------------------------------------
    setuid_binaries = load_setuid_binaries()
    executed_binaries = set(behavior.get("executed_binaries", []))
    setuid_hits = list(executed_binaries & setuid_binaries)

    if setuid_hits:
        result["confidence"]["implicit"] = 1
        result["score"] += 30
        result["indicators"].append("setuid_binary_executed")
        result["evidence"]["setuid_binaries"] = setuid_hits


    # -------------------------------------------------
    # Rule #2 (v2) — Contextual abuse (real file writes)
    # -------------------------------------------------
    sensitive_paths = load_sensitive_paths()
    file_activity = behavior.get("file_activity", [])

    contextual_hits = []

    for event in file_activity:
        if event.get("operation") != "write":
            continue

        path = event.get("path", "")

        for sensitive in sensitive_paths:
            # Directory prefix match
            if sensitive.endswith("/") and path.startswith(sensitive):
                contextual_hits.append(event)
                break

            # Exact file match
            if path == sensitive:
                contextual_hits.append(event)
                break

    if contextual_hits:
        result["confidence"]["contextual"] = 1
        result["score"] += 40
        result["indicators"].append("sensitive_file_write")
        result["evidence"]["sensitive_file_writes"] = contextual_hits

        # Escalation requires privilege capability
        if result["confidence"]["implicit"] == 1 or result["confidence"]["explicit"] == 1:
            result["escalation_detected"] = True

    # -------------------------------------------------
    # Timeline enrichment (if escalation detected)
    # -------------------------------------------------
    if result["escalation_detected"] and timeline:
        timeline_evidence = []

        sensitive_paths = load_sensitive_paths()

        for pid, events in timeline.items():
            for i, event in enumerate(events):
                # exec event
                if event.get("type") == "exec":
                    binary = event.get("binary")

                    # check next events for sensitive write
                    for follow in events[i+1:i+6]:
                        if follow.get("type") == "file_write":
                            path = follow.get("path", "")

                            for sensitive in sensitive_paths:
                                if (
                                    (sensitive.endswith("/") and path.startswith(sensitive)) or
                                    (path == sensitive)
                                ):
                                    timeline_evidence.append({
                                        "pid": pid,
                                        "sequence": [
                                            event,
                                            follow
                                        ]
                                    })

        if timeline_evidence:
            result["evidence"]["timeline"] = timeline_evidence
            result["indicators"].append("timeline_confirmed_escalation")

        # -------------------------------------------------
    # CBSV integration (behavioral deviation)
    # -------------------------------------------------
    cbsv_result = get_cbsv_score(behavior)
    cbsv_score = cbsv_result.get("score", 0)

    result["cbsv"] = cbsv_result

    if cbsv_score >= 20:
        result["confidence"]["cbsv"] = "high"
        result["score"] += 20
        result["indicators"].append("high_behavioral_deviation")

    elif cbsv_score > 0:
        result["confidence"]["cbsv"] = "medium"
        result["indicators"].append("behavioral_deviation")

    else:
        result["confidence"]["cbsv"] = "normal"


    return result


# -------------------------------------------------
# CLI entrypoint
# -------------------------------------------------
def main():
    if len(sys.argv) not in (2, 3):
        print("Usage: priv_esc_detector.py <behavior.json> [timeline.json]")
        sys.exit(1)

    behavior_file = sys.argv[1]
    timeline_file = sys.argv[2] if len(sys.argv) == 3 else None

    timeline = None
    if timeline_file:
        try:
            with open(timeline_file, "r") as f:
                timeline = json.load(f)
        except Exception:
            timeline = None


    try:
        with open(behavior_file, "r") as f:
            behavior = json.load(f)
    except Exception as e:
        print(f"Failed to load behavior file: {e}")
        sys.exit(1)

    detection = detect_privilege_escalation(behavior, timeline)
    print(json.dumps(detection, indent=2))


if __name__ == "__main__":
    main()
