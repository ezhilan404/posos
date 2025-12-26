#!/usr/bin/env python3

import json
import os
import sys
from datetime import datetime, timezone

STATE_PATH = os.path.expanduser("~/posos/phs/state.json")


def load_state():
    if not os.path.exists(STATE_PATH):
        return None
    with open(STATE_PATH, "r") as f:
        return json.load(f)


def save_state(state):
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    with open(STATE_PATH, "w") as f:
        json.dump(state, f, indent=2)


def init_phs():
    if os.path.exists(STATE_PATH):
        print("[!] PHS already initialized")
        return

    state = {
        "active_goal": None,
        "active_phase": None,
        "created_at": datetime.now(timezone.utc).isoformat()
    }

    save_state(state)
    print("[+] Personal Hacking System initialized")


def set_goal(goal_name):
    state = load_state()
    if not state:
        print("[!] Run `phs init` first")
        return

    state["active_goal"] = goal_name
    save_state(state)
    print(f"[+] Active goal set to: {goal_name}")


def set_phase(phase):
    state = load_state()
    if not state:
        print("[!] Run `phs init` first")
        return

    state["active_phase"] = phase
    save_state(state)
    print(f"[+] Active phase set to: {phase}")


def status():
    state = load_state()
    if not state:
        print("[!] PHS not initialized")
        return

    print("=== PHS STATUS ===")
    print(f"Goal  : {state['active_goal']}")
    print(f"Phase : {state['active_phase']}")
    print(f"Since : {state['created_at']}")


def main():
    if len(sys.argv) < 2:
        print("Usage: phs <init|goal|phase|status>")
        return

    cmd = sys.argv[1]

    if cmd == "init":
        init_phs()

    elif cmd == "goal" and len(sys.argv) >= 4 and sys.argv[2] == "set":
        set_goal(" ".join(sys.argv[3:]))

    elif cmd == "phase" and len(sys.argv) == 4 and sys.argv[2] == "set":
        set_phase(sys.argv[3])

    elif cmd == "status":
        status()

    else:
        print("Invalid command")


if __name__ == "__main__":
    main()
