#!/usr/bin/env python3
import json, sys, os, datetime
from collections import deque

MEM = os.path.expanduser("~/posos/cbsv/recent_state.json")
MAX = 10

def load_json(p,d):
    try: return json.load(open(os.path.expanduser(p)))
    except: return d

def save_json(p,x):
    os.makedirs(os.path.dirname(p),exist_ok=True)
    json.dump(x,open(p,"w"),indent=2)

def update_mem(e):
    s = load_json(MEM, {"history":[]})
    s["history"].append(e)
    s["history"]=s["history"][-MAX:]
    save_json(MEM,s)

def decide(tl, corr):
    score = 0
    slice_evidence = []

    # privilege or sensitive writes in timeline increase score
    for pid, evs in tl.items():
        for i,e in enumerate(evs):
            if not isinstance(e,dict): continue
            if e.get("type")=="exec" and e.get("binary") and "sudo" in e["binary"]:
                score+=10; slice_evidence.append(e)
            if e.get("type")=="file_write" and e.get("path"):
                score+=15; slice_evidence.append(e)
            if e.get("type")=="file_write" and e.get("path","") in ("/etc/passwd","/etc/sudoers"):
                score+=25; slice_evidence.append(e)

    # correlation hits are high signal
    if corr:
        score+=30
        slice_evidence.extend(corr)

    # map to state
    if score==0: st="OBSERVE"
    elif score<40: st="SUSPICIOUS"
    elif score<70: st="CONFIRMED_ATTACK"
    else: st="RESPONSE_READY"

    rec = []
    if st=="SUSPICIOUS":
        rec=["Watch PID activity","Review new outbound endpoints"]
    if st=="CONFIRMED_ATTACK":
        rec=["Inspect sensitive file modifications","Trace process tree without rescanning"]
    if st=="RESPONSE_READY":
        rec=["Consider isolating host if repetition seen in memory","Escalation + network follow-up pattern warrants response planning"]

    return {"time":datetime.datetime.now(datetime.UTC).isoformat(),"state":st,"score":score,"evidence":slice_evidence,"recommended_actions":rec}

def main():
    if len(sys.argv)!=3:
        print("Usage: anadr_decider.py <timeline.json> <corr.json>")
        sys.exit(1)
    tl = load_json(sys.argv[1], {})
    corr = load_json(sys.argv[2], {}).get("suspicious",[])
    ev = {"time":datetime.datetime.now(datetime.UTC).isoformat(),"corr":corr,"pids":list(tl)}
    update_mem(ev)
    d = decide(tl, corr)
    print(json.dumps(d,indent=2))

if __name__=="__main__":
    main()
