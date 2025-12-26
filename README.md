# POS-OS + ANADR — Stateful Kernel-Driven Host & Network Attack Intelligence Platform

**_“Execute → Capture Kernel Truth → Build Causal Timelines → Validate Behavior → Correlate with Network → Recommend Response.”_**

---

## 🧠 Overview

POS-OS is a **Kali Linux native, CLI-first security intelligence platform** that converts everyday command execution into **forensic-grade, process-centric, state-aware evidence** and correlates it with network activity to detect real attack patterns. It is designed to be:

- **Actively usable today** on a personal hacking workstation (Kali)
- **Explainable via kernel evidence**, not coarse heuristics
- **Stealth-aware**, avoiding repeated network rescans
- **Stateful**, maintaining short-term execution history
- **ML-ready**, using numeric suspicion scoring for future upgrades
- **Enterprise-usable in future roles** (EDR + NDR + DFIR fusion)

This project is not built for showcase — it is built to **be used, replayed, and improved continuously**.

---

## 🧱 Architecture & Purpose

| Component | Purpose | Importance |
|---|---|---|
| `posos.py` | Crash-safe CLI command execution wrapper with optional `strace` capture | Prevents full shell crash, ensures transparency, enables evidence collection |
| `syscall_analyzer.py` | Extracts low-noise security signals and file access behavior | Raw syscalls are noisy — structured facts are required for detection and ML |
| `timeline_builder.py` | Reconstructs **per-PID causal timelines ordered by real syscall timestamps** | Enables forensic narratives, attack preparation detection, and correlation |
| `cbsv/baseline.json` | Continuously learned **personal behavioral baseline** + deviation scoring | Personalization, noise reduction, stealth preservation, future ML training |
| `anadr_netmon.py` | Passive **socket snapshot mapped to PID + binary** using `ss -tunp` | Network data without PID is incomplete — this makes it correlatable |
| `anadr_corr.py` | Correlates **privileged exec → sensitive file → outbound network follow-up** within bounded time windows | Prevents false positives, increases confidence, avoids heavy rescans |
| `anadr_decider.py` | **State machine + rolling memory + soft response recommendations** | Converts detections into operator-grade intelligence, not destructive actions |

---

## 🔍 Detection Confidence Model

Privilege escalation suspicion is evaluated using **multiple dimensions**:

- **Explicit Confidence** → Direct privilege-altering syscalls
- **Implicit Confidence** → Execution of setuid-root or capability-changing binaries
- **Contextual Confidence** → Sensitive file access indicating preparation
- **Causal Correlation** → Privilege gain followed by network activity by same PID
- **Deviation Score (CBSV)** → Novel/uncommon behavior raises suspicion
- **Numeric Suspicion Score** → Enables ML-based escalation abuse classification later

ANADR **never fires on a single signal** — it waits for **evidence + context + correlation**.

---

## 🧪 Sample Intelligence Output

```json
{
  "state": "CONFIRMED_ATTACK",
  "suspicion_score": 58,
  "analysis": [
    "Sensitive file write detected after privileged exec",
    "Outbound TCP connection mapped to same PID"
  ],
  "recommended_actions": [
    "Inspect sensitive file modifications",
    "Track process network endpoints without rescanning",
    "Consider isolating host if activity repeats"
  ]
}
```

This output proves your system is working in an **explainable, process-anchored, non-destructive incident intelligence mode**.

---

## 🔥 Why This Project is Flagship-Grade

- Uses **kernel truth** (`strace`) instead of trusting user-space tools
- **PID-anchored correlation** eliminates coarse false positives
- **Forensic timelines** enable replayable incident narratives
- **Stealth preserved** by avoiding repeated scanning
- **Behavioral baseline learning** evolves system intelligence over time
- **Hybrid EDR + NDR + DFIR** design makes it future enterprise-usable
- **ML-ready numeric scoring** enables future attack risk classification
- **State-based decisions**, not coarse allow/deny flags
- **No destructive responses yet**, so it's safe and usable today

---

## 🧭 Future Roadmap (Next Upgrades You Will Add)

1. Machine Learning suspicion scoring for escalation abuse risk
2. CBSV sequence-deviation learning
3. ANADR cross-PID attack chain correlation
4. Honeypot breach simulation integration
5. ARTAF offensive validation integration
6. Soft isolation recommendations
7. Full NDR (protocol anomaly scoring) layer

These upgrades will make the system **increasingly useful over time** without being showcase-only.

---

## 📌 Installation & Usage (Kali CLI)

Add to PATH:

```bash
echo 'export PATH=$PATH:$HOME/posos/bin' >> ~/.bashrc
source ~/.bashrc
```

Run commands transparently:

```bash
posos.py ls /etc
```

Run with kernel tracing:

```bash
posos.py --trace passwd
```

Capture passive network snapshot:

```bash
anadr_netmon.py > network_activity.json
```

Run host ↔ network correlation:

```bash
anadr_corr.py timeline.json network_activity.json
```

Get stateful incident intelligence:

```bash
anadr_decider.py timeline.json corr.json
```

---

## 👨‍💻 Author

**Ezhilan (ezhil404)**  
**“Security intelligence is built by breaking systems and understanding them from first principles.”**
````markdown
