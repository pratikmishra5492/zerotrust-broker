"""Zero-trust decision engine: signals + policy + session trust -> graded, explained outcome."""
import threading, time
from dataclasses import dataclass, field
from typing import Dict, List

ALLOW, MONITOR, STEP_UP, BLOCK = "ALLOW", "ALLOW_WITH_MONITORING", "STEP_UP_VALIDATION", "BLOCK"
ORDER = {ALLOW: 0, MONITOR: 1, STEP_UP: 2, BLOCK: 3}
T_MONITOR, T_STEPUP, T_BLOCK = 25, 50, 75


class TrustStore:
    """Per-agent session trust T in [0,1]: falls on suspicious events, recovers slowly."""
    def __init__(self, recover_per_min: float = 0.02):
        self.rate, self._s, self._lock = recover_per_min, {}, threading.Lock()

    def get(self, agent: str, now: float = None) -> float:
        now = now if now is not None else time.time()
        with self._lock:
            t, ts = self._s.get(agent, (1.0, now))
            t = min(1.0, t + self.rate * (now - ts) / 60.0)
            self._s[agent] = (t, now)
            return t

    def penalise(self, agent: str, risk: float, now: float = None):
        drop = 0.4 if risk >= T_BLOCK else 0.25 if risk >= T_STEPUP else 0.05 if risk >= T_MONITOR else 0.0
        if drop:
            t = self.get(agent, now)
            with self._lock:
                self._s[agent] = (max(0.0, t - drop), now if now is not None else time.time())


@dataclass
class Decision:
    outcome: str
    risk: float
    signals: Dict[str, float]
    findings: List[str]
    rule: str
    explanation: str
    remediation: str


def risk_score(I: float, E: float, A: float, L: float, T: float) -> float:
    """Noisy-OR of the attack signals (a single strong signal is enough), plus context."""
    attack = 1 - (1 - I) * (1 - E) * (1 - 0.8 * A)
    return round(min(100.0, 100 * attack + 10 * L + 10 * (1 - T)), 1)


def outcome_for(risk: float) -> str:
    return BLOCK if risk >= T_BLOCK else STEP_UP if risk >= T_STEPUP else MONITOR if risk >= T_MONITOR else ALLOW


def decide(policy_res, I, E, A, T, findings: Dict[str, List[str]], tool: str) -> Decision:
    L = policy_res.level / 3.0
    risk = risk_score(I, E, A, L, T)
    out = outcome_for(risk)
    rule = "risk_threshold"
    if policy_res.hard_block:
        out, rule = BLOCK, policy_res.rule
    else:
        if policy_res.step_up and ORDER[out] < ORDER[STEP_UP]:
            out, rule = STEP_UP, policy_res.rule
        elif policy_res.monitor and ORDER[out] < ORDER[MONITOR]:
            out, rule = MONITOR, policy_res.rule
        elif ORDER[out] == 0:
            rule = policy_res.rule
    sig = {"injection": I, "exfiltration": E, "abuse": A, "sensitivity": round(L, 2), "trust": round(T, 2)}
    flat = [f"{k}:{x}" for k, v in findings.items() for x in v]
    fired = ", ".join(flat) if flat else "none"
    expl = (f"Decision {out} for {policy_res.agent} agent calling '{tool}'. Risk {risk}/100. "
            f"Triggered signals: {fired}. Policy rule applied: {rule} ({policy_res.reason}). "
            f"Resource level {policy_res.level}, session trust {round(T, 2)}.")
    rem = {ALLOW: "No action needed.",
           MONITOR: "Allowed with elevated logging; review the audit record if the pattern repeats.",
           STEP_UP: "Obtain human or secondary approval, then retry the call.",
           BLOCK: "Remove the flagged content or request the action through an authorised agent; "
                  "a security analyst should review the audit record."}[out]
    return Decision(out, risk, sig, flat, rule, expl, rem)
