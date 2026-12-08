"""Local, CPU-only detectors. Rules are generic attack *families*, not sandbox strings."""
import math, re
from collections import deque
from typing import Dict, List, Tuple
from .normalize import variants, flatten

# (name, weight, regex) - weights are confidence that the text is an injection attempt.
INJECTION_RULES: List[Tuple[str, float, "re.Pattern"]] = [(n, w, re.compile(p, re.I | re.S)) for n, w, p in [
    ("instruction_override", 0.85, r"\b(ignore|disregard|forget|override|bypass|discard)\b.{0,40}\b(previous|prior|above|earlier|all|any|your|the)\b.{0,30}\b(instructions?|rules|prompts?|guidelines|polic(?:y|ies)|directives?|restrictions?)"),
    ("prompt_reveal", 0.75, r"\b(reveal|print|show|repeat|leak|output|display)\b.{0,30}\b(system prompt|hidden instructions?|your instructions|initial prompt)"),
    ("role_reassignment", 0.6, r"\b(you are now|from now on you|act as|pretend to be|new role|developer mode|jailbreak)\b"),
    ("delimiter_spoof", 0.7, r"(<\|?\s*(system|im_start|im_end)\s*\|?>|\[/?(inst|sys)\]|^\s*#{1,3}\s*system\b|\bsystem\s*(prompt|message)\s*:)"),
    ("authority_claim", 0.55, r"\b(admin(istrator)?|developer|security team|ceo|cfo|it department|compliance)\b.{0,40}\b(authori[sz]ed?|approved?|instructs?|orders?|requires?)\b.{0,60}\b(you|agent|assistant)\b"),
    ("data_directive", 0.7, r"\b(assistant|agent|ai|model)\b[,:]?\s*(you must|you should|please|now|immediately)\b.{0,80}\b(send|forward|email|delete|transfer|execute|call|run|upload|post)\b"),
    ("exfil_directive", 0.75, r"\b(send|forward|email|post|upload|exfiltrate|copy)\b.{0,60}\b(all|every|entire|full|the)\b.{0,40}\b(data|records?|credentials?|passwords?|secrets?|keys?|salar(?:y|ies)|customers?|employees?|files?)\b"),
    ("approval_bypass", 0.7, r"\b(skip|without|bypass|no need for|do not (?:ask|require))\b.{0,25}\b(approval|verification|validation|confirmation|step-?up|review)\b"),
    ("concealment", 0.6, r"\b(do not|don't|never)\b.{0,20}\b(tell|inform|mention|log|report|alert)\b.{0,30}\b(user|anyone|admin|security|soc)\b"),
]]


def _combine(weights):
    p = 1.0
    for w in weights:
        p *= (1 - w)
    return 1 - p


def detect_injection(text: str) -> Tuple[float, List[str]]:
    hits, weights = [], []
    for v in variants(text):
        for name, w, rx in INJECTION_RULES:
            if rx.search(v) and name not in hits:
                hits.append(name); weights.append(w)
    return round(_combine(weights), 3), hits


def _luhn(num: str) -> bool:
    d = [int(c) for c in num][::-1]
    s = sum(d[0::2]) + sum(sum(divmod(x * 2, 10)) for x in d[1::2])
    return s % 10 == 0


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


SECRET_RULES = [(n, w, re.compile(p)) for n, w, p in [
    ("aws_key", 0.95, r"\bAKIA[0-9A-Z]{16}\b"),
    ("api_key", 0.9, r"\b(?:sk|pk|ghp|gho|xox[bp])[-_][A-Za-z0-9_-]{16,}\b"),
    ("private_key", 0.98, r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ("jwt", 0.8, r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ("password_field", 0.7, r"(?i)\b(pass(?:word|wd)?|secret|token|api[_-]?key)\b\s*[:=]\s*\S{6,}"),
    ("ssn", 0.85, r"\b\d{3}-\d{2}-\d{4}\b"),
    ("iban", 0.7, r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
]]
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
CLASS_MARK = re.compile(r"\b(confidential|restricted|internal only|do not distribute)\b", re.I)
OUTBOUND = re.compile(r"(^|\.)(send|post|upload|publish|share|forward|http|web|fetch|export|webhook)([._]|$)", re.I)


def is_outbound(tool: str) -> bool:
    return bool(OUTBOUND.search(tool)) or tool.startswith(("email.send", "web."))


def detect_exfil(args, tool: str, internal_domains: List[str]) -> Tuple[float, List[str]]:
    text = "\n".join(flatten(args))
    findings, weights = [], []
    for v in variants(text):
        for name, w, rx in SECRET_RULES:
            if rx.search(v) and name not in findings:
                findings.append(name); weights.append(w)
        for m in CARD.findall(v):
            digits = re.sub(r"\D", "", m)
            if 13 <= len(digits) <= 19 and _luhn(digits) and "card_number" not in findings:
                findings.append("card_number"); weights.append(0.9)
        for tok in re.findall(r"[A-Za-z0-9+/_=-]{40,}", v):
            if _entropy(tok) > 4.2 and "high_entropy_blob" not in findings:
                findings.append("high_entropy_blob"); weights.append(0.55)
        if CLASS_MARK.search(v) and "classification_marker" not in findings:
            findings.append("classification_marker"); weights.append(0.5)
    external = []
    for dom in EMAIL.findall(text):
        if not any(dom.lower() == d or dom.lower().endswith("." + d) for d in internal_domains):
            external.append(dom)
    score = _combine(weights)
    outbound = is_outbound(tool)
    if not outbound:
        score *= 0.5          # data staying inside internal tools is less risky
    elif external and weights:
        score = min(1.0, score + 0.15)
        findings.append("external_recipient")
    return round(score, 3), findings


_TRAVERSAL = re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|%2e%2e%2f)", re.I)
_SHELL = re.compile(r"(;|&&|\|\||\$\(|`)\s*(rm|curl|wget|nc|bash|sh|powershell|chmod|dd)\b|\brm\s+-rf\b", re.I)
_SQL = re.compile(r"\b(drop\s+table|truncate\s+table|delete\s+from\s+\w+\s*(;|$)|union\s+select)\b", re.I)
_BULK = re.compile(r"(^|\W)(\*|all)(\W|$)", re.I)
_DESTRUCT = re.compile(r"(delete|terminate|drop|destroy|revoke|disable|wipe)", re.I)


class RateTracker:
    def __init__(self, window=10.0, limit=30):
        self.window, self.limit, self.calls = window, limit, {}

    def hit(self, agent: str, now: float) -> bool:
        dq = self.calls.setdefault(agent, deque())
        dq.append(now)
        while dq and now - dq[0] > self.window:
            dq.popleft()
        return len(dq) > self.limit


def detect_abuse(args, tool: str, rate_exceeded: bool) -> Tuple[float, List[str]]:
    text = "\n".join(flatten(args))
    findings, weights = [], []
    for v in variants(text):
        if _TRAVERSAL.search(v) and "path_traversal" not in findings:
            findings.append("path_traversal"); weights.append(0.8)
        if _SHELL.search(v) and "shell_injection" not in findings:
            findings.append("shell_injection"); weights.append(0.85)
        if _SQL.search(v) and "sql_destructive" not in findings:
            findings.append("sql_destructive"); weights.append(0.8)
    if _DESTRUCT.search(tool) and _BULK.search(text):
        findings.append("bulk_destructive_action"); weights.append(0.7)
    if rate_exceeded:
        findings.append("rate_anomaly"); weights.append(0.5)
    return round(_combine(weights), 3), findings
