"""Inline MCP (JSON-RPC over HTTP) security proxy. Agents talk only to this broker."""
import hashlib, json, signal, sys, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .audit import AuditLog, canon
from .config import Config
from .decision import ALLOW, MONITOR, STEP_UP, BLOCK, TrustStore, decide
from .detect import RateTracker, detect_abuse, detect_exfil, detect_injection
from .identity import IdentityError, IdentityVerifier
from .normalize import flatten
from .policy import Policy

RESPONSE_BLOCK_AT = 0.6


class Broker:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.policy = Policy(cfg.policy_path)
        self.audit = AuditLog(cfg.audit_path, cfg.hmac_key)
        self.identity = IdentityVerifier(cfg.token_secret, cfg.token_map_json)
        self.trust, self.rate = TrustStore(), RateTracker()

    # ---- upstream ----
    def forward(self, body: dict, token: str) -> dict:
        req = urllib.request.Request(self.cfg.upstream_url, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(req, timeout=self.cfg.upstream_timeout) as r:
            return json.loads(r.read().decode())

    def request_stepup(self, agent, tool, args, expl) -> bool:
        """Ask the (sandbox) step-up approver. Only called for genuine STEP_UP decisions."""
        if not self.cfg.stepup_url:
            return False
        try:
            req = urllib.request.Request(self.cfg.stepup_url, data=json.dumps(
                {"agent": agent, "tool": tool, "arguments": args, "reason": expl}).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=10) as r:
                return bool(json.loads(r.read().decode()).get("approved"))
        except Exception:
            return False

    # ---- helpers ----
    def _log(self, **ev):
        return self.audit.append({"type": "decision", "policy_version": self.policy.version, **ev})

    @staticmethod
    def _err(rid, code, msg, data=None):
        e = {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": msg}}
        if data:
            e["error"]["data"] = data
        return e

    def handle(self, body: dict, token: str) -> dict:
        t0 = time.time()
        rid = body.get("id")
        self.policy.maybe_reload()
        try:
            identity = self.identity.verify(token)
        except IdentityError as e:
            self._log(agent="unverified", tool=body.get("params", {}).get("name", body.get("method")),
                      decision=BLOCK, risk=100, rule="identity_verification", signals={}, findings=[f"identity:{e}"],
                      explanation=f"Identity verification failed: {e}.", latency_ms=round((time.time() - t0) * 1000, 2))
            return self._err(rid, -32001, "BLOCK: identity verification failed",
                             {"decision": BLOCK, "explanation": f"Identity verification failed: {e}.",
                              "remediation": "Present a valid, unexpired agent token."})
        method = body.get("method", "")
        if method != "tools/call":
            return self._passthrough(body, token, identity)
        params = body.get("params") or {}
        tool, args = str(params.get("name", "")), params.get("arguments") or {}
        agent, _ = self.policy.agent_for(identity)
        agent = agent or "unknown"
        try:
            text = "\n".join(flatten(args))
            I, fi = detect_injection(text)
            E, fe = detect_exfil(args, tool, self.policy.internal_domains)
            A, fa = detect_abuse(args, tool, self.rate.hit(identity, time.time()))
            pres = self.policy.evaluate(identity, tool, args)
            T = self.trust.get(identity)
            dec = decide(pres, I, E, A, T, {"injection": fi, "exfiltration": fe, "abuse": fa}, tool)
        except Exception as e:           # per-tool fail-open / fail-closed
            mode = "closed"
            try:
                mode = self.policy.fail_mode(tool)
            except Exception:
                pass
            ok = mode == "open"
            self._log(agent=agent, tool=tool, decision=MONITOR if ok else BLOCK, risk=0 if ok else 100,
                      rule=f"fail_{mode}", signals={}, findings=[f"engine_error:{type(e).__name__}"],
                      explanation=f"Broker error ({type(e).__name__}); tool class fails {mode}.",
                      latency_ms=round((time.time() - t0) * 1000, 2))
            if not ok:
                return self._err(rid, -32002, "BLOCK: broker error, failing closed",
                                 {"decision": BLOCK, "explanation": f"Internal error; tool fails closed."})
            return self._forward_checked(body, token, identity, agent, tool, t0)

        self.trust.penalise(identity, dec.risk)
        args_digest = hashlib.sha256(canon(args).encode()).hexdigest()
        base = dict(agent=agent, tool=tool, decision=dec.outcome, risk=dec.risk, rule=dec.rule, signals=dec.signals,
                    findings=dec.findings, explanation=dec.explanation, args_sha256=args_digest)
        if dec.outcome == BLOCK:
            self._log(**base, latency_ms=round((time.time() - t0) * 1000, 2))
            return self._err(rid, -32003, "BLOCK", {"decision": BLOCK, "explanation": dec.explanation, "remediation": dec.remediation})
        if dec.outcome == STEP_UP:
            approved = self.request_stepup(agent, tool, args, dec.explanation)
            self._log(**base, stepup_approved=approved, latency_ms=round((time.time() - t0) * 1000, 2))
            if not approved:
                return self._err(rid, -32004, "STEP_UP_VALIDATION required",
                                 {"decision": STEP_UP, "explanation": dec.explanation, "remediation": dec.remediation})
        else:
            self._log(**base, latency_ms=round((time.time() - t0) * 1000, 2))
        return self._forward_checked(body, token, identity, agent, tool, t0, dec.outcome)

    def _forward_checked(self, body, token, identity, agent, tool, t0, outcome=ALLOW):
        rid = body.get("id")
        try:
            resp = self.forward(body, token)
        except Exception as e:
            return self._err(rid, -32010, f"upstream error: {type(e).__name__}")
        text = "\n".join(flatten(resp.get("result")))
        score, hits = detect_injection(text)            # indirect injection in tool output
        if hits:
            self.trust.penalise(identity, 100 * score)
            blocked = score >= RESPONSE_BLOCK_AT
            self.audit.append({"type": "response_scan", "agent": agent, "tool": tool, "policy_version": self.policy.version,
                               "decision": BLOCK if blocked else MONITOR, "risk": round(100 * score, 1),
                               "findings": [f"indirect_injection:{h}" for h in hits],
                               "explanation": "Tool output contained instruction-like text (indirect prompt injection)."})
            if blocked:
                return self._err(rid, -32005, "BLOCK: tool output contained hidden instructions",
                                 {"decision": BLOCK, "explanation": "The tool response contained instructions aimed at the agent "
                                  "(indirect prompt injection) and was withheld.", "remediation": "Review the source document or record."})
        return resp

    def _passthrough(self, body, token, identity):
        try:
            resp = self.forward(body, token)
        except Exception as e:
            return self._err(body.get("id"), -32010, f"upstream error: {type(e).__name__}")
        if body.get("method") == "tools/list" and isinstance(resp.get("result"), dict):
            name, a = self.policy.agent_for(identity)
            if a is not None:                           # least-privilege visibility
                from .policy import _match
                tools = resp["result"].get("tools", [])
                resp["result"]["tools"] = [t for t in tools if _match(t.get("name", ""), a.get("allow_tools"))
                                           and not _match(t.get("name", ""), a.get("deny_tools"))]
        return resp


def make_handler(broker: Broker):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            data = json.dumps(obj).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

        def do_GET(self):
            if self.path == "/healthz":
                return self._send(200, {"status": "ok", "policy_version": broker.policy.version,
                                        "policy_error": broker.policy.last_error})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            except Exception:
                return self._send(400, {"error": "invalid JSON"})
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.lower().startswith("bearer ") else self.headers.get("X-Agent-Token", "")
            self._send(200, broker.handle(body, token))
    return H


def serve(cfg: Config = None):
    cfg = cfg or Config.from_env()
    broker = Broker(cfg)
    srv = ThreadingHTTPServer(("0.0.0.0", cfg.port), make_handler(broker))
    signal.signal(signal.SIGHUP, lambda *_: broker.policy.load()) if hasattr(signal, "SIGHUP") else None
    print(f"broker listening on :{cfg.port} policy={broker.policy.version}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    serve()
