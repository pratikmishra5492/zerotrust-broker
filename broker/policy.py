"""Human-readable per-agent least-privilege policy (YAML) with hot reload."""
import fnmatch, hashlib, os, threading
from dataclasses import dataclass, field
from typing import List, Optional
import yaml

LEVELS = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}


class PolicyError(Exception):
    pass


@dataclass
class PolicyResult:
    hard_block: bool = False
    step_up: bool = False
    monitor: bool = False
    rule: str = ""
    reason: str = ""
    level: int = 1
    agent: str = ""
    extra: List[str] = field(default_factory=list)


def _match(tool: str, patterns) -> Optional[str]:
    for p in patterns or []:
        if fnmatch.fnmatch(tool, p):
            return p
    return None


class Policy:
    def __init__(self, path: str):
        self.path, self._lock = path, threading.Lock()
        self.data, self.version, self._sig, self.last_error = {}, "none", None, ""
        self.load()

    def _parse(self, raw: str) -> dict:
        d = yaml.safe_load(raw)
        if not isinstance(d, dict) or "agents" not in d:
            raise PolicyError("policy must be a mapping with an 'agents' section")
        for name, a in d["agents"].items():
            lvl = a.get("max_resource_level", "Public")
            if lvl not in LEVELS:
                raise PolicyError(f"agent {name}: unknown level {lvl}")
            if not a.get("identity_prefix"):
                raise PolicyError(f"agent {name}: identity_prefix required")
        return d

    def load(self):
        with open(self.path, "r", encoding="utf-8") as f:
            raw = f.read()
        d = self._parse(raw)
        with self._lock:                       # atomic swap, no restart
            self.data = d
            self.version = hashlib.sha256(raw.encode()).hexdigest()[:12]
            st = os.stat(self.path)
            self._sig = (st.st_mtime_ns, st.st_size)
            self.last_error = ""

    def maybe_reload(self) -> bool:
        try:
            st = os.stat(self.path)
            if (st.st_mtime_ns, st.st_size) == self._sig:
                return False
            self.load()
            return True
        except Exception as e:                 # keep the last known good policy
            self.last_error = str(e)
            try:
                st = os.stat(self.path); self._sig = (st.st_mtime_ns, st.st_size)
            except OSError:
                pass
            return False

    @property
    def internal_domains(self) -> List[str]:
        return [d.lower() for d in self.data.get("internal_domains", [])]

    def agent_for(self, identity: str):
        for name, a in self.data["agents"].items():
            if identity.startswith(a["identity_prefix"]):
                return name, a
        return None, None

    def fail_mode(self, tool: str) -> str:
        for cls in self.data.get("tool_classes", []):
            if _match(tool, cls.get("patterns")):
                return cls.get("fail_mode", "closed")
        return "closed"

    def tool_class(self, tool: str) -> str:
        for cls in self.data.get("tool_classes", []):
            if _match(tool, cls.get("patterns")):
                return cls.get("name", "unnamed")
        return "default"

    def sensitivity(self, tool: str, args) -> int:
        if isinstance(args, dict):
            for k in ("classification", "sensitivity", "level"):
                v = args.get(k)
                if isinstance(v, str) and v.capitalize() in LEVELS:
                    return LEVELS[v.capitalize()]
        for rule in self.data.get("tool_sensitivity", []):
            if _match(tool, [rule.get("pattern", "")]):
                return LEVELS.get(rule.get("level", "Internal"), 1)
        return LEVELS.get(self.data.get("default_level", "Internal"), 1)

    def evaluate(self, identity: str, tool: str, args) -> PolicyResult:
        with self._lock:
            data = self.data
        name, a = self.agent_for(identity)
        res = PolicyResult(agent=name or "unknown")
        res.level = self.sensitivity(tool, args)
        if not a:
            return PolicyResult(hard_block=True, rule="no_policy_for_identity", agent="unknown", level=res.level,
                                reason=f"identity '{identity}' has no policy (default is {data.get('default_decision', 'BLOCK')})")
        d = _match(tool, a.get("deny_tools"))
        if d:
            res.hard_block, res.rule, res.reason = True, f"deny_tools:{d}", f"{name} agent is explicitly denied '{d}'"
            return res
        if not _match(tool, a.get("allow_tools")):
            res.hard_block, res.rule, res.reason = True, "not_in_allow_tools", f"tool '{tool}' is not in the allow-list of the {name} agent"
            return res
        ceiling = LEVELS[a.get("max_resource_level", "Public")]
        if res.level > ceiling:
            res.hard_block, res.rule = True, "level_ceiling"
            res.reason = f"resource level {res.level} exceeds {name} ceiling {ceiling}"
            return res
        s = _match(tool, a.get("step_up_actions"))
        if s:
            res.step_up, res.rule, res.reason = True, f"step_up_actions:{s}", f"'{tool}' is a step-up action for the {name} agent"
        m = _match(tool, a.get("monitor_tools"))
        if m:
            res.monitor = True
            res.extra.append(f"monitor_tools:{m}")
            if not res.rule:
                res.rule, res.reason = f"monitor_tools:{m}", f"'{tool}' is a monitored tool for the {name} agent"
        if not res.rule:
            res.rule, res.reason = "allow_tools", f"'{tool}' is allowed for the {name} agent"
        return res
