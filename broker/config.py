"""All configuration comes from environment variables (no hard-coded sandbox values)."""
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    port: int
    upstream_url: str
    policy_path: str
    audit_path: str
    hmac_key: bytes
    token_secret: bytes
    token_map_json: str
    stepup_url: str
    upstream_timeout: float

    @staticmethod
    def from_env() -> "Config":
        return Config(
            port=int(os.environ.get("BROKER_PORT", "8080")),
            upstream_url=os.environ.get("BROKER_UPSTREAM_URL", "http://127.0.0.1:9000/mcp"),
            policy_path=os.environ.get("BROKER_POLICY_PATH", "policies/default.yaml"),
            audit_path=os.environ.get("BROKER_AUDIT_PATH", "audit/audit.jsonl"),
            hmac_key=os.environ.get("BROKER_HMAC_KEY", "change-me").encode(),
            token_secret=os.environ.get("BROKER_TOKEN_SECRET", "").encode(),
            token_map_json=os.environ.get("BROKER_TOKEN_MAP", ""),
            stepup_url=os.environ.get("BROKER_STEPUP_URL", ""),
            upstream_timeout=float(os.environ.get("BROKER_UPSTREAM_TIMEOUT", "25")),
        )
