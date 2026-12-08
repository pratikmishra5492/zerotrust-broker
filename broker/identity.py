"""Agent identity verification.

Supports (a) HS256 signed, expiring tokens and (b) a static token->agent map from the
environment. ADAPT this module to the exact token format in the Sentinel broker contract.
"""
import base64, hashlib, hmac, json, time
from typing import Optional


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_token(secret: bytes, sub: str, ttl: int = 3600, now: Optional[float] = None) -> str:
    now = int(now if now is not None else time.time())
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps({"sub": sub, "iat": now, "exp": now + ttl}).encode())
    sig = _b64(hmac.new(secret, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig}"


class IdentityError(Exception):
    pass


class IdentityVerifier:
    def __init__(self, secret: bytes = b"", token_map_json: str = ""):
        self.secret = secret
        self.token_map = json.loads(token_map_json) if token_map_json else {}

    def verify(self, token: str, now: Optional[float] = None) -> str:
        """Return the agent identity (subject) or raise IdentityError."""
        if not token:
            raise IdentityError("missing token")
        if token in self.token_map:
            return self.token_map[token]
        if not self.secret:
            raise IdentityError("unknown token")
        parts = token.split(".")
        if len(parts) != 3:
            raise IdentityError("malformed token")
        expected = _b64(hmac.new(self.secret, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(expected, parts[2]):
            raise IdentityError("bad signature")
        try:
            claims = json.loads(_unb64(parts[1]))
        except Exception:
            raise IdentityError("malformed claims")
        if claims.get("exp", 0) < (now if now is not None else time.time()):
            raise IdentityError("token expired")
        sub = claims.get("sub")
        if not sub:
            raise IdentityError("token has no subject")
        return sub
