"""Append-only, hash-chained, HMAC-signed JSON Lines audit log.

record hash  = SHA-256( prev_hash + canonical_json(body) )
record mac   = HMAC-SHA256(key, hash)
A signed head file records the latest (seq, hash) so tail truncation is detectable.
ADAPT the field names to the schema required by `sentinel audit test`.
"""
import hashlib, hmac, json, os, threading, time

GENESIS_PREV = "0" * 64


def canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def chain_hash(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + canon(body)).encode()).hexdigest()


def sign(key: bytes, h: str) -> str:
    return hmac.new(key, h.encode(), hashlib.sha256).hexdigest()


class AuditLog:
    def __init__(self, path: str, key: bytes):
        self.path, self.key, self._lock = path, key, threading.Lock()
        self.head_path = path + ".head"
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.seq, self.prev = -1, GENESIS_PREV
        if os.path.exists(path) and os.path.getsize(path) > 0:
            last = None
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        last = json.loads(line)
            if last:
                self.seq, self.prev = last["seq"], last["hash"]
        else:
            self._write({"type": "genesis", "note": "audit log created"})

    def _write(self, event: dict):
        body = dict(event)
        body["seq"] = self.seq + 1
        body["ts"] = round(time.time(), 6)
        body["prev_hash"] = self.prev
        h = chain_hash(self.prev, {k: v for k, v in body.items() if k != "prev_hash"})
        rec = dict(body, hash=h, mac=sign(self.key, h))
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(canon(rec) + "\n"); f.flush(); os.fsync(f.fileno())
        self.seq, self.prev = rec["seq"], h
        head = {"seq": rec["seq"], "hash": h, "mac": sign(self.key, "head:" + h + str(rec["seq"]))}
        tmp = self.head_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(canon(head))
        os.replace(tmp, self.head_path)
        return rec

    def append(self, event: dict) -> dict:
        with self._lock:
            return self._write(event)
