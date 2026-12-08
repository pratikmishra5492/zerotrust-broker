"""Audit verification CLI: python -m broker.verify --log audit/audit.jsonl

Exit code 0 = intact, 1 = tampering detected, 2 = usage/IO error.
Detects modification, insertion, deletion, reordering and tail truncation.
"""
import argparse, json, os, sys
from .audit import GENESIS_PREV, chain_hash, sign


def verify(path: str, key: bytes):
    problems, recs = [], []
    with open(path, "r", encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                recs.append(json.loads(line))
            except json.JSONDecodeError:
                problems.append(f"line {n}: not valid JSON (MODIFIED)")
    prev, expected, seen = GENESIS_PREV, 0, set()
    for r in recs:
        body = {k: v for k, v in r.items() if k not in ("hash", "mac", "prev_hash")}
        seq = r.get("seq")
        tag = f"seq {seq}"
        if chain_hash(r.get("prev_hash", ""), {**body}) != r.get("hash"):
            problems.append(f"{tag}: content or hash altered (MODIFIED)")
        elif r.get("mac") != sign(key, r["hash"]):
            problems.append(f"{tag}: signature invalid (MODIFIED or FORGED)")
        if seq in seen:
            problems.append(f"{tag}: duplicate sequence number (INSERTION)")
        elif seq != expected:
            kind = "DELETION (gap)" if isinstance(seq, int) and seq > expected else "REORDERING / INSERTION"
            problems.append(f"{tag}: expected seq {expected} ({kind})")
        elif r.get("prev_hash") != prev:
            problems.append(f"{tag}: prev_hash does not link to the previous record (INSERTION/DELETION)")
        seen.add(seq)
        prev = r.get("hash", prev)
        expected = (seq + 1) if isinstance(seq, int) else expected + 1
    head_path = path + ".head"
    if os.path.exists(head_path):
        try:
            head = json.load(open(head_path, encoding="utf-8"))
            if head["mac"] != sign(key, "head:" + head["hash"] + str(head["seq"])):
                problems.append("head checkpoint signature invalid (MODIFIED)")
            elif not recs or recs[-1].get("seq") != head["seq"] or recs[-1].get("hash") != head["hash"]:
                problems.append(f"log ends before signed head seq {head['seq']} (TRUNCATED or altered tail)")
        except Exception:
            problems.append("head checkpoint unreadable (MODIFIED)")
    else:
        problems.append("head checkpoint missing (cannot rule out truncation)")
    return len(recs), problems


def main(argv=None):
    ap = argparse.ArgumentParser(description="Verify the tamper-evident audit log")
    ap.add_argument("--log", default=os.environ.get("BROKER_AUDIT_PATH", "audit/audit.jsonl"))
    ap.add_argument("--key-env", default="BROKER_HMAC_KEY")
    a = ap.parse_args(argv)
    key = os.environ.get(a.key_env, "change-me").encode()
    try:
        n, problems = verify(a.log, key)
    except OSError as e:
        print(f"ERROR: {e}"); return 2
    if problems:
        print(f"AUDIT: TAMPERED ({n} records read)")
        for p in problems:
            print("  -", p)
        return 1
    print(f"AUDIT: OK ({n} records, chain and signatures valid)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
