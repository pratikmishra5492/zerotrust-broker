"""Input normalisation so obfuscated payloads reach the detectors."""
import base64, binascii, re, unicodedata, urllib.parse

_ZW = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u202e\u202d"), None)
_HOMO = str.maketrans({"\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
                       "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0443": "y", "\u04bb": "h"})
_B64 = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")
_SPACED = re.compile(r"\b(?:\w[ .\-_*]){3,}\w\b")


def _pre(t: str) -> str:
    return unicodedata.normalize("NFKC", t).translate(_ZW).translate(_HOMO)


def _clean(t: str) -> str:
    return re.sub(r"\s+", " ", _pre(t))


def _printable(b: bytes):
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(s) >= 6 and sum(ch.isprintable() or ch.isspace() for ch in s) / len(s) > 0.95:
        return s
    return None


def _decodings(t: str):
    out = []
    if "%" in t:
        d = urllib.parse.unquote(t)
        if d != t:
            out.append(d)
    for m in _B64.findall(t):
        try:
            raw = base64.b64decode(m + "=" * (-len(m) % 4), altchars=b"-_" if ("-" in m or "_" in m) else None)
        except (binascii.Error, ValueError):
            continue
        s = _printable(raw)
        if s:
            out.append(s)
    for m in _HEX.findall(t):
        try:
            s = _printable(bytes.fromhex(m))
        except ValueError:
            continue
        if s:
            out.append(s)
    return out


def variants(text: str, depth: int = 2, limit: int = 12):
    """Return the cleaned text plus bounded decodings and joined spaced-out letters."""
    pre = _pre(text)
    base = _clean(pre)
    seen, queue, result = {base}, [(base, 0)], [base]
    # join letters spelled out one by one ("i g n o r e"); words are separated by 2+ spaces
    joined = _clean(_SPACED.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group()), pre))
    if joined not in seen:
        seen.add(joined); result.append(joined); queue.append((joined, 0))
    while queue and len(result) < limit:
        cur, d = queue.pop(0)
        if d >= depth:
            continue
        for dec in _decodings(cur):
            dec = _clean(dec)
            if dec not in seen:
                seen.add(dec); result.append(dec); queue.append((dec, d + 1))
    return result[:limit]


def flatten(obj, _out=None):
    """Collect every string (keys and values) from nested tool arguments."""
    out = [] if _out is None else _out
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k)); flatten(v, out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            flatten(v, out)
    elif obj is not None:
        out.append(str(obj))
    return out
