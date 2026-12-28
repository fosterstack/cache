"""Small helpers shared by the verifier and the dry run's judges: the refusal, base64 and strict JSON.
No policy lives here."""
import base64
import hashlib
import json
import os

OPENSSL = "/usr/bin/openssl"  # TEST-SUBST


class Refuse(Exception):
    def __init__(self, stage, reason):
        super().__init__(reason)
        self.stage, self.reason = stage, reason


def refuse(stage, reason):
    raise Refuse(stage, reason)


def b64d(s):
    """Standard base64 and nothing else (validate=True: no junk, whitespace or URL-safe characters), in one spelling per
    byte string (REQ-CHAIN-002-AC1/AC3): the text must be exactly what re-encoding the bytes gives, else ValueError."""
    out = base64.b64decode(s, validate=True)
    if base64.b64encode(out) != (s.encode() if isinstance(s, str) else bytes(s)):
        raise ValueError("base64 is not in its canonical form")
    return out


def no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def no_constants(name):
    # NaN, Infinity and -Infinity are not JSON (RFC 8259); Python accepts them by default (Codex security r1 S3)
    raise ValueError("%s is not JSON" % name)


def finite_float(text):
    # a number too large for a float (1e400) parses to inf: refused like Infinity (Sonnet r1 info)
    value = float(text)
    if value in (float("inf"), float("-inf")):
        raise ValueError("%s is not a finite number" % text)
    return value


def strict_json(raw):
    """JSON in which a repeated key is an error (Python keeps the last one, other readers the first) and bytes are UTF-8
    only (json.loads would also guess UTF-16 or UTF-32). NaN, Infinity and overflowing numbers are refused too."""
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8")
    return json.loads(raw, object_pairs_hook=no_duplicate_keys, parse_constant=no_constants, parse_float=finite_float)


def load_json(path, what):
    try:
        with open(path, "rb") as f:
            return strict_json(f.read())
    except (OSError, ValueError) as ex:
        raise Refuse("policy", "%s %s is missing or not JSON: %s" % (what, path, ex))


PRODUCT_PREFIX = "https://witness.dev/attestations/product/v0.1/file:"
ENV_ATTESTOR = "https://witness.dev/attestations/environment/v0.1"


def is_hex(v, n):
    """Exactly n lowercase hex characters (accepts: 'ab' for n=2; refuses: 'AB', 'a', '٣a')."""
    return len(v) == n and all(c in "0123456789abcdef" for c in v)


def is_sha256_digest(v):
    """sha256: and 64 lowercase hex characters."""
    return v.startswith("sha256:") and is_hex(v[len("sha256:"):], 64)


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def walk_without_links(root, onerror=None):
    """({relative path: full path} of the regular files under root, sorted relative paths of the symlinks)."""
    files, links = {}, []
    for here, dirs, names in os.walk(root, onerror=onerror):
        for n in dirs + names:
            path = os.path.join(here, n)
            if os.path.islink(path):
                links.append(os.path.relpath(path, root))
            elif n in names:
                files[os.path.relpath(path, root)] = path
    return files, sorted(links)
