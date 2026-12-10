#!/usr/bin/env bash
# proves: REQ-CHAIN-002-AC3
# Ratify B (owner, Oct 29): a record signed by the KMS release key must carry a Rekor entry, and Release refuses a signature without one.
# These tests call two functions of bin/chain-verify.py:
#   check_rekor_entry(pol, entry, body, sig, key_der) -> None when good, else the reason it is not
#   check_rekor(pol, stage, entries_path, payload, sig, key_der)   raises Refuse when no entry binds this record
# `key_der` is the DER of the manifest's KMS public key; the entry's `verifier` must be that key. No certificate, no Fulcio, and no time
# inside the entry is trusted (an entry integrated long ago is accepted; only the log's signature over it counts).
# Nothing here opens a network connection: every entry is built in this file and signed with a throwaway key made for this run
# (the Oct 29 Rekor incident: no test writes to a public service).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
python3 -I - "$root" "$work" <<'PY'
import base64, hashlib, importlib.util, json, os, subprocess, sys

root, work = sys.argv[1], sys.argv[2]
passed = failed = 0


def ok(msg):
    global passed
    passed += 1
    print("ok   " + msg)


def bad(msg):
    global failed
    failed += 1
    print("FAIL " + msg)


def sh(*args, inp=None):
    return subprocess.run(args, input=inp, capture_output=True, check=True).stdout


def keypair(name):
    priv, pub = os.path.join(work, name + ".key"), os.path.join(work, name + ".pub")
    sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", priv)
    sh("openssl", "ec", "-in", priv, "-pubout", "-out", pub)
    return priv, open(pub).read(), sh("openssl", "pkey", "-pubin", "-in", pub, "-outform", "DER")


b64 = lambda b: base64.b64encode(b).decode()
rekor_priv, rekor_pem, rekor_der = keypair("rekor")
other_rekor_priv, other_rekor_pem, _ = keypair("other-rekor")
_, kms_pem, kms_der = keypair("kms")
_, other_kms_pem, other_kms_der = keypair("other-kms")
payload = b'{"_type":"https://in-toto.io/Statement/v1","subject":[]}'
sig = b"signature-bytes-of-the-record"

# a log tree of five leaves (the entry is the third) with its checkpoint, signed by the log key: the inclusion proof Rekor sends with every entry
def _mh(l, r): return hashlib.sha256(b"\x01" + l + r).digest()
def _mroot(ls):
    if len(ls) == 1: return ls[0]
    k = 1
    while k * 2 < len(ls): k *= 2
    return _mh(_mroot(ls[:k]), _mroot(ls[k:]))
def _mpath(m, ls):
    if len(ls) == 1: return []
    k = 1
    while k * 2 < len(ls): k *= 2
    return _mpath(m, ls[:k]) + [_mroot(ls[k:])] if m < k else _mpath(m - k, ls[k:]) + [_mroot(ls[:k])]
def add_proof(e, sign, log_der, pos=2, n=5):
    leaf = hashlib.sha256(b"\x00" + base64.b64decode(e["canonicalizedBody"])).digest()
    ls = [hashlib.sha256(b"\x00" + bytes([i]) * 8).digest() for i in range(n)]
    ls[pos] = leaf
    root = _mroot(ls)
    note = "rekor.sigstore.dev - 1193050959916656506\n%d\n%s\n" % (n, base64.b64encode(root).decode())
    sg = hashlib.sha256(log_der).digest()[:4] + sign(note.encode())
    e["inclusionProof"] = {"logIndex": str(pos), "rootHash": base64.b64encode(root).decode(), "treeSize": str(n),
                           "hashes": [base64.b64encode(h).decode() for h in _mpath(pos, ls)],
                           "checkpoint": {"envelope": note + "\n\u2014 rekor.sigstore.dev " + base64.b64encode(sg).decode() + "\n"}}
    return e


def entry(rk=rekor_priv, rk_der=rekor_der, payload=payload, sig=sig, verifier_pem=kms_pem, index="7", itime="1761800000", proof=True, env_hash="0" * 64):
    """A Rekor v1 `dsse` entry as it sits in a bundle's tlogEntries, signed (the signed entry timestamp) by the log key `rk`."""
    body = {"apiVersion": "0.0.1", "kind": "dsse", "spec": {
        "envelopeHash": {"algorithm": "sha256", "value": env_hash},
        "payloadHash": {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()},
        "signatures": [{"signature": b64(sig), "verifier": b64(verifier_pem.encode())}]}}
    cb = b64(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    log_id = hashlib.sha256(rk_der).hexdigest()
    canon = json.dumps({"body": cb, "integratedTime": int(itime), "logID": log_id, "logIndex": int(index)}, sort_keys=True, separators=(",", ":")).encode()
    set_sig = sh("openssl", "dgst", "-sha256", "-sign", rk, inp=canon)
    e = {"logIndex": index, "integratedTime": itime, "logId": {"keyId": b64(bytes.fromhex(log_id))}, "kindVersion": {"kind": "dsse", "version": "0.0.1"},
         "canonicalizedBody": cb, "inclusionPromise": {"signedEntryTimestamp": b64(set_sig)}}
    return (add_proof(e, lambda note: sh("openssl", "dgst", "-sha256", "-sign", rk, inp=note), rk_der) if proof else e), body


spec = importlib.util.spec_from_file_location("chain_verify", os.path.join(root, "bin", "chain-verify.py"))
cv = importlib.util.module_from_spec(spec)
try:
    spec.loader.exec_module(cv)
except BaseException as ex:         # a verifier that does not load is one failure, not a stack of them
    bad("bin/chain-verify.py does not load: %s" % ex)
    print("pass=%d fail=%d" % (passed, failed))
    sys.exit(1)
pol = {"rekor_public_key": rekor_pem}


def good(label, e_body, want_reason=None, **kw):
    e, body = e_body
    try:
        why = cv.check_rekor_entry(kw.get("pol", pol), e, body, kw.get("sig", sig), kw.get("key_der", kms_der))
    except Exception as ex:
        bad("%s -> %s: %s" % (label, type(ex).__name__, ex))
        return
    if want_reason is None:
        ok(label) if why is None else bad("%s -> refused: %s" % (label, why))
    else:
        ok("%s (refused: %s)" % (label, why)) if (why and want_reason in why) else bad("%s -> wanted a refusal naming %r, got %r" % (label, want_reason, why))


good("key form: an entry for this signature, this key and this log is accepted", entry())
good("key form: an entry integrated long ago is accepted (no time in a record is trusted)", entry(itime="1000000000"))
good("key form: a signed entry timestamp from another log key is refused", entry(rk=other_rekor_priv, rk_der=sh("openssl", "pkey", "-in", other_rekor_priv, "-pubout", "-outform", "DER")), "signed entry timestamp")
good("key form: an entry naming another log id is refused", entry(rk=rekor_priv, rk_der=other_kms_der), "another log")
good("key form: an entry for another signature than this record's is refused", entry(sig=b"some other signature"), "another signature")
good("key form: an entry whose verifier is another public key is refused", entry(verifier_pem=other_kms_pem), "another key")
good("key form: a verifier that is not a public key is refused", entry(verifier_pem="not a key"), "no usable public key")
good("key form: a logIndex spelled 07 is not canonical and is refused", entry(index="07"), "malformed")
good("key form: an entry with the right key but the policy holding another rekor key is refused", entry(), "signed entry timestamp", pol={"rekor_public_key": other_rekor_pem})


def entries_file(name, content):
    p = os.path.join(work, name)
    with open(p, "w") as f:
        f.write(content if isinstance(content, str) else json.dumps(content))
    return p


def refused(label, path, want, payload_=payload, sig_=sig, kdr=kms_der):
    try:
        cv.check_rekor(pol, "sign", path, payload_, sig_, kdr)
    except cv.Refuse as ex:
        ok("%s (refused: %s)" % (label, ex)) if want in str(ex) else bad("%s -> wrong reason: %s" % (label, ex))
    except Exception as ex:
        bad("%s -> %s: %s" % (label, type(ex).__name__, ex))
    else:
        bad("%s -> accepted" % label)


e_good, _ = entry()
try:
    cv.check_rekor(pol, "sign", entries_file("good.json", {"entries": [e_good]}), payload, sig, kms_der)
    ok("the Rekor check accepts a file holding the one good entry")
except Exception as ex:
    bad("the Rekor check accepts a file holding the one good entry -> %s: %s" % (type(ex).__name__, ex))
refused("a record with no Rekor entries file is refused (Release refuses a signature without its entry)", "", "rekor")
refused("a missing entries file is refused", os.path.join(work, "absent.json"), "entries file")
refused("an entries file that is not JSON is refused", entries_file("junk.json", "not json"), "entries file")
refused("an entries value that is not a list is refused", entries_file("notlist.json", {"entries": {"a": 1}}), "not a list")
refused("an empty list of entries is refused: no entry binds this record", entries_file("empty.json", {"entries": []}), "no rekor entry")
refused("an entry for another payload is refused", entries_file("otherp.json", {"entries": [e_good]}), "no rekor entry", payload_=b"another payload")

# nothing retries the log read: the retry helper and its exception have no caller but tests, so both are gone
(ok if not hasattr(cv, "rekor_with_retry") and not hasattr(cv, "RekorDown") else bad)("rekor_with_retry and RekorDown are deleted")

# the wiring: verify_record asks for the Rekor entry of every record type:
# the provenance and a Witness collection
# (the signature and the record-type checks are replaced here by stubs that accept; only the Rekor decision is under test)
tmpd = os.path.join(work, "vr"); os.makedirs(tmpd)
real = {n: getattr(cv, n) for n in ("local_records", "read_record", "check_signature", "check_record_type")}
PROV, COLL = cv.PROV, cv.COLL
dsse = {"payloadType": "application/vnd.in-toto+json", "payload": b64(payload), "signatures": [{"keyid": "", "sig": b64(sig)}]}
vpol = {"rekor_public_key": rekor_pem, "release_key": {"public_key": kms_pem}, "stages": {"sign": {}, "build": {}, "release": {}}}


def stub(ptype, predicate_type):
    cv.local_records = lambda stage, p: None
    cv.read_record = lambda stage, p: (dsse, payload, ptype)
    cv.check_signature = lambda *a: None
    cv.check_record_type = lambda stage, pol, pt, pl: {"predicateType": predicate_type}


def vr(label, stage, ptype, predicate_type, rekor_path, want):
    stub(ptype, predicate_type)
    try:
        cv.verify_record(vpol, stage, "rec.json", tmpd, rekor_path=rekor_path)
        res = None
    except cv.Refuse as ex:
        res = str(ex)
    except Exception as ex:
        res = "%s: %s" % (type(ex).__name__, ex)
    if want is None:
        ok(label) if res is None else bad("%s -> refused: %s" % (label, res))
    else:
        ok("%s (refused: %s)" % (label, res)) if (res and want in res) else bad("%s -> wanted a refusal naming %r, got %r" % (label, want, res))


stat = entries_file("vr-good.json", {"entries": [e_good]})
# the same cases run over both record types
other_entries = entries_file("vr-other.json", {"entries": [entry(payload=b"another payload")[0]]})
for kind, stage_, ptype_, pred_ in (("provenance", "sign", cv.DSSE_STMT, PROV),
                                    ("Witness collection", "build", cv.DSSE_STMT, COLL)):
    vr("verify_record: a %s with its entry is accepted" % kind, stage_, ptype_, pred_, stat, None)
    vr("verify_record: a %s with no entries file is refused" % kind, stage_, ptype_, pred_, None, "rekor")
    vr("verify_record: a %s with a missing entries file is refused" % kind, stage_, ptype_, pred_, os.path.join(work, "absent-entries.json"), "entries file")
    vr("verify_record: a %s whose entries file holds no entry at all is refused" % kind, stage_, ptype_, pred_, entries_file("vr-empty-%s.json" % stage_, {"entries": []}), "no rekor entry")
    vr("verify_record: a %s whose only entry is for another payload is refused" % kind, stage_, ptype_, pred_, other_entries, "no rekor entry")
for n, f in real.items():
    setattr(cv, n, f)

# Sign's output: the bundle kms-sign wrote carries the Rekor entries, and they go to provenance.rekor.json
bun = {"verificationMaterial": {"tlogEntries": [e_good]}, "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json", "payload": b64(payload), "signatures": [{"keyid": "", "sig": b64(sig)}]}}
od = os.path.join(work, "out1"); os.makedirs(od)
try:
    cv.bundle_to_outputs(bun, od)
    wrote = json.load(open(os.path.join(od, "provenance.rekor.json")))
    ok("Sign writes the bundle's Rekor entries to provenance.rekor.json, untouched") if wrote == {"entries": [e_good]} else bad("provenance.rekor.json holds %r" % wrote)
except Exception as ex:
    bad("Sign writes the bundle's Rekor entries -> %s: %s" % (type(ex).__name__, ex))
for label, vm in (("no tlogEntries", {}), ("an empty tlogEntries", {"tlogEntries": []})):
    od2 = os.path.join(work, "out2-" + label.replace(" ", "")); os.makedirs(od2)
    try:
        cv.bundle_to_outputs({"verificationMaterial": vm, "dsseEnvelope": bun["dsseEnvelope"]}, od2)
        bad("Sign refuses a bundle with %s -> accepted" % label)
    except cv.Refuse as ex:
        ok("Sign refuses a bundle with %s (%s)" % (label, ex)) if "ekor" in str(ex) else bad("Sign refuses a bundle with %s -> reason does not name Rekor: %s" % (label, ex))
    except Exception as ex:
        bad("Sign refuses a bundle with %s -> %s: %s" % (label, type(ex).__name__, ex))
# on a refusal Sign removes its own files, the entries file included, and leaves a file it did not write
rm_dir = os.path.join(work, "out-refused"); os.makedirs(rm_dir)
for name in ("provenance.bundle.json", "provenance.json", "provenance.rekor.json", "foreign.txt"):
    open(os.path.join(rm_dir, name), "w").write("x")
cv.remove_own_out(rm_dir)
(ok if sorted(os.listdir(rm_dir)) == ["foreign.txt"] else bad)(
    "Sign removes provenance.rekor.json with its other files on a refusal and leaves a foreign file: %r"
    % sorted(os.listdir(rm_dir)))

# the policy takes the Rekor key from the committed files, only when sigstore-trust.json pins it by sha256 (policy make reads both)
pinned = os.path.join(work, "pin"); os.makedirs(pinned)
open(os.path.join(pinned, "rekor.pub"), "w").write(rekor_pem)
trust_good = {"_note": "x", "rekor_sha256": hashlib.sha256(rekor_der).hexdigest()}


def pin(label, trust, rekor_file, want):
    tp = entries_file("pin/trust-%s.json" % label.split()[0], trust)
    try:
        got = cv.rekor_pin(tp, rekor_file)
        res = None if got == rekor_pem else "returned %r" % got[:40]
    except cv.Refuse as ex:
        res = str(ex)
    except Exception as ex:
        res = "%s: %s" % (type(ex).__name__, ex)
    if want is None:
        ok("rekor_pin: " + label) if res is None else bad("rekor_pin: %s -> %s" % (label, res))
    else:
        ok("rekor_pin: %s (refused: %s)" % (label, res)) if (res and want in res) else bad("rekor_pin: %s -> wanted a refusal naming %r, got %r" % (label, want, res))


pin("the key the trust file pins is returned", trust_good, os.path.join(pinned, "rekor.pub"), None)
pin("another key than the pinned one is refused", dict(trust_good, rekor_sha256=hashlib.sha256(other_kms_der).hexdigest()), os.path.join(pinned, "rekor.pub"), "rekor_sha256")
pin("a trust file with no rekor_sha256 is refused", {"_note": "x"}, os.path.join(pinned, "rekor.pub"), "rekor_sha256")
pin("a missing rekor.pub is refused", trust_good, os.path.join(pinned, "absent.pub"), "cannot read")
open(os.path.join(pinned, "junk.pub"), "w").write("not a key")
pin("a rekor.pub that is not a public key is refused", trust_good, os.path.join(pinned, "junk.pub"), "rekor")

# ---- the entry must be IN the log: an inclusion proof (RFC 9162 audit path) and a checkpoint signed by the same key ------------------------------
# REAL_ENTRY is a real Rekor v1 `dsse` entry of the public log, read-only (GET /api/v1/log/entries?logIndex=3596758986 on Oct 30), put into the
# bundle's TransparencyLogEntry form. The committed rekor.pub verifies its signed entry timestamp, its audit path and its checkpoint.
REAL_ENTRY = json.loads(
    r'''{"logIndex":"3596758986","logId":{"keyId":"wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0="},"kindVersion":{"kind":"dsse","version":"0.0.1"},"integratedTime":"1793375135","inclusionPromise":{"signedEntryTimestamp":"MEUCIAPZzJOQc4/RYpr1mqDcbPjMOeyh4Y3YtqbQ9E1lqSIiAiEAxiAv3OYLyIfBYXLE71NIVwN/s/+93PGkwAeiVef51OI="},"inclusionProof":{"logIndex":"3474854724","rootHash":"iLMSzTZM6W4tTIcEqPrjAtYr0R4R+PnRoR+hqAu4dco=","treeSize":"3474858492","hashes":["5FgF15wrcQXMpdyk9hZwq/j/9+zoMrsJfaHw24U253I=","gy8th3X2NaWfeKngoiW3ExHAXfgfHVR6kx+IaSPfZ9M=","mgD1rjMvLEd/jBAACsFzGc/Qe7sENuDLl9DUvVZ/kQE=","ngvKn1LvKpm4i0dxPgNDysYhhg4huNIvCMiJj8kxJZo=","gr6S+W4YdjpKSQNFKi90HZTYtoc2eft1PqtRlxtQa4g=","t8jm9QfjoSamWiAECdZXqcsS10z6GxrHPDY6UN/389A=","B0wQ28tM8cOymFwod78SfmBAqHC68AJ/6XozW29SLLI=","XxDCkZQUuL1gBC0y2dodj9UVHzXW2uBT7IwtDzxNHzI=","lkzgo9700vS02OF8GpULgp/YaGN6+Elz0Rare+ZDZ7o=","lOn2CIBtm11VM6YdPvjgzWQOTmj8upWNBWk3T/bUV+E=","QUlpEWnxQeS97alX7kPFB8ZwswPgXahcR1oD9asQohw=","i2/eKn54aDqf3ojEDyKQpkLBshK8t+6ubCNKQrLdwPM=","Nre0/7J2r2kMdZGmlvOMh7vUp65Jm6bMtIb0LrZ54AU=","sAqjevn5dJSYv+M8/xHPEvA90vkgtR7WYykumSZmfnU=","m4q/2xqKhDKw3zaiWyQGw2uAblXSCvWOLU5u+Rqh6TQ=","Vj1dqwl91IKLknCTGMZxfRmGLwaaOKyzWYkqpfhlx8o=",'''
    r'''"p1I5ZggjULSs5zA57RP0QvK+8kSLtJbmWwR3QOsQo7g=","dWJeI0tsGHeawe97b89LCkAlxWCLfrUshw9/HC6cfWA=","e3OaWwzL1tEWYXiUzGpH+1v9CiFPwweyfRzIh3Z+uO4=","b+938HIdfjdD/+LgIs3AVRE3Wc65/1NSSAL4OJ5FUXE=","kQz/4ND7LdhfAQn+idNsO+ZFC32sfkYRlhjWF5W+sPc=","zGfeoWKmrZlXMOvyi3R2GDbGpmI1skJW/wLTXCCgF0o=","1DaDKzrCNNBhmSdY5vFjz+NpAmxmYfYEgBCdPLrMP1A=","xH/DCseLHr9eKoYT8qsORZK7zVdEGYWHuVtsVrD95wY="],"checkpoint":{"envelope":"rekor.sigstore.dev - 1193050959916656506\n3474858492\niLMSzTZM6W4tTIcEqPrjAtYr0R4R+PnRoR+hqAu4dco=\n\n\u2014 rekor.sigstore.dev wNI9ajBGAiEA/QPzICrjz8Gm2Kr3sH+mYPPtuElqhzjcPmcK4BJpFbQCIQCspTXJiVpjMPoB5EJH3DG/EdBwaNnrhGvnePTfXtF5Wg==\n"}},'''
    r'''"canonicalizedBody":"eyJhcGlWZXJzaW9uIjoiMC4wLjEiLCJraW5kIjoiZHNzZSIsInNwZWMiOnsiZW52ZWxvcGVIYXNoIjp7ImFsZ29yaXRobSI6InNoYTI1NiIsInZhbHVlIjoiMjU0NWVlOTg1YWUzMzExNTQzZDA1ZmEwOTU1MjZkMmE2NDlhMGI4MjNmNGM1YTQyYTIwZTEyYmRhMWNmZjQzOSJ9LCJwYXlsb2FkSGFzaCI6eyJhbGdvcml0aG0iOiJzaGEyNTYiLCJ2YWx1ZSI6IjliYmUzOWQ1MmFlNjM0YWI1MDQ1YTVmMWFiNWFlNDBkODM3ZWVkNjY0MGM5NWFjYTM4MTBiZDU5OThmMDFiNWYifSwic2lnbmF0dXJlcyI6W3sic2lnbmF0dXJlIjoiTUVRQ0lFZG5BZGliaVdvekxhYVdhbVRHY0RPUjBHYnhBdzNPa2MrdWRtaENHdEpjQWlBTDBEbEtjRkdySlhwRGN5SnVxbTJwZlphTGw1N0t6SFFSSGlrZ29ma2JoQT09IiwidmVyaWZpZXIiOiJMUzB0TFMxQ1JVZEpUaUJEUlZKVVNVWkpRMEZVUlMwdExTMHRDazFKU1VST1ZFTkRRWEo1WjBGM1NVSkJaMGxWVFVkUVNHaHBWM0pDVUdwd1ZuY3pPRUZtYmpGUVNUZHZiME5WZDBObldVbExiMXBKZW1vd1JVRjNUWGNLVG5wRlZrMUNUVWRCTVZWRlEyaE5UV015Ykc1ak0xSjJZMjFWZFZwSFZqSk5ValIzU0VGWlJGWlJVVVJGZUZaNllWZGtlbVJIT1hsYVV6RndZbTVTYkFwamJURnNXa2RzYUdSSFZYZElhR05PVFdwWmVFMUVUWGROVkZVd1RVUlJNMWRvWTA1TmFsbDRUVVJOZDAxVVZURk5SRkV6VjJwQlFVMUdhM2RGZDFsSUNrdHZXa2w2YWpCRFFWRlpTVXR2V2tsNmFqQkVRVkZqUkZGblFVVjBVaXQ0VVZBMUx6RTNNSGhFYVZSTFdXRnFlVmhRU2xCaGVXUjFja2h1VGpCNVJYWUtSR0ZSYkhOdVJFdFpVVEF6TTFSUldqZzVWakJsVXpKcmRuaFliMEppZDI0MWVrSkRhRVp5WmpsbGVHWkxRbWd4Tmt0UFEwRmtjM2RuWjBoWVRVRTBSd3BCTVZWa1JIZEZRaTkzVVVWQmQwbElaMFJCVkVKblRsWklVMVZGUkVSQlMwSm5aM0pDWjBWR1FsRmpSRUY2UVdaQ1owNVdTRk5OUlVkRVFWZG5RbFJtQ2pBcmJsQldhVkZTYkhadGJ6SlBhMjlXWVV4SFRHaG9hMUI2UW1sQ1owNVdTRkpGUWtGbU9FVlhSRUpYYUd4U2IyUklVbmRqZW05MlRESnNlbU16Vm13S1kyazFiR0p0V25aamJVNXNURzFTYkdScE9EQk9hbXN3VFVST2FFOVVhekphUjFVMFdsUmFhVTlFVFh'''
    r'''wTlZFVjVXVEpPYVUxRVRUSk5WRUpxVFZSQ2FBcE9SRWw0VGtSa2JVeDZUWGxhYlZVd1RXMUZNMWxYVFhwTlJHdDZXbTFOZDB0QldVdExkMWxDUWtGSFJIWjZRVUpCVVZGaFlVaFNNR05JVFRaTWVUbHdDbU16VGpGYVdFbDFXbGMxYldJelNtcGFVelZyV2xoWmQwdG5XVXRMZDFsQ1FrRkhSSFo2UVVKRFFWRmpSRUp3YjJSSVVuZGplbTkyVERKc2VtTXpWbXdLWTJrMWJHSnRXblpqYlU1c1RHMVNiR1JxUWtwQ1oyOXlRbWRGUlVGWlR5OU5RVVZaUWtSelRVOVVVVEpQVkZGM1RUSkZOVTlVV210YVZHaHNUbTFKTkFwTmVrMTRUVlJLYWxreVNYZE5lbGw0VFVkTmVFMUhSVEJOYWtVd1RqSlpkazE2U20xYVZGRjVXVlJrYUZsNlRYZFBWRTV0V1hwRFFtbFJXVXRMZDFsQ0NrSkJTRmRsVVVsRlFXZFNOMEpJYTBGa2QwSXhRVTR3T1UxSGNrZDRlRVY1V1hoclpVaEtiRzVPZDB0cFUydzJORE5xZVhRdk5HVkxZMjlCZGt0bE5rOEtRVUZCUW05Wk1UUm5VR3RCUVVGUlJFRkZXWGRTUVVsbldsTnJWVlpCTjFWWkswdHlXV1pyUVZCWGRHeFRZMGxJUkROalRIbzJLMEpGTVhsclZYVTRjUXBaTUdORFNVRnNObXcyTUhocWVEQXhMMjFqZWxSSFRVOXZSRFI0YzBsb2MwMXZaVTV6WTJNMFEwVXlUM2hWU1c5TlFXOUhRME54UjFOTk5EbENRVTFFQ2tFeVkwRk5SMUZEVFVaa2JVRnpNM2d6YlhoNlRVUndSR1pWV21vcmQwVk9WbWR3TVhkSlNteHZUV0p5U2tsWVdIaENlRXBpY2pkbGVUTkhZM1UxYjBjS2FFMVZURnB1ZVZrdlowbDNZVWRNU0ZSWldrNHpiVVpQVGtWdlJFbzVlbU51ZDI5RWRsQjNlbXQ2TjBzeWN6TlZkM2hhTkhVMk9VeDJOMjFXWTNwU01BcFRWRVJqTnk5aFZVaHlLMklLTFMwdExTMUZUa1FnUTBWU1ZFbEdTVU5CVkVVdExTMHRMUW89In1dfX0="}'''
)
real_pem = open(os.path.join(root, ".github", "policy", "rekor.pub")).read()
(ok if cv.set_is_valid(REAL_ENTRY, real_pem) else bad)("a real public Rekor entry: its signed entry timestamp verifies against the committed rekor.pub")
(ok if cv.check_inclusion(REAL_ENTRY, real_pem) is None else bad)("a real public Rekor entry: its audit path and checkpoint verify against the committed rekor.pub")
import copy
def inc(label, e, want=None, pem=rekor_pem):
    why = cv.check_inclusion(e, pem)
    if want is None:
        ok(label) if why is None else bad("%s -> refused: %s" % (label, why))
    else:
        ok("%s (refused: %s)" % (label, why)) if (why and want in why) else bad("%s -> wanted a refusal naming %r, got %r" % (label, want, why))
def sign_note(note, key=rekor_priv): return sh("openssl", "dgst", "-sha256", "-sign", key, inp=note)
base_e, _ = entry()
for pos, n in ((0, 1), (0, 5), (4, 5), (3, 7), (6, 7), (2, 8)):
    e2 = add_proof(copy.deepcopy(base_e), sign_note, rekor_der, pos=pos, n=n)
    inc("inclusion: leaf %d of a tree of %d is accepted" % (pos, n), e2)
inc("inclusion: an entry with no inclusionProof is refused (a signed timestamp alone is not enough)", {k: v for k, v in base_e.items() if k != "inclusionProof"}, "inclusion proof")
e2 = copy.deepcopy(base_e); e2["inclusionProof"]["hashes"][0] = b64(b"\x00" * 32)
inc("inclusion: a changed audit-path hash is refused", e2, "not in the tree")
e2 = copy.deepcopy(base_e); e2["inclusionProof"]["hashes"] = e2["inclusionProof"]["hashes"][:-1]
inc("inclusion: a shortened audit path is refused", e2, "not in the tree")
e2 = copy.deepcopy(base_e); e2["inclusionProof"]["logIndex"] = "3"
inc("inclusion: a leaf index that is not this entry's place in the tree is refused", e2, "not in the tree")
e2 = copy.deepcopy(base_e); e2["canonicalizedBody"] = b64(b"another body")
inc("inclusion: an entry whose body is not the leaf the path starts from is refused", e2, "not in the tree")
e2 = copy.deepcopy(base_e); e2["inclusionProof"]["rootHash"] = b64(b"\x01" * 32)
inc("inclusion: a root hash that the path does not reach is refused", e2, "not in the tree")
e2 = copy.deepcopy(base_e); e2["inclusionProof"]["treeSize"] = "6"
inc("inclusion: a tree size other than the signed checkpoint's is refused", e2, "another log or another tree size")
e2 = copy.deepcopy(base_e); e2["inclusionProof"]["treeSize"] = "07"
inc("inclusion: a tree size spelled 07 is refused", e2, "no usable inclusion proof")
e2 = add_proof(copy.deepcopy(base_e), lambda note: sign_note(note, other_rekor_priv), rekor_der)
inc("inclusion: a checkpoint signed by another key is refused", e2, "not signed by the policy")
e2 = copy.deepcopy(base_e); env = e2["inclusionProof"]["checkpoint"]["envelope"]
e2["inclusionProof"]["checkpoint"]["envelope"] = env.replace("\n5\n", "\n6\n", 1)
inc("inclusion: a checkpoint that names another tree size is refused", e2, "another log or another tree size")
e2 = copy.deepcopy(base_e); e2["inclusionProof"]["checkpoint"]["envelope"] = env.replace("rekor.sigstore.dev - ", "evil.example - ", 1)
inc("inclusion: a checkpoint of another origin is refused", e2, "another log or another tree size")
e2 = copy.deepcopy(base_e); e2["inclusionProof"]["checkpoint"]["envelope"] = env.split("\n\n")[0] + "\n\n"
inc("inclusion: a checkpoint with no signature line is refused", e2, "not signed by the policy")
e2 = copy.deepcopy(base_e); note_lines = env.split("\n")
note_lines[2] = b64(b"\x02" * 32); resigned = "\n".join(note_lines[:3]) + "\n"
e2["inclusionProof"]["checkpoint"]["envelope"] = resigned + "\n\u2014 rekor.sigstore.dev " + b64(hashlib.sha256(rekor_der).digest()[:4] + sign_note(resigned.encode())) + "\n"
inc("inclusion: a validly signed checkpoint for another root than the proof's is refused", e2, "another root hash")
good("an entry with a good signed timestamp and no inclusion proof is refused by check_rekor_entry", entry(proof=False), "inclusion proof")

# ---- the one signing function (KA-2): kms_sign signs the statement through the DSSE kind of kms-sign (aws kms sign once, one dsse 0.0.1 Rekor entry posted with the one retry rule, a v0.3 bundle) and writes the
# record (one signature) and its entries file beside it. The tests run the real function against a fake aws CLI (a script that logs every call and answers like KMS) and a fake Rekor (cv.rekor_open and the clock are
# replaced in this process), so no test calls the aws CLI, KMS or a public Rekor.
import re, urllib.error, contextlib, io, email.message
STATEMENT = b'{"_type":"https://in-toto.io/Statement/v0.1","predicateType":"x","subject":[],"predicate":{}}'
SIGNING_CONFIG = os.path.join(root, ".github", "policy", "cosign-signing-config.json")
PKCS1 = "RSASSA_PKCS1_V1_5_SHA_256"
KMSPUB = os.path.join(work, "kms-release.pub"); open(KMSPUB, "w").write(kms_pem)


def fake_aws(fb, d, algs, rc=0, sign_rc=0, version="2.39.3"):
    """The aws CLI of KMS: logs its argv to <d>/aws-calls; --version answers; get-public-key answers the key's SigningAlgorithms (in the order the key lists them) and its PublicKey (the DER of the KMS key, base64);
    kms sign answers the fixed signature; rc fails every call but --version, sign_rc fails only kms sign (AccessDeniedException)."""
    os.makedirs(fb, exist_ok=True)
    ver = "sys.stderr.write('fake aws: --version failed'); sys.exit(1)" if version == "fail" else "print('aws-cli/%s Python/3.13.0 Linux/6 exe/x86_64'); sys.exit(0)" % version
    src = ("#!/usr/bin/env python3\nimport json, sys\na = sys.argv[1:]\nopen(%r, 'a').write(' '.join(a) + '\\n')\n"
           "if a[:1] == ['--version']:\n    %s\n"
           "if %d:\n    sys.stderr.write('An error occurred (AccessDeniedException)'); sys.exit(%d)\n"
           "if 'get-public-key' in a:\n    q = a[a.index('--query') + 1] if '--query' in a else ''\n"
           "    print(json.dumps({'SigningAlgorithms': %r, 'PublicKey': %r} if 'PublicKey' in q else %r)); sys.exit(0)\n"
           "if a[:2] == ['kms', 'sign']:\n    if %d:\n        sys.stderr.write('An error occurred (AccessDeniedException)'); sys.exit(%d)\n"
           "    print(json.dumps({'SigningAlgorithm': %r, 'Signature': %r})); sys.exit(0)\nsys.exit(3)\n"
           % (os.path.join(d, "aws-calls"), ver, rc, rc or 255, algs if isinstance(algs, str) else list(algs), b64(kms_der), algs if isinstance(algs, str) else list(algs), sign_rc, sign_rc or 255, PKCS1, b64(sig)))
    open(os.path.join(fb, "aws"), "w").write(src); os.chmod(os.path.join(fb, "aws"), 0o755)


class Resp:
    def __init__(self, status, raw): self.status, self._raw = status, raw
    def read(self, n=-1): return self._raw
    def __enter__(self): return self
    def __exit__(self, *a): return False


def rekor_canon_pem(verifier_b64):
    """What Rekor 1.5.3 (dsse 0.0.1) does with a posted verifier: it parses the public key and writes it back as the canonical PEM of its DER (64-column lines), whatever the line wrapping of the PEM posted"""
    der = sh("openssl", "pkey", "-pubin", "-outform", "DER", inp=base64.b64decode(verifier_b64))
    enc = b64(der)
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(enc[i:i + 64] for i in range(0, len(enc), 64)) + "\n-----END PUBLIC KEY-----\n"


def answer_for(posted, payload_override=None, sig_override=None, entries=1, verifier_override=None):
    """What Rekor answers to a dsse 0.0.1 POST: one entry built (and signed by the test log key) from the envelope posted, as {uuid: entry}."""
    prop = json.loads(posted)["spec"]["proposedContent"]
    env_text = prop["envelope"]
    env = json.loads(env_text)
    e, _ = entry(payload=payload_override if payload_override is not None else base64.b64decode(env["payload"]),
                 sig=sig_override if sig_override is not None else base64.b64decode(env["signatures"][0]["sig"]),
                 env_hash=hashlib.sha256(env_text.encode()).hexdigest(),
                 verifier_pem=verifier_override if verifier_override is not None else rekor_canon_pem(prop["verifiers"][0]))
    ip = e["inclusionProof"]
    one = {"body": e["canonicalizedBody"], "integratedTime": int(e["integratedTime"]), "logID": base64.b64decode(e["logId"]["keyId"]).hex(), "logIndex": int(e["logIndex"]),
           "verification": {"signedEntryTimestamp": e["inclusionPromise"]["signedEntryTimestamp"],
                            "inclusionProof": {"logIndex": int(ip["logIndex"]), "rootHash": base64.b64decode(ip["rootHash"]).hex(), "treeSize": int(ip["treeSize"]),
                                               "hashes": [base64.b64decode(h).hex() for h in ip["hashes"]], "checkpoint": ip["checkpoint"]["envelope"]}}}
    return {("%064x" % i): one for i in range(entries)}


RK = {"script": [], "posts": [], "after": None, "answer": {}, "gscript": None, "gets": []}
SLEPT = []


def fake_rekor_open(req):
    if req.get_method() == "GET":        # the existing entry after a 409 (a case that sets gscript); any other GET is a defect the case must see
        assert RK.get("gscript") is not None, "the tests expect no GET of an existing entry"
        RK["gets"].append(req.full_url)
        gstep = RK["gscript"].pop(0) if RK["gscript"] else "ok"
        if gstep == "neterr":
            raise urllib.error.URLError("down")
        if isinstance(gstep, int):
            raise urllib.error.HTTPError(req.full_url, gstep, "stub", email.message.Message(), None)
        return Resp(200, json.dumps(answer_for(RK["posts"][-1], **RK["answer"])).encode())
    RK["posts"].append(req.data)
    step = RK["script"].pop(0) if RK["script"] else "ok"
    if step == "neterr":
        raise urllib.error.URLError("down")
    if step == "409":
        hdr = email.message.Message(); hdr["Location"] = "/api/v1/log/entries/" + "a" * 80
        raise urllib.error.HTTPError(req.full_url, 409, "Conflict", hdr, None)
    if isinstance(step, int):
        raise urllib.error.HTTPError(req.full_url, step, "stub", email.message.Message(), None)
    doc = answer_for(req.data, **RK["answer"])
    if RK["after"]:
        RK["after"]()
    return Resp(201, json.dumps(doc).encode())


cv.rekor_open = fake_rekor_open
_real_sleep = cv.time.sleep
def _sleep(s):   # the waits of the retry rule are time.sleep calls made by the code under test: recorded, nothing here waits; the stdlib subprocess module polls with time.sleep (0.0005..0.05 s) under subprocess.run(timeout=...) and that sleep runs for real and is not recorded (same rule as the build-apk launcher)
    if sys._getframe(1).f_globals.get("__name__") == "subprocess": return _real_sleep(s)
    SLEPT.append(s)
cv.time.sleep = _sleep
cv.pinned_rekor_pem = lambda cfg: rekor_pem


def n_sign(c): return sum(x.startswith("kms sign") for x in c)


def ks(label, want, script=(), answer=None, sign_rc=0, algs=(PKCS1,), aws=None, outname="rec/a-collection.json", after=None, public_key=None, gscript=None, version="2.39.3"):
    """Run the real kms_sign with the fake aws and the fake Rekor; want is None (success) or a word the refusal (its stderr line or its reason) must hold. Returns (calls, posts, slept, out, stderr)."""
    d = os.path.join(work, "ks-" + re.sub(r"[^A-Za-z0-9_]", "_", label)[:40]); fb = os.path.join(d, "fb")
    os.makedirs(os.path.join(d, "rec"), exist_ok=True)
    fake_aws(fb, d, algs, sign_rc=sign_rc, version=version)
    sp, out = os.path.join(d, "statement.json"), os.path.join(d, outname)
    open(sp, "wb").write(STATEMENT)
    RK.update(script=list(script), posts=[], after=after, answer=answer or {}, out=out, gscript=None if gscript is None else list(gscript), gets=[]); SLEPT.clear()
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            cv.kms_sign(sp, out, SIGNING_CONFIG, aws or os.path.join(fb, "aws"), public_key or KMSPUB)
        got = None
    except cv.Refuse as ex:
        got = ex.reason
    text = (got or "") + "\n" + err.getvalue()
    if want is None:
        (ok if got is None else bad)(label if got is None else "%s -> refused: %s" % (label, text.strip()[:200]))
    else:
        hit = got is not None and want.lower() in text.lower()
        (ok if hit else bad)("%s (refused: %s)" % (label, text.strip().splitlines()[-1][:120]) if hit else "%s -> wanted a refusal naming %r, got %r" % (label, want, text.strip()[:200]))
    calls = open(os.path.join(d, "aws-calls")).read().splitlines() if os.path.exists(os.path.join(d, "aws-calls")) else []
    return calls, list(RK["posts"]), list(SLEPT), out, err.getvalue()


calls, posts, slept, out, _ = ks("kms_sign: a good Rekor answer gives the record and its entries file", None)
env = json.load(open(out)) if os.path.exists(out) else {}
ent = json.load(open(out[:-len(".json")] + ".rekor.json")) if os.path.exists(out[:-len(".json")] + ".rekor.json") else {}
(ok if len(env.get("signatures", [])) == 1 and len(ent.get("entries", [])) == 1 and base64.b64decode(env.get("payload", "")) == STATEMENT
 else bad)("kms_sign: the record holds the staged payload and exactly one signature; <record>.rekor.json holds the bundle's entry")
kinds = [("sign" if c.startswith("kms sign") else "gpk" if "get-public-key" in c else "version" if c.startswith("--version") else c) for c in calls]
(ok if kinds == ["gpk", "sign"] and "--signing-algorithm " + PKCS1 in calls[2] and "--message-type DIGEST" in calls[2] and len(posts) == 1 else bad)(
    "kms_sign: the aws CLI is asked for the key (once) and one kms sign (never for its version) naming %s on a DIGEST, and Rekor gets one POST: %s %d" % (PKCS1, kinds, len(posts)))
(ok if slept == [] else bad)("kms_sign: a first try that works waits for nothing")
for _v in ("fail", "1.0.0", "3.0.0"):
    calls, posts, slept, out, errtxt = ks("kms_sign: aws version %s still signs" % _v, None, version=_v)
    (ok if not any(c.startswith("--version") for c in calls) and "pinned" not in errtxt and "aws-cli" not in errtxt and n_sign(calls) == 1 else bad)(
        "kms_sign: aws --version (%s) is never run and no aws-cli line is printed: %s %r" % (_v, calls, errtxt[:80]))
ks("kms_sign: a Rekor entry for another payload than the staged one is refused", "payload", answer={"payload_override": b"another statement"})
ks("kms_sign: a Rekor answer with no entry is refused", "exactly one entry", script=[], answer={"entries": 0})
ks("kms_sign: a Rekor entry naming another signature than the one made is refused", "signature", answer={"sig_override": b"another signature"})
calls, posts, slept, out, _ = ks("kms_sign: a Rekor outage for three tries and then an answer succeeds", None, script=[503, 503, 503])
(ok if slept == [1, 2, 4] and len(posts) == 4 and sum(c.startswith("kms sign") for c in calls) == 1 else bad)("kms_sign: it waited 1, 2 and 4 seconds, posted four times and asked KMS to sign once: %s %d" % (slept, len(posts)))
calls, posts, slept, out, errtxt = ks("kms_sign: Rekor down for all seven tries is one refusal naming Rekor", "rekor", script=[503] * 7)
(ok if slept == [1, 2, 4, 8, 16, 32] and len(posts) == 7 and not os.path.exists(out) and sum(c.startswith("kms sign") for c in calls) == 1 else bad)(
    "kms_sign: one try and six retries (waits 1, 2, 4, 8, 16, 32), one KMS sign, and no record left: %s %d" % (slept, len(posts)))
ks("kms_sign: the refusal after seven Rekor failures names the last failure", "status 503", script=[503] * 7)
ks("kms_sign: the refusal says one try and six retries", "one try and six retries", script=[503] * 7)
calls, posts, slept, out, _ = ks("kms_sign: a network error then an answer succeeds", None, script=["neterr"])
(ok if slept == [1] and len(posts) == 2 else bad)("kms_sign: a network error is retried after 1 second: %s %d" % (slept, len(posts)))
calls, posts, slept, out, _ = ks("kms_sign: two 429 answers on the POST then an answer succeeds", None, script=[429, 429])
(ok if slept == [1, 2] and len(posts) == 3 and n_sign(calls) == 1 else bad)("kms_sign: a 429 on the POST is retried on the waits 1 and 2: %s %d" % (slept, len(posts)))
calls, posts, slept, out, _ = ks("kms_sign: six 503 answers on the POST and then an answer succeeds on the seventh try", None, script=[503] * 6)
(ok if slept == [1, 2, 4, 8, 16, 32] and len(posts) == 7 and n_sign(calls) == 1 else bad)("kms_sign: the seventh POST is still made after the waits 1, 2, 4, 8, 16, 32: %s %d" % (slept, len(posts)))
calls, posts, slept, out, _ = ks("kms_sign: a network error on all seven POSTs is one refusal naming Rekor", "rekor", script=["neterr"] * 7)
(ok if slept == [1, 2, 4, 8, 16, 32] and len(posts) == 7 and not os.path.exists(out) and n_sign(calls) == 1 else bad)("kms_sign: seven POSTs on a dead network, six waits, no record: %s %d" % (slept, len(posts)))
for _st in (404, 302):
    calls, posts, slept, out, _ = ks("kms_sign: a %d on the POST is refused at once, without a wait" % _st, "rekor", script=[_st])
    (ok if slept == [] and len(posts) == 1 and n_sign(calls) == 1 and not os.path.exists(out) else bad)("kms_sign: the %d on the POST was posted once and waited for nothing: %s %d" % (_st, slept, len(posts)))
# the GET of the entry a 409 names goes through the SAME retry rule as the POST (network error, 429 and 5xx
# on the waits 1, 2, 4, 8, 16, 32; any other 4xx and 3xx at once), and KMS Sign stays outside it
calls, posts, slept, out, _ = ks("kms_sign: POST 409, then the existing entry answers 503 once and then 200, succeeds", None, script=["409"], gscript=[503])
(ok if slept == [1] and len(posts) == 1 and len(RK["gets"]) == 2 and n_sign(calls) == 1 else bad)(
    "kms_sign: 409 then GET 503 then GET 200: one wait of 1 second, one POST, two GETs of the same entry, KMS asked to sign once: %s %d %d %d" % (slept, len(posts), len(RK["gets"]), n_sign(calls)))
(ok if len(set(RK["gets"])) == 1 and RK["gets"][0].endswith("/api/v1/log/entries/" + "a" * 80) else bad)("kms_sign: both GETs name the entry id of the Location header under the pinned Rekor: %s" % RK["gets"][:2])
calls, posts, slept, out, _ = ks("kms_sign: POST 409, then a network error on the existing entry and then 200, succeeds", None, script=["409"], gscript=["neterr"])
(ok if slept == [1] and len(RK["gets"]) == 2 and n_sign(calls) == 1 else bad)("kms_sign: a network error on the GET of the existing entry is retried after 1 second: %s %d" % (slept, len(RK["gets"])))
calls, posts, slept, out, _ = ks("kms_sign: POST 409, then 429 on the existing entry and then 200, succeeds", None, script=["409"], gscript=[429, 429])
(ok if slept == [1, 2] and len(RK["gets"]) == 3 and n_sign(calls) == 1 else bad)("kms_sign: a 429 on the GET of the existing entry is retried on the waits 1 and 2: %s %d" % (slept, len(RK["gets"])))
calls, posts, slept, out, _ = ks("kms_sign: the existing entry unreadable for all seven tries is one refusal naming Rekor", "rekor", script=["409"], gscript=[503] * 7)
(ok if slept == [1, 2, 4, 8, 16, 32] and len(RK["gets"]) == 7 and len(posts) == 1 and n_sign(calls) == 1 and not os.path.exists(out) else bad)(
    "kms_sign: one try and six retries on the GET (waits 1, 2, 4, 8, 16, 32), the POST made once, KMS asked once, no record left: %s %d %d" % (slept, len(RK["gets"]), n_sign(calls)))
calls, posts, slept, out, _ = ks("kms_sign: a 404 on the existing entry is refused at once, without a wait", "rekor", script=["409"], gscript=[404])
(ok if slept == [] and len(RK["gets"]) == 1 and n_sign(calls) == 1 else bad)("kms_sign: the 404 on the GET was fetched once and waited for nothing: %s %d" % (slept, len(RK["gets"])))
calls, posts, slept, out, _ = ks("kms_sign: a 302 on the existing entry is refused at once, without a wait", "rekor", script=["409"], gscript=[302])
(ok if slept == [] and len(RK["gets"]) == 1 and n_sign(calls) == 1 else bad)("kms_sign: the 302 on the GET was fetched once and waited for nothing: %s %d" % (slept, len(RK["gets"])))
calls, posts, slept, out, _ = ks("kms_sign: six 503 answers on the existing entry and then 200 succeeds on the seventh try", None, script=["409"], gscript=[503] * 6)
(ok if slept == [1, 2, 4, 8, 16, 32] and len(RK["gets"]) == 7 and n_sign(calls) == 1 else bad)("kms_sign: the seventh GET is still made after the waits 1, 2, 4, 8, 16, 32: %s %d" % (slept, len(RK["gets"])))
calls, posts, slept, out, _ = ks("kms_sign: a network error on all seven GETs of the existing entry is one refusal naming Rekor", "rekor", script=["409"], gscript=["neterr"] * 7)
(ok if slept == [1, 2, 4, 8, 16, 32] and len(RK["gets"]) == 7 and not os.path.exists(out) else bad)("kms_sign: seven GETs on a dead network, six waits, no record: %s %d" % (slept, len(RK["gets"])))
# KA-2 p4 r2 (A2): Rekor writes the verifier back as the canonical PEM of the key it parsed (rekor_canon_pem, as rekor 1.5.3 does), so a --public-key file with another line wrapping (or CRLF-free spelling) of the SAME key is accepted;
# another KEY in the entry's verifier is still refused (the compare is on the key, not on text)
REWRAP = os.path.join(work, "kms-release-rewrapped.pub"); body64 = "".join(l for l in kms_pem.splitlines() if not l.startswith("-----"))
open(REWRAP, "w").write("-----BEGIN PUBLIC KEY-----\n" + "\n".join(body64[i:i + 32] for i in range(0, len(body64), 32)) + "\n-----END PUBLIC KEY-----\n")
(ok if open(REWRAP).read() != kms_pem and rekor_canon_pem(b64(open(REWRAP, "rb").read())) == kms_pem else bad)("A2 fixture: the rewrapped file differs from the canonical PEM as text, and Rekor's canonicalization of it is the canonical PEM")
calls, posts, slept, out, _ = ks("kms_sign: a --public-key file that is the same key in 32-column PEM is accepted (the Rekor entry carries the canonical PEM)", None, public_key=REWRAP)
(ok if len(posts) == 1 and n_sign(calls) == 1 and os.path.exists(out) else bad)("kms_sign: the rewrapped key file gives one POST, one KMS sign and the record: %d %d" % (len(posts), n_sign(calls)))
ks("kms_sign: an entry whose verifier is another KEY than --public-key is refused", "public key", answer={"verifier_override": other_kms_pem})
# KA-2 p4 r2 (A2/C1, the hashedrekord kind): rekor_entry_check compares the entry's key with the --public-key file as DER, as the dsse twin does. Rekor stores the canonical PEM of the key it parsed, so an entry that carries the
# canonical PEM is the entry of a --public-key file that holds the same key in 32-column PEM; another key is still another key
def hr_item(pem_text, sig=b"sig-bytes", digest="ab" * 32):
    spec = {"data": {"hash": {"algorithm": "sha256", "value": digest}}, "signature": {"content": b64(sig), "publicKey": {"content": b64(pem_text.encode())}}}
    body = json.dumps({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": spec}, sort_keys=True, separators=(",", ":")).encode()
    return {"logIndex": "1", "integratedTime": "1700000000", "canonicalizedBody": b64(body)}
why = cv.rekor_entry_check(hr_item(kms_pem), "ab" * 32, b"sig-bytes", open(REWRAP, "rb").read())
(ok if why is None else bad)("A2/C1 kms_rekor_entry path: a hashedrekord entry that carries the canonical PEM is accepted for a --public-key file of the same key in 32-column PEM (refused with: %s)" % why)
why = cv.rekor_entry_check(hr_item(other_kms_pem), "ab" * 32, b"sig-bytes", open(REWRAP, "rb").read())
(ok if why and "another public key" in why else bad)("A2/C1 kms_rekor_entry path: a hashedrekord entry that carries another key is still refused (%s)" % why)
# KA-2 p4 r2 (A4): the --dsse-statement bytes are read by the strict JSON reader before any aws call or key setup: NaN, a UTF-16 file and a duplicate key are refused with no aws call, no POST and no bundle; the bytes signed stay the file's own
def a4(label, raw):
    d = os.path.join(work, "a4-" + re.sub(r"[^A-Za-z0-9_]", "_", label)[:40]); fb = os.path.join(d, "fb"); os.makedirs(d, exist_ok=True)
    fake_aws(fb, d, [PKCS1]); sp, bp = os.path.join(d, "statement.json"), os.path.join(d, "x.bundle"); open(sp, "wb").write(raw)
    RK.update(script=[], posts=[], after=None, answer={}, gscript=None, gets=[]); SLEPT.clear(); err = io.StringIO(); how = None
    try:
        with contextlib.redirect_stderr(err):
            cv.kms_dsse_bundle(os.path.join(fb, "aws"), cv.RELEASE_KEY_REF, sp, bp, SIGNING_CONFIG, KMSPUB)
    except (SystemExit, cv.Refuse) as ex:
        how = "refused"
    except Exception as ex:
        how = "crashed %s" % type(ex).__name__
    return how, os.path.exists(os.path.join(d, "aws-calls")), len(RK["posts"]), os.path.exists(bp), err.getvalue(), bp
for lab, raw in (("NaN in the statement", b'{"_type":"https://in-toto.io/Statement/v1","predicate":NaN}'), ("a UTF-16 statement", '{"subject":[]}'.encode("utf-16")),
                 ("a duplicate key in the statement", b'{"subject":[],"subject":{}}')):
    how, asked, npost, made, etxt, bp = a4(lab, raw)
    (ok if how == "refused" and not asked and npost == 0 and not made else bad)(
        "kms-sign --dsse-statement: %s is refused before any aws call (outcome %s, aws asked %s, POSTs %d, bundle written %s)" % (lab, how, asked, npost, made))
spaced = b'{ "subject" : [ ] ,\n  "predicateType" : "x",  "predicate" : { } }\n'
how, asked, npost, made, etxt, bp = a4("a valid statement with its own spacing", spaced)
(ok if how is None and asked and npost == 1 and made and base64.b64decode(json.load(open(bp))["dsseEnvelope"]["payload"]) == spaced else bad)(
    "kms-sign --dsse-statement: a valid statement is signed verbatim (the payload is the file's own bytes, spacing and all): outcome %s, bundle written %s" % (how, made))
# KA-2 p4 r2 (C8): every read that can refuse happens before KMS is asked to sign: a public key file that openssl reads but the Rekor request cannot use (no newline after the END line; a space at the end of a base64 line), and a pinned Rekor key
# that cannot be read, end with 0 KMS Sign calls. (A CRLF file is not such a file: the text read of release_pub_pem
# turns CRLF into LF, and kms_sign signs and posts with it.)
for tag, mk in (("no newline after the END line", lambda t: t.rstrip("\n")), ("a space at the end of a base64 line", lambda t: t.replace("\n", " \n", 2))):
    badpem = os.path.join(work, "kms-release-%s.pub" % tag.split()[0] + tag.split()[-1]); open(badpem, "w").write(mk(kms_pem))
    (ok if sh("openssl", "pkey", "-pubin", "-in", badpem, "-outform", "DER") == kms_der else bad)("C8 fixture: openssl reads the key file with %s as the KMS key" % tag)
    calls, posts, slept, out, _ = ks("kms_sign: a public key file with %s is refused naming the public key" % tag, "public key", public_key=badpem)
    (ok if n_sign(calls) == 0 and posts == [] and not os.path.exists(out) else bad)("kms_sign: the key file with %s is refused with 0 KMS Sign calls, 0 POSTs and no record: signs %d, POSTs %d" % (tag, n_sign(calls), len(posts)))
# release_pub_pem takes the whole key file or nothing: one PEM public key block, an optional single trailing newline, no text before it, after it or a second block.
# The CLI path is bundle-check (a readable bundle, so the key file is the only thing that can refuse): one refusal line naming the key file, exit 1, no traceback.
def rpp_file(tag, text):
    p = os.path.join(work, "rpp-%s.pub" % tag.replace(" ", "_")); open(p, "w", newline="").write(text); return p
def rpp_cli(p):
    bundle = os.path.join(work, "rpp-bundle.json")
    open(bundle, "w").write('{"verificationMaterial":{"tlogEntries":[]},"messageSignature":{"signature":"AAAA"}}')
    r = subprocess.run(["python3", "-I", os.path.join(root, "bin", "chain-verify.py"), "bundle-check", "--bundle", bundle, "--digest", "0" * 64, "--public-key", p,
                        "--signing-config", SIGNING_CONFIG], capture_output=True, text=True)
    return r.returncode, r.stderr
for tag, mk in (("text before the PEM", lambda t: "note: this is the release key\n" + t), ("text after the PEM", lambda t: t + "note: end of file\n"),
                ("two PEM blocks", lambda t: t + t)):
    p = rpp_file(tag, mk(kms_pem))
    (ok if cv.release_pub_pem(p) is None else bad)("release_pub_pem: a key file with %s is refused (None)" % tag)
    rc, err = rpp_cli(p)
    (ok if rc != 0 and "cannot read the public key" in err and "Traceback" not in err else bad)(
        "bundle-check: a key file with %s is refused naming the public key, exit nonzero, no traceback: exit %d, stderr %r" % (tag, rc, err[:200]))
(ok if cv.release_pub_pem(KMSPUB) == kms_pem.encode() else bad)("release_pub_pem: a valid key file is read as its own bytes")
(ok if cv.release_pub_pem(rpp_file("crlf", kms_pem.replace("\n", "\r\n"))) == kms_pem.encode() else bad)("release_pub_pem: a valid key file with CRLF line ends is read as the LF key (as the C8 note above says)")
r = subprocess.run(["python3", "-I", os.path.join(root, "bin", "chain-known-red.py"), "judge", "--inner-rc", "0"], input="pass=0 fail=0\n", capture_output=True, text=True)
(ok if r.returncode != 0 and "Traceback" not in r.stdout + r.stderr and len((r.stdout + r.stderr).splitlines()) == 1 else bad)(
    "chain-known-red.py judge without --suite prints one line, no traceback, and exits nonzero: exit %d, %d lines, output %r" % (r.returncode, len((r.stdout + r.stderr).splitlines()), (r.stdout + r.stderr)[:300]))
_pin_ok = cv.pinned_rekor_pem
def _pin_bad(cfg): raise cv.Refuse("sign", "the pinned Rekor key cannot be read")
cv.pinned_rekor_pem = _pin_bad
calls, posts, slept, out, _ = ks("kms_sign: a pinned Rekor key that cannot be read is refused naming it", "pinned rekor")
cv.pinned_rekor_pem = _pin_ok
(ok if n_sign(calls) == 0 and posts == [] and not os.path.exists(out) else bad)("kms_sign: the unreadable pinned Rekor key is refused with 0 KMS Sign calls, 0 POSTs and no record: signs %d, POSTs %d" % (n_sign(calls), len(posts)))
calls, posts, slept, out, _ = ks("kms_sign: a Rekor 400 is refused at once, without a wait", "rekor", script=[400])
(ok if slept == [] and len(posts) == 1 else bad)("kms_sign: the 400 was posted once and waited for nothing: %s %d" % (slept, len(posts)))
calls, posts, slept, out, _ = ks("kms_sign: a KMS refusal is refused at once, without a Rekor post or a wait", "aws kms sign failed", sign_rc=255)
(ok if slept == [] and posts == [] and sum(c.startswith("kms sign") for c in calls) == 1 else bad)("kms_sign: the KMS refusal was tried once, nothing was posted, nothing waited: %s %d" % (slept, len(posts)))
ks("kms_sign: an aws CLI missing is a refusal", "aws", aws=os.path.join(work, "no-such-aws"))
ks("kms_sign: a key that does not list the algorithm is refused", "does not support", algs=("RSASSA_PSS_SHA_256",))
d = os.path.join(work, "ks-exists"); os.makedirs(d, exist_ok=True)
open(os.path.join(d, "statement.json"), "wb").write(STATEMENT); open(os.path.join(d, "r.json"), "w").write("old")
fake_aws(os.path.join(d, "fb"), d, [PKCS1]); RK.update(script=[], posts=[], after=None, answer={})
try:
    cv.kms_sign(os.path.join(d, "statement.json"), os.path.join(d, "r.json"), SIGNING_CONFIG, os.path.join(d, "fb", "aws"), KMSPUB)
    bad("kms_sign: an existing record is not overwritten")
except cv.Refuse as ex:
    (ok if "exists" in ex.reason and not os.path.exists(os.path.join(d, "aws-calls")) and not RK["posts"] else bad)("kms_sign: an existing record is refused before aws is asked (%s)" % ex.reason)

# ---- kms-sign refuses when either path exists,
# writes the entries file first and the record last (the record is the commit point).
# R2: refuse when either path exists (a symlink or a directory counts), before aws is asked
def kr(label, setup, want):
    d = os.path.join(work, "kr-" + label.replace(" ", "_")[:40]); os.makedirs(os.path.join(d, "rec"), exist_ok=True)
    sp, out = os.path.join(d, "statement.json"), os.path.join(d, "rec", "a-collection.json")
    open(sp, "wb").write(STATEMENT)
    setup(d, out)
    fake_aws(os.path.join(d, "fb"), d, [PKCS1]); RK.update(script=[], posts=[], after=None, answer={})
    try:
        cv.kms_sign(sp, out, SIGNING_CONFIG, os.path.join(d, "fb", "aws"), KMSPUB); got = None
    except cv.Refuse as ex:
        got = ex.reason
    except OSError as ex:
        got = "OSError " + type(ex).__name__
    asked = os.path.exists(os.path.join(d, "aws-calls"))
    good_ = got is not None and want.lower() in got.lower() and not asked and not RK["posts"]
    (ok if good_ else bad)("%s (refused: %s, aws asked %s)" % (label, got, asked))
    return d, out, asked
def s_dir(d, out): os.makedirs(out[:-len(".json")] + ".rekor.json")
d, out, c = kr("kms_sign: a directory at the entries path is refused before aws", s_dir, "exists")
def s_link(d, out):
    open(os.path.join(d, "target"), "w").write("keep"); os.symlink(os.path.join(d, "target"), out[:-len(".json")] + ".rekor.json")
d, out, c = kr("kms_sign: a symlink at the entries path is refused before aws", s_link, "exists")
(ok if open(os.path.join(d, "target")).read() == "keep" and not os.path.exists(out) else bad)("kms_sign: the symlink's target is untouched and no record is left")
def s_file(d, out): open(out[:-len(".json")] + ".rekor.json", "w").write("old")
d, out, c = kr("kms_sign: an existing entries file is refused before aws", s_file, "exists")
(ok if open(out[:-len(".json")] + ".rekor.json").read() == "old" else bad)("kms_sign: the existing entries file is not overwritten")
# R2 order: a failure after Rekor answers leaves nothing behind. The fake Rekor plants a directory where the entries file goes (the record would have been written first)
def plant_entries(): os.makedirs(RK["out"][:-len(".json")] + ".rekor.json")
calls, posts, slept, out, _ = ks("kms_sign: the entries path is taken while Rekor answers", "nothing is left behind", after=plant_entries)
(ok if not os.path.lexists(out) else bad)("kms_sign: when the entries file cannot be written, no record is left behind (record exists=%s)" % os.path.lexists(out))
# and the other way: the record path taken after Rekor answers leaves no entries file
def plant_record(): os.makedirs(RK["out"])
calls, posts, slept, out, _ = ks("kms_sign: the record path is taken while Rekor answers", "nothing is left behind", after=plant_record)
(ok if not os.path.lexists(out[:-len(".json")] + ".rekor.json") else bad)("kms_sign: when the record cannot be written, the entries file this call made is removed")
# W2: sign-record refuses an unset or different RELEASE_KMS_KEY_REF with exit 2 before any aws call; the equal value reaches KMS Sign (the fake refuses it)
def sr_run(label, refval, want_rc, algs=(PKCS1,), aws_rc=0, text=None, want_aws=None):
    d = os.path.join(work, "w2-" + label.replace(" ", "_")[:30]); fb = os.path.join(d, "fakebin"); os.makedirs(fb)
    if algs is not None: fake_aws(fb, d, list(algs), aws_rc, sign_rc=255)
    open(os.path.join(d, "payload"), "wb").write(STATEMENT)
    env = {"PATH": fb + ":/usr/bin:/bin", "LC_ALL": "C"}
    if refval is not None: env["RELEASE_KMS_KEY_REF"] = refval
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(root, "bin", "chain-verify.py"), "sign-record", "--payload", os.path.join(d, "payload"),
                        "--out", os.path.join(d, "o", "a-collection.json"), "--template", os.path.join(root, ".github", "policy", "release-policy.template.json"),
                        "--aws", os.path.join(fb, "aws"), "--public-key", KMSPUB], env=env, capture_output=True, text=True)
    asked = os.path.exists(os.path.join(d, "aws-calls"))
    good = r.returncode == want_rc and (text is None or text in r.stderr) and (want_aws is None or asked == want_aws)
    (ok if good else bad)("sign-record: RELEASE_KMS_KEY_REF %s -> exit %d (got exit %d, aws asked %s: %s)" % (label, want_rc, r.returncode, asked, r.stderr.strip()[:160]))
sr_run("unset", None, 2, text="RELEASE_KMS_KEY_REF", want_aws=False)
sr_run("another alias", "awskms:///alias/other", 2, text="not a KMS key reference of the release key", want_aws=False)
sr_run("not a KMS reference", "alias/fosterstack-release-signing", 2, text="not a KMS key reference of the release key", want_aws=False)
sr_run("equal to the pinned key", cv.RELEASE_KEY_REF, 1, want_aws=True, text="aws kms sign failed")
# a legitimate run reaches KMS Sign and ends there (the fake refuses it)
sr_run("legitimate run reaches KMS Sign", cv.RELEASE_KEY_REF, 1, text="aws kms sign failed", want_aws=True)
# KA-0: before KMS is asked to sign, the release key must list RSASSA_PKCS1_V1_5_SHA_256, in any place of the list
sr_run("KA-0 key lists another algorithm first, PKCS1 second: the guard passes", cv.RELEASE_KEY_REF, 1, algs=("RSASSA_PSS_SHA_256", PKCS1), text="aws kms sign failed", want_aws=True)
sr_run("KA-0 key lists PKCS1 second of three: the guard passes", cv.RELEASE_KEY_REF, 1, algs=("RSASSA_PKCS1_V1_5_SHA_384", "RSASSA_PSS_SHA_256", PKCS1), text="aws kms sign failed")
sr_run("KA-0 key does not list PKCS1 at all", cv.RELEASE_KEY_REF, 2, algs=("RSASSA_PSS_SHA_256",), text="does not support RSASSA_PKCS1_V1_5_SHA_256")
sr_run("KA-0 empty algorithm list", cv.RELEASE_KEY_REF, 2, algs=(), text="does not support RSASSA_PKCS1_V1_5_SHA_256")
sr_run("KA-0 aws CLI fails", cv.RELEASE_KEY_REF, 1, aws_rc=255, text="aws kms get-public-key failed")
sr_run("KA-0 aws CLI missing", cv.RELEASE_KEY_REF, 1, algs=None, text="cannot run the aws CLI")
sr_run("KA-0 a wrong alias is refused before aws is asked", "awskms:///alias/other", 2, algs=("RSASSA_PSS_SHA_256", PKCS1), text="not a KMS key reference of the release key", want_aws=False)

# W2 (Q/W2 ruling): the key reference check is the subcommand `key-ref-check`, which release-sign.sh and release-sign-apks.sh call before any tool (exit 2 everywhere);
# with --algorithm-guard it is the KA-0 check release-sign.sh needs before its kms-sign calls
def kc_run(label, refval, args, want_rc, text=None, algs=(PKCS1,), want_aws=None):
    d = os.path.join(work, "kc-" + re.sub(r"[^A-Za-z0-9_]", "_", label)[:30]); fb = os.path.join(d, "fakebin"); os.makedirs(fb)
    if algs is not None: fake_aws(fb, d, list(algs))
    env = {"PATH": fb + ":/usr/bin:/bin", "LC_ALL": "C"}
    if refval is not None: env["RELEASE_KMS_KEY_REF"] = refval
    r = subprocess.run([sys.executable, "-I", "-B", os.path.join(root, "bin", "chain-verify.py"), "key-ref-check"] + args, env=env, capture_output=True, text=True)
    asked = os.path.exists(os.path.join(d, "aws-calls"))
    good = r.returncode == want_rc and (text is None or text in r.stderr) and (want_aws is None or asked == want_aws)
    (ok if good else bad)("key-ref-check %s -> exit %d (got exit %d, aws asked %s: %s)" % (label, want_rc, r.returncode, asked, r.stderr.strip()[:160]))
kc_run("unset", None, [], 2, text="RELEASE_KMS_KEY_REF")
kc_run("another alias", "awskms:///alias/other", [], 2, text="not a KMS key reference of the release key", want_aws=False)
kc_run("not a KMS reference", "alias/fosterstack-release-signing", [], 2, text="not a KMS key reference of the release key")
kc_run("empty", "", [], 2, text="RELEASE_KMS_KEY_REF")
kc_run("equal proceeds, no aws asked without the guard", cv.RELEASE_KEY_REF, [], 0, want_aws=False)
kc_run("guard: PKCS1 first proceeds", cv.RELEASE_KEY_REF, ["--algorithm-guard", "--aws", "aws"], 0, want_aws=True)
kc_run("guard: another algorithm first, PKCS1 listed second proceeds", cv.RELEASE_KEY_REF, ["--algorithm-guard", "--aws", "aws"], 0, algs=("RSASSA_PSS_SHA_256", PKCS1), want_aws=True)
kc_run("guard: algorithm not listed", cv.RELEASE_KEY_REF, ["--algorithm-guard", "--aws", "aws"], 2, algs=("RSASSA_PSS_SHA_256",), text="does not support RSASSA_PKCS1_V1_5_SHA_256", want_aws=True)
kc_run("guard: another alias is refused before aws", "awskms:///alias/other", ["--algorithm-guard", "--aws", "aws"], 2, want_aws=False)
# --aws names the aws CLI on every call: there is no default looked up on PATH
kc_run("guard without --aws is a usage error and asks no aws", cv.RELEASE_KEY_REF, ["--algorithm-guard"], 2, text="--aws", want_aws=False)
# a string where the list of algorithms belongs is refused by an explicit check, also under python -O (an assert is gone there, and a substring match passes)
def kc_string_algs(opt):
    d = os.path.join(work, "kc-str" + opt.strip("-")); fb = os.path.join(d, "fakebin"); os.makedirs(fb)
    fake_aws(fb, d, PKCS1)
    env = {"PATH": fb + ":/usr/bin:/bin", "LC_ALL": "C", "RELEASE_KMS_KEY_REF": cv.RELEASE_KEY_REF}
    r = subprocess.run([sys.executable, "-I", "-B", opt, os.path.join(root, "bin", "chain-verify.py"), "key-ref-check", "--algorithm-guard", "--aws", "aws"],
                       env=env, capture_output=True, text=True)
    (ok if r.returncode != 0 and "Traceback" not in r.stderr else bad)("key-ref-check: a string SigningAlgorithms is refused under python %s (exit %d: %s)" % (opt, r.returncode, r.stderr.strip()[:120]))
kc_string_algs("-O"); kc_string_algs("-OO")

# KMS rule 4 / build-apk rule 22: production code holds no test hook. The flags that swapped the trust root or the clock are gone from every
# subcommand, and verify_record takes no `now`.
import inspect
act = [a for a in cv.build_parser()._actions if a.__class__.__name__ == "_SubParsersAction"][0]
for flag in ("--keys-dir", "--trust", "--rekor-key", "--now"):
    held = sorted(n for n, sp in act.choices.items() if any(flag in o.option_strings for o in sp._actions))
    (ok if not held else bad)("no subcommand takes %s%s" % (flag, "" if not held else ": " + " ".join(held)))
(ok if "now" not in inspect.signature(cv.verify_record).parameters else bad)("verify_record takes no `now` (no time inside a record is trusted)")
(ok if not hasattr(cv, "parse_now") else bad)("the verifier has no --now parser")

# Every pinned `chain-verify.py` line in the workflows and the release scripts must parse (it once failed in production with exit 2 when a flag was
# renamed and five pinned lines were not): each line is run through build_parser(); a $-word or an expression stands for a value.
import glob, re, shlex
lines = []
for path in sorted(glob.glob(os.path.join(root, ".github", "workflows", "*.yml")) + glob.glob(os.path.join(root, "bin", "*.sh"))):
    if path.endswith("-test.sh"):
        continue
    for n, text in enumerate(re.sub(r"\\\n\s*", " ", open(path, errors="replace").read()).split("\n"), 1):     # a continued line is one line
        m = re.search(r"chain-verify\.py\s+[a-z][a-z-]*\s.*", text)
        if m and "--help" not in text and not text.lstrip().startswith("#"):
            lines.append((os.path.relpath(path, root), n, m.group(0)))
parsed = 0
for rel, n, cmd in lines:
    cmd = re.sub(r"\$\{\{.*?\}\}", "x", cmd)
    cmd = re.split(r"\s(?:2>|>|\|\||&&|\||;)\s*", cmd)[0].rstrip("\\ ")
    try:
        words = shlex.split(cmd)
        words = [w for w in words if not re.fullmatch(r"\$\{\w+\[@\]\}", w)]     # "${name[@]}" stands for zero words
        argv = [(("1" if words[i - 1] == "--exit-code" else "x") if "$" in w else w) for i, w in enumerate(words)][1:]
        cv.build_parser().parse_args(argv)
        parsed += 1
    except SystemExit:
        bad("%s:%d: the pinned line does not parse: %s" % (rel, n, cmd[:120]))
    except ValueError:
        pass                      # a line cut in the middle of a quote: its other lines are checked
if lines and parsed == len(lines):
    ok("every pinned chain-verify.py line (%d, in the workflows and bin/*.sh) parses through build_parser()" % len(lines))
else:
    bad("no pinned chain-verify.py line was found to parse")
# mutation: the array word is dropped, but a bad flag next to it still fails to parse
for tail, want in (("--items items.json", True), ("--no-such-flag x", False)):
    try:
        base = 'items-merge --fragment f --images i --archives a --version v --archive archive "${digests[@]}" '
        w = [w for w in shlex.split(base + tail)
             if not re.fullmatch(r"\$\{\w+\[@\]\}", w)]
        cv.build_parser().parse_args(w)
        parses = True
    except SystemExit:
        parses = False
    verdict = "parses" if want else "is refused"
    (ok if parses == want else bad)("a line with \"${digests[@]}\" and %s %s" % (tail, verdict))
try:
    cv.build_parser().parse_args(["verify", "--stage", "sign", "--record", "x", "--policy", "x", "--rekor-entries", "x"])
    ok("--rekor-entries is accepted by verify")
    cv.build_parser().parse_args(["stage-start", "--stage", "release", "--previous", "sign", "--record", "x", "--digests", "x", "--policy", "x", "--rekor-entries", "x"])
    ok("--rekor-entries is accepted by stage-start")
except SystemExit:
    bad("--rekor-entries is not accepted by the parser")


def parses(argv):
    with contextlib.redirect_stderr(io.StringIO()):
        try:
            cv.build_parser().parse_args(argv)
            return True
        except SystemExit:
            return False


# the production entries option has one name; the old name of a test stub is gone
(ok if not parses(["verify", "--stage", "sign", "--record", "x", "--policy", "x", "--rekor-stub", "x"]) else bad)("verify refuses --rekor-stub")
(ok if not parses(["stage-start", "--stage", "release", "--previous", "sign", "--record", "x", "--digests", "x", "--policy", "x", "--rekor-stub", "x"]) else bad)("stage-start refuses --rekor-stub")
SIGN = ["sign", "--check", "--public-key", "k", "--out", "o", "--items", "i", "--digests", "d", "--build-record", "b", "--policy", "p"]
(ok if parses(SIGN + ["--aws", "/x/aws"]) else bad)("sign parses with --aws and without --signer")
(ok if not parses(SIGN + ["--aws", "/x/aws", "--signer", "cosign"]) else bad)("sign has no --signer option")
(ok if not parses(SIGN) else bad)("sign requires --aws (no default aws from PATH)")
(ok if not parses(["key-ref-check", "--algorithm-guard"]) else bad)("key-ref-check requires --aws (no default aws from PATH)")
# the scripts that call `chain-verify.py sign-record` pass flags the parser accepts (with-aws-token.sh adds --aws and --public-key for the staged call)
for script in ("witness-sign-staged.sh",):   # bin/witnessed.sh signs nothing: Release's steps record with a throwaway key only
    lines = open(os.path.join(root, "bin", script)).read().split("\n")
    i = [n for n, l in enumerate(lines) if re.search(r"(chain-verify\.py|with-aws-token\.sh) sign-record --payload", l)][0]
    # the call and its continuation line, not the next command
    call = lines[i] + (lines[i + 1] if lines[i].endswith("\\") else "")
    flags = set(re.findall(r" (--[a-z-]+)", call)) | {"--aws", "--public-key"}
    (ok if parses(["sign-record"] + [x for f in sorted(flags) for x in (f, "x")]) else bad)("%s: its sign-record call (%s) is accepted by the parser" % (script, " ".join(sorted(flags))))

print("pass=%d fail=%d" % (passed, failed))
sys.exit(1 if failed else 0)
PY
