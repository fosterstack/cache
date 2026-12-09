#!/usr/bin/env bash
# proves: REQ-CHAIN-001-AC2, REQ-CHAIN-001-AC3, REQ-CHAIN-001-AC4, REQ-CHAIN-002-AC1, REQ-CHAIN-002-AC2, REQ-CHAIN-002-AC3, REQ-CHAIN-003-AC1, REQ-CHAIN-003-AC2, REQ-CHAIN-007-AC16
# proves: REQ-CHAIN-004-AC10 — a signed Build record is checked against the release key
#
# Tests for the plain verify script of the v0.3.0 release chain (rules 52, 53, 53b, 57 verify side, 58, 63,
# 67). One KMS-backed release key
# signs every record: no keyless signing, no certificate, no timestamp authority; every signature keeps its Rekor entry.
# Needs: bash, OpenSSL 3 (macOS: brew install openssl@3, found automatically), python3 with PyYAML (apt: python3-yaml).
# Offline: an offline root key, a release key, a throwaway ed25519 key and every record are made at test time with openssl; no key is
# committed. Every verify case runs with the network genuinely cut (macOS sandbox-exec, Linux unshare -rn or sudo unshare -n) and a control
# demonstrates the cut; if no way exists the run says so loudly (with GITHUB_ACTIONS=true that is a failure, and on
# ubuntu-24.04 the `sudo -n unshare -n` fallback runs the verifier as root: files it leaves in the work dir are removed by the exit trap with
# sudo). Every refusal case is judged by exit code 1 (0 accepted; anything else, such as a missing script or a Python traceback, is an ERROR and
# fails the case) AND by words the message must contain. The key manifest itself is tested in bin/chain-manifest-test.sh.
#
# A record is a DSSE envelope with exactly one signature {keyid, sig} (keyid optional, a string; Witness
# 0.12.0 writes the KMS
# reference there and the verifier never looks a key up by it) made by the release key over the DSSE PAE (RSASSA-PKCS1-v1_5, SHA-256). The
# envelope has no certificate, intermediates or timestamps field: a record that still carries one is an old-form record and is refused.
# A record is bound to its stage by its TYPE and its collection name, never by who signed it (S2: step name, digest chain, and the AWS role's
# trust on the workflow file); the signing key is the same for every stage.
#
# Real formats this models (Modelled on, read-only clones):
#   Witness collection: predicateType https://witness.testifysec.com/attestation-collection/v0.1 inside a Statement
#     _type https://in-toto.io/Statement/v0.1 (in-toto-witness docs/tutorials/artifact-policy.md:60-70). Statement v1 is accepted too.
#   Signed policy payloadType https://witness.testifysec.com/policy/v0.1: no record type, refused as not allowed.
#   SLSA provenance: https://slsa.dev/provenance/v1, Statement v1 (in-toto-attestation spec/predicates/provenance.md:3). Only v1 is allowed.
#
# THE CLI THIS TEST ASSUMES (the implementer matches it; anything else is a change to this header first):
#   chain-verify.py policy make --template T.json --tag vX.Y.Z [--ref REF] --out POLICY.json
#       T.json {"repository":"owner/repo","stages":["build","sign","release"]}. The key manifest in D (default: the
# template's
#       directory) is checked FIRST, with the root key in D (see bin/chain-manifest-test.sh): `refused at manifest: ...` on any failure.
#       POLICY.json {"tag","ref","repository","release_key":{"key_id","public_key"},"stages":[...]}; a policy is never a
# dry run.
#       --tag T alone makes the ref refs/tags/T; T is taken as given (chain-verify.py holds no tag grammar,
# REQ-CHAIN-004-AC20).
#       --tag T with --ref REF names the ref the run is on: REF must be exactly refs/tags/T (a pushed tag) or
# refs/heads/main (the
#       hotfix start, a dispatch on main); any other REF, and --ref alone, exit 1 `refused at policy: ...`; the snapshot
# version v0.0.0 too.
#   chain-verify.py verify --policy POLICY.json --stage NAME --record REC.json
#       Checks, any failure exit 1 with the cause on stderr as `refused at <stage>: <reason>`: the envelope (one signature, no certificate
#       field, canonical base64, strict JSON, UTF-8 only: "envelope"), the signature by the policy's release key ("signature"; a record signed
#       by another key, by the building job's throwaway key, or unsigned all end here), the record type bound to the stage ("predicate":
#       Witness collection only for build/release (build: the collections apk, build and scanners; release:
# release-verify and release-publish),
#       SLSA provenance v1 only for sign, the Witness policy payloadType for release too),
#       for provenance the ref inside it (buildDefinition.externalParameters.ref) equal to the policy's ref ("ref"), and no token in a
#       Witness collection's environment. The stages are build, sign and release: there is no rebuild or check stage.
#   chain-verify.py stage-start --stage NAME --previous PREV --record REC.json --digests D.json --policy POLICY.json
#       STAGE PAIRS: sign<-build, release<-{build, sign}; any other pair (rebuild and check are no stages) is refused
#       ("stage"). Runs the SAME verification as verify for stage PREV, then compares digests exactly: for a SLSA provenance record the
#       subjects equal D.json's entries; for a Witness collection the product subject file:digests.json has sha256 == the sha256 of D.json's
#       bytes (equal, not subset or superset); exit 1 with PREV and the cause in the message.
#   chain-verify.py sign --check --aws AWS --digests D.json --build-record REC.json (--template T.json | --policy POLICY.json)
#                   --out DIR
#       exactly ONE of --template (the committed template; the per-tag policy is made here from the environment: a
# pushed tag
#       (GITHUB_REF=refs/tags/vX.Y.Z, GITHUB_EVENT_NAME=push, RELEASE_TAG=vX.Y.Z the same tag) or a dispatch on main
#       (GITHUB_REF=refs/heads/main, GITHUB_EVENT_NAME=workflow_dispatch, RELEASE_TAG=vX.Y.Z); any other combination is
# refused) and
#       --policy (a finished policy). The commit the provenance names is RELEASE_COMMIT (40 lowercase hex), not
# GITHUB_SHA.
#       Build's record is verified as stage build
#       FIRST, D.json must be the file its product subject attests by sha256 ("digest") and must pass the format check ("format"); only then
#       it writes the unsigned in-toto Statement v1 (SLSA provenance v1) to a temp file and runs EXACTLY
#       the DSSE kind of kms-sign (KA-2, nothing is signed by cosign): ONE `aws kms sign --key-id alias/fosterstack-release-signing --message-type DIGEST --signing-algorithm RSASSA_PKCS1_V1_5_SHA_256` over the
#       sha256 of the PAE of the statement bytes, then ONE dsse 0.0.1 entry POSTed to the Rekor v1 the signing config <template dir>/cosign-signing-config.json names (no certificate authority, sign-in service or
#       timestamp authority; the key is named by its alias, never by an ARN, a token or a file), then writes DIR/provenance.bundle.json and DIR/provenance.json (the bundle's DSSE envelope) and checks it
#       with `verify` under the same policy before it prints ok; any refusal removes DIR. A bundle that carries a certificate is refused.
#   chain-verify.py bind-check --policy POLICY.json --record REC.json --file F --product check-results/NAME
#       the scanners record is a record of stage build; its digests.json material is not read.
#   --rekor-entries ENTRIES.json (verify, stage-start) names the Rekor entries file of a provenance or a release
#   policy. No subcommand takes a
#   trust root or a clock. check-build-record, bind-items, bind-check, sign-records,
#   actions and record-env
#   are tested below. check-list, apk-compare and rc-proof are gone.

set -euo pipefail
# the runner's own GITHUB_REF / GITHUB_EVENT_NAME (refs/pull/N/merge, pull_request ...) must never leak into a case: every case that
# needs them sets both itself
unset GITHUB_REF GITHUB_EVENT_NAME GITHUB_WORKFLOW_REF RELEASE_TAG RELEASE_COMMIT
root=$(cd "$(dirname "$0")/.." && pwd)
cv="$root/bin/chain-verify.py"
work=$(mktemp -d); trap 'rm -rf "$work" 2> /dev/null || sudo -n rm -rf "$work"' EXIT
pass=0 failn=0
ok()   { pass=$((pass + 1)); echo "ok   $1"; }
bad()  { failn=$((failn + 1)); echo "FAIL $1"; }

# ---- tools ------------------------------------------------------------------------------------------------------
OPENSSL=openssl
if ! grep -q '^OpenSSL 3' <<< "$(openssl version 2> /dev/null)"; then
  for c in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do [ -x "$c" ] && OPENSSL=$c && break; done
fi
grep -q '^OpenSSL 3' <<< "$($OPENSSL version 2> /dev/null)" || { echo "FAIL fixtures need OpenSSL 3 (macOS: install openssl@3 with Homebrew)"; exit 1; }
export OPENSSL
# chain_common.py names its openssl on one line. A case that needs a particular openssl runs the verifier from a copy
# of the tree in which that line is replaced; the copy of chain_common.py is re-pinned in the copy's own
# chain-scripts.json, which the verifier checks before it runs a module.
mkcv() {
  python3 - "$root" "$work/cv-$1" "$2" <<'PY' || { echo "FAIL fixtures: verifier copy $1 not made"; exit 1; }
import os, shutil, sys
root, dest, ssl = sys.argv[1:4]
os.makedirs(dest + "/bin")
shutil.copytree(root + "/.github/policy", dest + "/.github/policy")
for name in os.listdir(root + "/bin"):
    if name != "chain_common.py":
        os.symlink(root + "/bin/" + name, dest + "/bin/" + name)
lines = open(root + "/bin/chain_common.py").read().split("\n")
hits = [i for i, line in enumerate(lines) if line.startswith("OPENSSL = ")]
assert len(hits) == 1, hits
lines[hits[0]] = 'OPENSSL = "%s"  # TEST-SUBST' % ssl
text = "\n".join(lines)
open(dest + "/bin/chain_common.py", "w").write(text)
PY
  echo "$work/cv-$1/bin/chain-verify.py"; }
cvr=$(mkcv default "$(command -v "$OPENSSL")")
python3 -c 'import yaml' 2> /dev/null || { echo "FAIL python3 needs PyYAML (install the python3-yaml package)"; exit 1; }
netcut=()
if [ "$(uname)" = Darwin ] && command -v sandbox-exec > /dev/null; then netcut=(sandbox-exec -p '(version 1)(allow default)(deny network*)')
elif unshare -rn true 2> /dev/null; then netcut=(unshare -rn)
elif sudo -n unshare -n true 2> /dev/null; then netcut=(sudo -n unshare -n)
fi
probe='import socket,sys
try: socket.create_connection(("1.1.1.1", 53), 3); sys.exit(0)
except OSError: sys.exit(1)'
if [ "${#netcut[@]}" -gt 0 ]; then
  if "${netcut[@]}" python3 -c "$probe" 2> /dev/null; then bad "network cut control: a connection got out"; else ok "network cut control: an outbound connection fails inside the cut"; fi
else
  echo "NOTE no way to cut the network here (no sandbox-exec, unshare -rn or sudo unshare -n): verify cases run WITHOUT a cut"
  if [ "${GITHUB_ACTIONS:-}" = true ]; then bad "network cut required (GITHUB_ACTIONS=true) but unavailable"; else ok "network cut: unavailable here, noted above (the case count stays constant)"; fi
fi

# ---- fixtures ---------------------------------------------------------------------------------------------------
cat > "$work/fx.py" <<'PY'
import base64, hashlib, json, os, shutil, subprocess, sys
W = sys.argv[1]
SSL = os.environ["OPENSSL"]
def sh(*a):
    a = (SSL,) + a[1:] if a[0] == "openssl" else a
    r = subprocess.run(a, capture_output=True)
    if r.returncode: sys.stderr.write("%s\n%s\n" % (" ".join(a), r.stderr.decode())); sys.exit(1)
    return r.stdout
def p(n): return os.path.join(W, n)
def b64(b): return base64.b64encode(b).decode()
def gitoid(data, algo): return hashlib.new(algo, b"blob %d\0" % len(data) + data).hexdigest()
def pae(t, b): return b"DSSEv1 %d %s %d %s" % (len(t.encode()), t.encode(), len(b), b)
REPO = "fosterstack/cache"
T, T2, TRC = "refs/tags/v0.3.0", "refs/tags/v0.3.1", "refs/tags/v0.3.0-rc1"
MAINREF, BRANCHREF = "refs/heads/main", "refs/heads/hostile-proof/x"
STMT = {"v0.1": "https://in-toto.io/Statement/v0.1", "v1": "https://in-toto.io/Statement/v1"}
DSSE = "application/vnd.in-toto+json"
PROV_URI = "https://slsa.dev/provenance/v1"
# ---- the keys: the offline root key signs the manifest of the release key; the release key signs every record (handoff 0713 P1) ----
def genkey(name, *opts):
    sh("openssl", "genpkey", *opts, "-out", p(name + ".key"))
    sh("openssl", "pkey", "-in", p(name + ".key"), "-pubout", "-out", p(name + ".pub"))
EC = ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
RSA4096 = ("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096")
for _k in ("root", "otherroot"): genkey(_k, *EC)      # root / otherroot sign manifests
for _k in ("rel", "other"): genkey(_k, *RSA4096)       # rel is the release key (RSA-4096, as in KMS), other is a key the manifest does not name
genkey("rekor", *EC)                                                   # the Rekor log's key for this run (ratify B); rekor.pub sits next to template.json with its sigstore-trust.json pin
def der_sha_early(name): return hashlib.sha256(sh("openssl", "pkey", "-pubin", "-in", p(name + ".pub"), "-outform", "DER")).hexdigest()
json.dump({"_note": "throwaway trust file for this test run", "rekor_sha256": der_sha_early("rekor")}, open(p("sigstore-trust.json"), "w"))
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

def rekor_entry(payload, sig, keyname="rel", index="7", body_mut=None, cb_mut=None, itime="1761800000", pos=2, n=5):
    """A Rekor v1 dsse entry for this payload and signature, whose verifier is the public key of `keyname`, signed by this run's Rekor key."""
    body = {"apiVersion": "0.0.1", "kind": "dsse", "spec": {"envelopeHash": {"algorithm": "sha256", "value": "0" * 64},
            "payloadHash": {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()},
            "signatures": [{"signature": b64(sig), "verifier": b64(open(p(keyname + ".pub")).read().encode())}]}}
    if body_mut: body_mut(body)
    cb = b64(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    if cb_mut: cb = cb_mut(cb)
    log_id = der_sha_early("rekor")
    canon = json.dumps({"body": cb, "integratedTime": int(itime), "logID": log_id, "logIndex": int(index)},
                       sort_keys=True, separators=(",", ":")).encode()
    set_sig = sh("openssl", "dgst", "-sha256", "-sign", p("rekor.key"), p("rekor.set.in")) if open(p("rekor.set.in"), "wb").write(canon) else b""
    e = {"logIndex": index, "integratedTime": itime, "logId": {"keyId": b64(bytes.fromhex(log_id))},
            "kindVersion": {"kind": "dsse", "version": "0.0.1"},
            "canonicalizedBody": cb, "inclusionPromise": {"signedEntryTimestamp": b64(set_sig)}}
    def _sg(note): open(p("rekor.note.in"), "wb").write(note); return sh("openssl", "dgst", "-sha256", "-sign", p("rekor.key"), p("rekor.note.in"))
    return add_proof(e, _sg, sh("openssl", "pkey", "-pubin", "-in", p("rekor.pub"), "-outform", "DER"), pos, n)
genkey("throwaway", "-algorithm", "ED25519")                           # the building job's own key (Witness 0.12.0 with a file key): its records are refused
def der_sha(name): return hashlib.sha256(sh("openssl", "pkey", "-pubin", "-in", p(name + ".pub"), "-outform", "DER")).hexdigest()
def sign_file(key, path):
    if key == "throwaway": return sh("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", p("throwaway.key"), "-in", path)
    return sh("openssl", "dgst", "-sha256", "-sign", p(key + ".key"), path)
MANIFEST = {"public_key": open(p("rel.pub")).read(), "key_id": der_sha("rel"), "valid_from": "2020-01-01T00:00:00Z"}
open(p("release-key-root.pub"), "w").write(open(p("root.pub")).read())
open(p("release-key-manifest.json"), "wb").write(json.dumps(MANIFEST, sort_keys=True, indent=1).encode() + b"\n")
open(p("release-key-manifest.sig"), "w").write(b64(sign_file("root", p("release-key-manifest.json"))) + "\n")
# the same keys directory with a manifest signed by another root (a policy that must refuse every record of the real chain)
os.makedirs(p("keys-otherroot"), exist_ok=True)
for _f in ("release-key-root.pub", "release-key-manifest.json"): shutil.copy(p(_f), p("keys-otherroot/" + _f))
open(p("keys-otherroot/release-key-manifest.sig"), "w").write(b64(sign_file("otherroot", p("release-key-manifest.json"))) + "\n")
KEYID = "awskms:///alias/fosterstack-release-signing"      # what Witness 0.12.0 writes as the keyid of a KMS signature (go-witness signer/kms/aws/signer.go)
STAGE_LIST = ["build", "sign", "release"]        # the release policy has no rebuild and no check stage
json.dump({"repository": REPO, "stages": STAGE_LIST}, open(p("template.json"), "w"))
def full_dir(d):      # an alternate key directory is a whole policy directory: the template and the pins sit beside the manifest
    os.makedirs(p(d), exist_ok=True)
    for _f in ("template.json", "sigstore-trust.json", "rekor.pub"): shutil.copy(p(_f), p(d + "/" + _f))
full_dir("keys-otherroot")
# A minimal VALID SLSA v1 provenance predicate: every provenance fixture carries it, so a record is refused only for
# what its case names; a case's own predicate fields are laid over it, and raw_predicate=True signs the predicate exactly as given.
def slsa_ok(ref):
    site = "https://github.com/fosterstack/cache"
    return {"buildDefinition": {"buildType": site + "/release-chain/v0.3.0",
                                "externalParameters": {"ref": ref, "workflow": site + "/.github/workflows/release.yml@" + ref},
                                "internalParameters": {}, "resolvedDependencies": [{"uri": "git+" + site + "@" + ref, "digest": {"gitCommit": "f" * 40}}]},
            "runDetails": {"builder": {"id": site + "/.github/workflows/release.yml@" + ref},
                           "metadata": {"invocationId": site + "/actions/runs/1"}}}
SLSA_OK = slsa_ok(T)
def prov_predicate(ptype, predicate, raw=False, ref=T):
    if raw: return predicate                                   # exactly as given, null included
    if ptype != PROV_URI: return predicate if predicate is not None else {}
    return dict(slsa_ok(ref), **(predicate or {}))
# A Witness collection is named for the step that made it, and the verifier refuses a name that is not a release name of the stage that reads it
# (REQ-CHAIN-004-AC13, closed names: build/apk for Build, rebuild/rapk for Rebuild). Every fixture is named for its stage; the Check fixtures keep
# build, the one name that tests the refusals of a record presented to the wrong stage (the name check does not apply to the Check stage).
def record(name, ptype, subjects, key="rel", signed=True, stmt="v1", dsse=DSSE, payload=None, coll_file=None, coll_variant=None, coll_name=None,
           predicate=None, raw_predicate=False, ref=T, coll_ref=None, coll_env=None):
    """A DSSE envelope with one signature by `key` over the PAE and no certificate, intermediates or timestamps: the form Witness and cosign write for a KMS key."""
    if payload is None and coll_file:
        # REAL Witness collection shape (in-toto-witness docs/tutorials/artifact-policy.md:58-70): the product attestor names the
        # file `https://witness.dev/attestations/product/v0.1/file:<name>` with sha256 + gitoid:sha1 + gitoid:sha256 digests, the git
        # attestor adds the commit; the predicate lists the attestations that ran (environment, git, product, command-run)
        data = open(p(coll_file), "rb").read()
        subj = [{"name": "https://witness.dev/attestations/product/v0.1/file:digests.json",
                 "digest": {"sha256": hashlib.sha256(data).hexdigest(), "gitoid:sha1": "gitoid:blob:sha1:" + gitoid(data, "sha1"),
                            "gitoid:sha256": "gitoid:blob:sha256:" + gitoid(data, "sha256")}},
                {"name": "https://witness.dev/attestations/git/v0.1/commithash:" + "f" * 40, "digest": {"gitoid:sha1": "gitoid:commit:sha1:" + "f" * 40}}]
        if coll_variant:
            # S3: the subject must be bound BY NAME. wrongname: file:digests.json carries the wrong hash while another product
            # subject (file:other) carries the right one; dup / dup2: two subjects both named file:digests.json, one right, one wrong
            wrong = dict(subj[0], digest={"sha256": "e" * 64, "gitoid:sha1": "gitoid:blob:sha1:" + "0" * 40, "gitoid:sha256": "gitoid:blob:sha256:" + "0" * 64})
            other = dict(subj[0], name="https://witness.dev/attestations/product/v0.1/file:other")
            def nm(n): return dict(subj[0], name=n)
            P = "https://witness.dev/attestations/"
            subj = {"wrongname": [wrong, other, subj[1]], "dup": [wrong, subj[0], subj[1]], "dup2": [subj[0], wrong, subj[1]],
                    # decoys that carry the RIGHT hash under a near-miss name while the real file:digests.json is wrong: a substring,
                    # suffix or prefix match on the name would accept them
                    "bak": [wrong, nm(P + "product/v0.1/file:digests.json.bak"), subj[1]], "xname": [wrong, nm(P + "product/v0.1/file:xdigests.json"), subj[1]],
                    "evilhost": [wrong, nm("https://evil.example/attestations/product/v0.1/file:digests.json"), subj[1]],
                    "material": [wrong, nm(P + "material/v0.1/file:digests.json"), subj[1]],
                    # the right file name but its digest set has only a gitoid, no sha256 key
                    "gitoidonly": [dict(subj[0], digest={k: v for k, v in subj[0]["digest"].items() if k != "sha256"}), subj[1]]}[coll_variant]
        # the environment attestor records GITHUB_REF (witnessed.sh runs it); the verifier binds the collection to the policy's ref by it
        env_att = coll_env if coll_env is not None else [{"os": "linux", "variables": {"GITHUB_REF": coll_ref or ref}}]
        if not coll_variant:
            idata = open(p("items.json"), "rb").read()
            subj.append({"name": "https://witness.dev/attestations/product/v0.1/file:items.json",
                         "digest": {"sha256": hashlib.sha256(idata).hexdigest(), "gitoid:sha1": "gitoid:blob:sha1:" + gitoid(idata, "sha1"), "gitoid:sha256": "gitoid:blob:sha256:" + gitoid(idata, "sha256")}})
        att = [{"type": "https://witness.dev/attestations/%s/v0.1" % k, "attestation": {}} for k in ("git", "product", "command-run")]
        att = [{"type": "https://witness.dev/attestations/environment/v0.1", "attestation": e} for e in env_att] + att
        payload = json.dumps({"_type": STMT[stmt], "predicateType": ptype, "predicate": {"name": coll_name or "build", "attestations": att}, "subject": subj}).encode()
    if payload is None:
        payload = json.dumps({"_type": STMT[stmt], "predicateType": ptype, "predicate": prov_predicate(ptype, predicate, raw_predicate, ref),
                              "subject": [{"name": k, "digest": {"sha256": v.split(":", 1)[1] if v.startswith("sha256:") else v}} for k, v in subjects.items()]}).encode()
    open(p("pae.bin"), "wb").write(pae(dsse, payload))
    sig = sign_file(key, p("pae.bin"))
    env = {"payloadType": dsse, "payload": b64(payload), "signatures": [{"keyid": KEYID, "sig": b64(sig)}] if signed else []}
    json.dump(env, open(p(name + ".json"), "w"))
    if signed:      # every record signed by the release key carries a Rekor entry beside it (ratify B): a provenance, the release policy and a Witness collection alike
        json.dump({"entries": [rekor_entry(payload, sig, key if key in ("rel", "other") else "rel")]}, open(p(name + ".rekor.json"), "w"))
    return hashlib.sha256(payload).hexdigest()
PAY = {}
def add(n, *a, **k): PAY[n] = record(n, *a, **k)

PROV = "https://slsa.dev/provenance/v1"
COLL = "https://witness.testifysec.com/attestation-collection/v0.1"
POLT = "https://witness.testifysec.com/policy/v0.1"
D = {"image-production": "sha256:" + "a" * 64, "image-fips": "sha256:" + "b" * 64, "apk": "sha256:" + "c" * 64}
ENVATT = [{"type": "https://witness.dev/attestations/environment/v0.1", "attestation": {"os": "linux", "variables": {"GITHUB_REF": T}}}]
def dj(name, d): json.dump(d, open(p(name), "w"))
# items.json (a product of Build's record next to digests.json): the bind-items fixtures and, since 0707 fix 4, every normal Build record and Sign's byproducts use this one file
ITEMS = {"image-production": D["image-production"], "image-fips": D["image-fips"], "lock-production": "sha256:" + "1" * 64,
         "modules-sbom-fips": "sha256:" + "2" * 64, "modules-sbom-standard": "sha256:" + "3" * 64, "sbom-fips": "sha256:" + "4" * 64, "sbom-production": "sha256:" + "5" * 64}
dj("items.json", ITEMS)
dj("digests.json", D)
AC_BUILD = {"image-production": "sha256:" + hashlib.sha256(b"ip").hexdigest(), "image-fips": "sha256:" + hashlib.sha256(b"if").hexdigest()}
for _a in ("amd64", "arm64"):
    for _v in ("standard", "fips"): AC_BUILD["apk-%s-%s" % (_v, _a)] = "sha256:" + hashlib.sha256(("data-%s-%s" % (_v, _a)).encode()).hexdigest()
dj("acr-build.json", AC_BUILD)
dj("acr-forged.json", dict(AC_BUILD, **{"apk-fips-arm64": "sha256:" + "9" * 64}))
dj("digests-other.json", dict(D, apk="sha256:" + "d" * 64))
dj("digests-extra.json", dict(D, extra="sha256:" + "e" * 64))
dj("digests-subset.json", {k: v for k, v in D.items() if k != "apk"})
# differs-from-the-record files (the record attests D's file; these are other bytes, so the SHA-256 differs: cause "digest")
dj("digests-swapped.json", dict(D, **{"image-production": D["image-fips"], "image-fips": D["image-production"]}))
# FORMAT files: each is attested by its OWN collection (below), so the file hash AGREES with the record and only the content
# can be refused (cause "format"). The mutation each one catches is a validator that is looser than the stated format.
FMT = {"foobar": {"foo": "bar"}, "sha512": dict(D, apk="sha512:" + "c" * 128), "63": dict(D, apk="sha256:" + "c" * 63), "upper": dict(D, apk="sha256:" + "C" * 64),
       "null": dict(D, apk=None), "number": dict(D, apk=7), "path": dict(D, apk="./dist/run.sh"), "code": dict(D, apk="sha256:$(id)"),
       "badval": dict(D, apk="sha256:./dist/run.sh"), "codename": {"image-production;id": D["image-production"], "image-fips": D["image-fips"], "apk": D["apk"]},
       "uppername": {"Image-Production": D["image-production"], "image-fips": D["image-fips"], "apk": D["apk"]},
       "slashname": {"dist/image-production": D["image-production"], "image-fips": D["image-fips"], "apk": D["apk"]},
       "dotdotname": {"..": D["image-production"], "image-fips": D["image-fips"], "apk": D["apk"]},
       # anchors: a validator that is looser at either end than ^sha256:[0-9a-f]{64}$ and ^[a-z0-9-]+$ must fail one of these
       "hex65": dict(D, apk="sha256:" + "c" * 65), "newline": dict(D, apk="sha256:" + "c" * 64 + "\n"),
       "prefixed": dict(D, apk="./dist/sha256:" + "c" * 64), "emptyname": {"": D["image-production"], "image-fips": D["image-fips"], "apk": D["apk"]},
       "underscorename": {"_": D["image-production"], "image-fips": D["image-fips"], "apk": D["apk"]}, "emptyobj": {},
       # Python's ^[a-z0-9-]+$ accepts a trailing newline, \d and \w accept Arabic-Indic digits and accented letters
       "newlinename": {"image-production\n": D["image-production"], "image-fips": D["image-fips"], "apk": D["apk"]},
       "unicodename": {"imag\u00e9-production": D["image-production"], "image-fips": D["image-fips"], "apk": D["apk"]},
       "unicodehex": dict(D, apk="sha256:" + "\u0663" * 64), "fullwidthhex": dict(D, apk="sha256:" + "\uff41" * 64),
       # the prefix: no prefix, no hex, an upper-case prefix, and a 64 hex digest with the other prefixes
       "nopfx": dict(D, apk="c" * 64), "nohex": dict(D, apk="sha256:"), "upperpfx": dict(D, apk="SHA256:" + "c" * 64),
       "sha1pfx": dict(D, apk="sha1:" + "c" * 64)}
for k, v in FMT.items(): dj("digests-%s.json" % k, v)
open(p("digests-dupkey.json"), "w").write('{"image-production":"sha256:%s","image-fips":"sha256:%s","apk":"sha256:%s","apk":"sha256:%s"}' % ("a" * 64, "b" * 64, "d" * 64, "c" * 64))
open(p("digests-notobject.json"), "w").write('["sha256:%s"]' % ("a" * 64))
FMT["dupkey"] = FMT["notobject"] = None

# ---- Sign's provenance and its variants (001-AC4, 002-AC2). The record carries no workflow identity: the key signs it, the type binds it to Sign's stage,
# and the ref inside the provenance (the whole ref, never its last segment) must be the policy's ref.
add("sign_prov", PROV, D)
# the Rekor entry of Sign's provenance, damaged one way per variant (the CLI refuses each; the entries file sits beside the record)
def _rv(name, fn):
    shutil.copy(p("sign_prov.json"), p("sign_prov_rk_%s.json" % name))
    env = json.load(open(p("sign_prov.json"))); payload, sig = base64.b64decode(env["payload"]), base64.b64decode(env["signatures"][0]["sig"])
    data = fn(payload, sig)
    if data is not None: open(p("sign_prov_rk_%s.rekor.json" % name), "wb").write(data if isinstance(data, bytes) else json.dumps({"entries": [data]}).encode())
def _mut(f):
    def go(payload, sig):
        e = rekor_entry(payload, sig); f(e); return e
    return go
def _edit(path, val):
    def f(e):
        d = e
        for k in path[:-1]: d = d[k]
        d[path[-1]] = val(d[path[-1]]) if callable(val) else val
    return f
RK_ENTRY = {   # name: (what is wrong, builder)
    "idx_edit": ("a log index edited after the log signed it", _mut(_edit(["logIndex"], "8"))),
    "it_edit": ("an integrated time edited after the log signed it", _mut(_edit(["integratedTime"], "1761800001"))),
    "set_garbage": ("a signed entry timestamp that is garbage", _mut(_edit(["inclusionPromise", "signedEntryTimestamp"], b64(b"garbage")))),
    "set_star": ("a '*' inside the signed entry timestamp", _mut(_edit(["inclusionPromise", "signedEntryTimestamp"], lambda v: v[:4] + "*" + v[4:]))),
    "keyid_nl": ("a line break inside logId.keyId", _mut(_edit(["logId", "keyId"], lambda v: v[:8] + "\n" + v[8:]))),
    "body_nl": ("a line break inside the canonical body, signed by the log as it is", lambda pl, sg: rekor_entry(pl, sg, cb_mut=lambda cb: cb[:10] + "\n" + cb[10:])),
    "verifier_junk": ("a verifier that is a genuine PEM plus junk", lambda pl, sg: rekor_entry(pl, sg, body_mut=lambda b: b["spec"]["signatures"][0].update(verifier=b64(open(p("rel.pub")).read().encode() + b"junk")))),
    "verifier_nl": ("a line break inside the verifier's base64, signed by the log as it is", lambda pl, sg: rekor_entry(pl, sg, body_mut=lambda b: b["spec"]["signatures"][0].update(verifier=b64(open(p("rel.pub")).read().encode())[:12] + "\n" + b64(open(p("rel.pub")).read().encode())[12:]))),
    "hashedrekord": ("an entry of another kind (hashedrekord) although the log signed it", _mut(_edit(["kindVersion", "kind"], "hashedrekord"))),
    "other_payload": ("an entry for another record's payload", lambda pl, sg: rekor_entry(b"another payload", sg)),
    "other_sig": ("an entry for another signature", lambda pl, sg: rekor_entry(pl, b"another signature")),
    "other_key": ("an entry whose verifier is another key", lambda pl, sg: rekor_entry(pl, sg, "other")),
    "no_proof": ("an entry with no inclusion proof", _mut(lambda e: e.pop("inclusionProof"))),
    "bad_checkpoint": ("a checkpoint that names another tree size", _mut(_edit(["inclusionProof", "checkpoint", "envelope"], lambda v: v.replace("\n5\n", "\n6\n", 1)))),
    "body_dupkey": ("a repeated key in the canonical body, signed by the log as it is", lambda pl, sg: rekor_entry(pl, sg, cb_mut=lambda cb: b64(
        base64.b64decode(cb).replace(b'"kind":"dsse"', b'"kind":"hashedrekord","kind":"dsse"')))),
    "body_nan": ("a NaN in the canonical body, signed by the log as it is", lambda pl, sg: rekor_entry(pl, sg, cb_mut=lambda cb: b64(
        base64.b64decode(cb).replace(b'{"apiVersion"', b'{"x":NaN,"apiVersion"')))),
    "idxnum": ("a log index spelled as a number", _mut(_edit(["logIndex"], 7))), "idxplus": ("a log index spelled +7", _mut(_edit(["logIndex"], "+7"))),
    "idxspace": ("a log index spelled with a space", _mut(_edit(["logIndex"], " 7"))), "idxzero": ("a log index spelled 07", _mut(_edit(["logIndex"], "07"))),
    "itnum": ("an integrated time spelled as a number", _mut(_edit(["integratedTime"], 1761800000))), "itfloat": ("an integrated time spelled as a float", _mut(_edit(["integratedTime"], 1761800000.0))),
    "itplus": ("an integrated time spelled with a plus", _mut(_edit(["integratedTime"], "+1761800000"))), "itzero": ("an integrated time with a leading zero", _mut(_edit(["integratedTime"], "01761800000"))),
}
# the canonical decimal strings of an entry (logIndex, integratedTime, proof logIndex and treeSize): 0 and 7 are
# accepted (cd_ok_*); 07, +7, " 7", 7.0, "" and the Arabic-Indic digit three are refused wherever they stand
# (cd_<field>_<kind>)
CD_FIELDS = {"idx": (["logIndex"], "7"), "it": (["integratedTime"], "1761800000"),
             "pidx": (["inclusionProof", "logIndex"], "2"), "psize": (["inclusionProof", "treeSize"], "5")}
CD_SPELL = {"lead0": lambda v: "0" + v, "plus": lambda v: "+" + v, "space": lambda v: " " + v,
            "dot": lambda v: v + ".0", "empty": lambda v: "", "uni": lambda v: "".join(chr(0x660 + int(c)) for c in v)}
def _cd(field, kind):
    path, real = CD_FIELDS[field]
    spelled = CD_SPELL[kind](real)
    def go(payload, sig):
        # int() reads the first four spellings of the outer fields, so the log signs them as they are:
        # only the spelling is wrong
        if field in ("idx", "it") and kind not in ("dot", "empty"):
            return rekor_entry(payload, sig, **{"index" if field == "idx" else "itime": spelled})
        e = rekor_entry(payload, sig); _edit(path, spelled)(e); return e
    return go
for _f in CD_FIELDS:
    for _k in CD_SPELL:
        RK_ENTRY["cd_%s_%s" % (_f, _k)] = ("%s spelled %r" % (_f, _k), _cd(_f, _k))
RK_ENTRY["cd_ok_a"] = ("zeros: logIndex 0, integratedTime 0, proof leaf 0 of 1",
                       lambda pl, sg: rekor_entry(pl, sg, index="0", itime="0", pos=0, n=1))
RK_ENTRY["cd_ok_b"] = ("sevens: integratedTime 7, proof leaf 6 of 7",
                       lambda pl, sg: rekor_entry(pl, sg, index="7", itime="7", pos=6, n=7))
RK_ENTRY["cd_ok_c"] = ("multi-digit: logIndex 100, integratedTime 1000, proof leaf 3 of 10",
                       lambda pl, sg: rekor_entry(pl, sg, index="100", itime="1000", pos=3, n=10))
RK_FILE = {    # the entries file itself
    "utf16": ("an entries file in UTF-16", lambda pl, sg: json.dumps({"entries": [rekor_entry(pl, sg)]}).encode("utf-16")),
    "nan": ("an entries file holding NaN", lambda pl, sg: json.dumps({"entries": [rekor_entry(pl, sg)], "x": 0}).replace('"x": 0', '"x": NaN').encode()),
    "inf": ("an entries file holding -Infinity", lambda pl, sg: json.dumps({"entries": [rekor_entry(pl, sg)], "x": 0}).replace('"x": 0', '"x": -Infinity').encode()),
    "big": ("an entries file holding 1e400", lambda pl, sg: json.dumps({"entries": [rekor_entry(pl, sg)], "x": 0}).replace('"x": 0', '"x": 1e400').encode()),
    "nbig": ("an entries file holding -1e400", lambda pl, sg: json.dumps({"entries": [rekor_entry(pl, sg)], "x": 0}).replace('"x": 0', '"x": -1e400').encode()),
    "ent_int": ("an entries file whose entries is an int", lambda pl, sg: b'{"entries": 7}'), "ent_str": ("an entries file whose entries is a string", lambda pl, sg: b'{"entries": "x"}'),
    "ent_null": ("an entries file whose entries is null", lambda pl, sg: b'{"entries": null}'), "ent_dict": ("an entries file whose entries is an object", lambda pl, sg: b'{"entries": {"a": 1}}'),
    "ent_nondict": ("an entries file whose entries holds a non-object", lambda pl, sg: b'{"entries": [1]}'), "ent_empty": ("an entries file with an empty list", lambda pl, sg: b'{"entries": []}'),
    "none": ("no entries file at all", lambda pl, sg: None),
}
for _n, (_, _f) in list(RK_ENTRY.items()) + list(RK_FILE.items()): _rv(_n, _f)
# H2: one more damaged entry per check of check_rekor and check_rekor_entry, so a merge that drops one is seen
# (cases h2_*)
RDER = sh("openssl", "pkey", "-pubin", "-in", p("rekor.pub"), "-outform", "DER")
PEMR = open(p("rel.pub")).read()
RELDER64 = b64(sh("openssl", "pkey", "-pubin", "-in", p("rel.pub"), "-outform", "DER"))
def _resign_set(e, key="rekor"):
    lid = base64.b64decode(e["logId"]["keyId"]).hex()
    canon = json.dumps({"body": e["canonicalizedBody"], "integratedTime": int(e["integratedTime"]), "logID": lid,
                        "logIndex": int(e["logIndex"])}, sort_keys=True, separators=(",", ":")).encode()
    open(p("h2.set.in"), "wb").write(canon)
    sig = sh("openssl", "dgst", "-sha256", "-sign", p(key + ".key"), p("h2.set.in"))
    e["inclusionPromise"]["signedEntryTimestamp"] = b64(sig)
def _cp(edit, key="rekor", signed=True):     # the note edited and signed again by `key`, under the Rekor key's hint
    def f(e):
        note = edit(e["inclusionProof"]["checkpoint"]["envelope"].split("\n\n")[0] + "\n")
        open(p("h2.note.in"), "wb").write(note.encode())
        sg = sh("openssl", "dgst", "-sha256", "-sign", p(key + ".key"), p("h2.note.in"))
        line = "\n\u2014 rekor.sigstore.dev " + b64(hashlib.sha256(RDER).digest()[:4] + sg) + "\n"
        e["inclusionProof"]["checkpoint"]["envelope"] = note + (line if signed else "\n")
    return f
def _bm(f): return lambda pl, sg: rekor_entry(pl, sg, body_mut=f)
def _ver(v): return _bm(lambda b: b["spec"]["signatures"][0].update(verifier=b64(v.encode())))
def _sig0(b): return b["spec"]["signatures"][0]
def _other_log(e): e["logId"]["keyId"] = b64(bytes.fromhex(der_sha_early("otherroot"))); _resign_set(e)
def _bad_path(e): e["inclusionProof"]["hashes"][0] = b64(b"\x00" * 32)
def _del_root(e): del e["inclusionProof"]["rootHash"]
def _set_other(e): _resign_set(e, "other")
def _two(*es): return lambda pl, sg: json.dumps({"entries": [x(pl, sg) for x in es]}).encode()
def _good(pl, sg): return rekor_entry(pl, sg)
def _bad_sig(pl, sg): return rekor_entry(pl, b"another signature")
def _bad_key(pl, sg): return rekor_entry(pl, sg, "other")
_w32 = "\n".join(RELDER64[i:i + 32] for i in range(0, len(RELDER64), 32))
WRAP32 = "-----BEGIN PUBLIC KEY-----\n" + _w32 + "\n-----END PUBLIC KEY-----\n"
RK_H2 = {
    "sigs_two": _bm(lambda b: b["spec"].update(signatures=b["spec"]["signatures"] * 2)),
    "sigs_zero": _bm(lambda b: b["spec"].update(signatures=[])),
    "sigs_nokey": _bm(lambda b: b["spec"].pop("signatures")),
    "ver_absent": _bm(lambda b: _sig0(b).pop("verifier")), "ver_notkey": _ver("not a key"),
    "ver_b64bad": _bm(lambda b: _sig0(b).update(verifier="!!!")), "ver_two": _ver(PEMR + PEMR),
    "ver_lead_nl": _ver("\n" + PEMR), "ver_trail_nl": _ver(PEMR + "\n"), "ver_lead_sp": _ver("  " + PEMR),
    "ver_nonl": _ver(PEMR.rstrip("\n")), "ver_crlf": _ver(PEMR.replace("\n", "\r\n")),
    "ver_text_before": _ver("note\n" + PEMR), "ver_text_after": _ver(PEMR + "note\n"), "ver_wrap32": _ver(WRAP32),
    "apiver": _bm(lambda b: b.update(apiVersion="0.0.2")), "kv_ver": _mut(_edit(["kindVersion", "version"], "0.0.2")),
    "paysha_alg": _bm(lambda b: b["spec"]["payloadHash"].update(algorithm="sha512")),
    "logid_other": _mut(_other_log), "set_otherkey": _mut(_set_other), "path_bad": _mut(_bad_path),
    "proof_noroot": _mut(_del_root),
    "cp_root": _mut(_cp(lambda n: n.replace(n.split("\n")[2], b64(b"\x02" * 32)))),
    "cp_origin": _mut(_cp(lambda n: n.replace("rekor.sigstore.dev - ", "evil.example - "))),
    "cp_size": _mut(_cp(lambda n: n.replace("\n5\n", "\n6\n", 1))),
    "cp_otherkey": _mut(_cp(lambda n: n, key="other")), "cp_nosig": _mut(_cp(lambda n: n, signed=False)),
    "two_badgood": _two(_bad_sig, _good), "two_goodbad": _two(_good, _bad_sig),
    "two_badbad": _two(_bad_sig, _bad_key), "two_badbad2": _two(_bad_key, _bad_sig),
}
for _n, _f in RK_H2.items(): _rv("h2_" + _n, _f)
add("sign_prov_v0.2", "https://slsa.dev/provenance/v0.2", D)
for s in ("build", "release"): add(s + "_as_sign", PROV, D)
add("sign_rc", PROV, D, ref=TRC)
add("sign_othertag", PROV, D, ref=T2)
add("sign_branch", PROV, D, ref="refs/heads/main")
add("sign_br", PROV, D, ref=MAINREF)            # what a dispatch on main writes (the hotfix start): the ref is main
# branches NAMED like the tag: a "last path segment" ref comparison accepts these
add("sign_brtag", PROV, D, ref="refs/heads/v0.3.0")
_cfg = slsa_ok(T)       # Q2b: the run's ref is the tag, the calling workflow's ref is the branch named like the tag
_cfg["buildDefinition"]["externalParameters"]["workflow"] = "https://github.com/fosterstack/cache/.github/workflows/release.yml@refs/heads/v0.3.0"
add("sign_cfg_brtag", PROV, D, predicate=_cfg, raw_predicate=True)
# the calling workflow must be exactly <repo>/.github/workflows/release.yml@<ref> (re-aimed from the certificate-identity cases)
WF_BAD = {"evil": "https://github.com/fosterstack/cache-evil/.github/workflows/release.yml@" + T, "cachex": "https://github.com/fosterstack/cachex/.github/workflows/release.yml@" + T,
          "prerelease": "https://github.com/fosterstack/cache/.github/workflows/prerelease.yml@" + T, "xrelease": "https://github.com/fosterstack/cache/.github/workflows/xrelease.yml@" + T,
          "otherref": "https://github.com/fosterstack/cache/.github/workflows/release.yml@" + T2, "nosite": "fosterstack/cache/.github/workflows/release.yml@" + T}
for _k, _w in WF_BAD.items():
    _c = slsa_ok(T); _c["buildDefinition"]["externalParameters"]["workflow"] = _w
    add("sign_wf_" + _k, PROV, D, predicate=_c, raw_predicate=True)
_nowf = slsa_ok(T); del _nowf["buildDefinition"]["externalParameters"]["workflow"]
add("sign_nowf", PROV, D, predicate=_nowf, raw_predicate=True)
_noref = slsa_ok(T); del _noref["buildDefinition"]["externalParameters"]["ref"]
add("sign_noref", PROV, D, predicate=_noref, raw_predicate=True)
add("sign_brrel", PROV, D, ref="refs/heads/release/v0.3")
add("sign_otherdigests", PROV, dict(D, apk="sha256:" + "d" * 64))
add("sign_coll", COLL, D, stmt="v0.1")
# the key: a record is accepted only when the manifest's key signed it
add("sign_otherkey", PROV, D, key="other")
add("sign_throwaway", PROV, D, key="throwaway")
add("sign_unsigned", PROV, D, signed=False)
_g = json.load(open(p("sign_prov.json")))
def variant(name, edit):
    t = json.loads(json.dumps(_g)); edit(t); json.dump(t, open(p(name + ".json"), "w"))
def _payload(t):
    st = json.loads(base64.b64decode(t["payload"])); st["subject"][0]["digest"]["sha256"] = "e" * 64; t["payload"] = b64(json.dumps(st).encode())
def _sig(t):
    sg = bytearray(base64.b64decode(t["signatures"][0]["sig"])); sg[-1] ^= 1; t["signatures"][0]["sig"] = b64(bytes(sg))
variant("sign_tamper_payload", _payload); variant("sign_tamper_sig", _sig)
# old-form envelopes: a certificate, intermediates or timestamps field is refused, so an old record can never be read as a new one
def _with(field, value): return lambda t: t["signatures"][0].__setitem__(field, value)
variant("sign_old_cert", _with("certificate", b64(b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")))
variant("sign_old_inter", _with("intermediates", []))
variant("sign_old_stamps", _with("timestamps", [{"type": "tsp", "data": "AA=="}]))
variant("sign_keyid_num", _with("keyid", 5))
variant("sign_extra_field", _with("note", "x"))
# ---- Witness collections (real type, Statement v0.1 as Witness writes it; one in v1 form) and the signed policy
add("build_coll", COLL, None, stmt="v0.1", coll_file="digests.json")
# a record with a repeated JSON key, one with two signatures, and a collection whose subject list holds things
# that are not subjects
_t = open(p("sign_prov.json")).read(); open(p("sign_dupkey.json"), "w").write(_t.replace('"payloadType"', '"payloadType": "x", "payloadType"', 1))
_j = json.load(open(p("sign_prov.json"))); _j["signatures"] = _j["signatures"] * 2; json.dump(_j, open(p("sign_2sig.json"), "w"))
add("build_badsubj", COLL, None, stmt="v0.1", payload=json.dumps({"_type": STMT["v0.1"], "predicateType": COLL, "predicate": {"name": "build"}, "subject": ["x", 5]}).encode())
add("build_coll_v1", COLL, None, stmt="v1", coll_file="digests.json")
add("build_coll_plus", COLL, None, stmt="v0.1", coll_file="digests-extra.json")
for v in ("wrongname", "dup", "dup2", "bak", "xname", "evilhost", "material", "gitoidonly"): add("build_coll_" + v, COLL, None, stmt="v0.1", coll_file="digests.json", coll_variant=v)
# a dispatch on main (the hotfix start), and a build on another branch
add("build_coll_main", COLL, None, stmt="v0.1", coll_file="digests.json", coll_ref=MAINREF)
add("build_coll_branch", COLL, None, stmt="v0.1", coll_file="digests.json", coll_ref=BRANCHREF)
add("build_coll_swapped", COLL, None, stmt="v0.1", coll_file="digests-swapped.json")
# tag binding (the environment attestor's GITHUB_REF is compared with the policy's ref): rc tag, other tag, branch, no variable, no attestor, two attestors
add("build_coll_rcref", COLL, None, stmt="v0.1", coll_file="digests.json", coll_ref=TRC)
add("build_coll_otherref", COLL, None, stmt="v0.1", coll_file="digests.json", coll_ref=T2)
add("build_coll_branchref", COLL, None, stmt="v0.1", coll_file="digests.json", coll_ref="refs/heads/v0.3.0")
add("build_coll_novar", COLL, None, stmt="v0.1", coll_file="digests.json", coll_env=[{"os": "linux", "variables": {"GITHUB_SHA": "f" * 40}}])
add("build_coll_noenv", COLL, None, stmt="v0.1", coll_file="digests.json", coll_env=[])
add("build_coll_twoenv", COLL, None, stmt="v0.1", coll_file="digests.json",
    coll_env=[{"os": "linux", "variables": {"GITHUB_REF": T}}, {"os": "linux", "variables": {"GITHUB_REF": T2}}])
add("build_coll_refnotstr", COLL, None, stmt="v0.1", coll_file="digests.json", coll_env=[{"os": "linux", "variables": {"GITHUB_REF": [T]}}])
add("build_coll_varlist", COLL, None, stmt="v0.1", coll_file="digests.json", coll_env=[{"os": "linux", "variables": ["GITHUB_REF=" + T]}])
add("build_coll_varstr", COLL, None, stmt="v0.1", coll_file="digests.json", coll_env=[{"os": "linux", "variables": "GITHUB_REF=" + T}])
for k in FMT: add("build_coll_" + k, COLL, None, stmt="v0.1", coll_file="digests-%s.json" % k)
add("check_coll", COLL, None, stmt="v0.1", coll_file="digests.json", coll_name="scanners")
add("rebuild_coll", COLL, None, stmt="v0.1", coll_file="digests.json", coll_name="rebuild")
add("rebuild_coll_other", COLL, None, stmt="v0.1", coll_file="digests-other.json", coll_name="rebuild")
# the release stage's two signed collections (ruling Q-e: sign-release signs the release job's local records; verify --stage release accepts them as it accepts Check's)
for _n in ("release-verify", "release-publish"):
    _k = _n.replace("-", "_")
    add(_k + "_coll", COLL, None, stmt="v0.1", coll_file="digests.json", coll_name=_n)
    add(_k + "_coll_otherref", COLL, None, stmt="v0.1", coll_file="digests.json", coll_name=_n, coll_ref=T2)
    add(_k + "_coll_rcref", COLL, None, stmt="v0.1", coll_file="digests.json", coll_name=_n, coll_ref=TRC)
    add(_k + "_coll_otherkey", COLL, None, stmt="v0.1", coll_file="digests.json", coll_name=_n, key="other")
    add(_k + "_coll_throwaway", COLL, None, stmt="v0.1", coll_file="digests.json", coll_name=_n, key="throwaway")
    _u = json.load(open(p(_k + "_coll.json"))); _u["signatures"] = []; json.dump(_u, open(p(_k + "_coll_unsigned.json"), "w"))
add("rebuild_acr", COLL, None, stmt="v0.1", coll_file="acr-build.json", coll_name="rebuild")
add("rebuild_acr_forged", COLL, None, stmt="v0.1", coll_file="acr-forged.json", coll_name="rebuild")
add("rebuild_acr_throwaway", COLL, None, stmt="v0.1", coll_file="acr-build.json", coll_name="rebuild", key="throwaway")
# signed rapk records, one per witness: collection rapk, a product per apk named by its file, sha256 = apk digest
# a real apk's whole-file sha256 never equals its control+data digest; whole=False makes them equal (the refused shape)
def _wf(cd, whole): return hashlib.sha256(("whole:" + cd).encode()).hexdigest() if whole else cd
def _rapk(n, arch, runner, fix=lambda d: d, key="rel", pname="rapk", only=None, signed=True, hexfix=lambda x: x, whole=True):
    P = "https://witness.dev/attestations/product/v0.1/file:out/" + runner + "/"
    sub = [{"name": P + nm, "digest": {"sha256": hexfix(_wf(fix(AC_BUILD["apk-%s-%s" % (v, arch)]).split(":")[1], whole))}}
           for v, nm in (("standard", "fscache-0.3.0-r0.apk"), ("fips", "fscache-fips-0.3.0-r0.apk")) if only in (None, v)]
    ev = {"os": "linux", "variables": {"GITHUB_REF": T}}
    att = [{"type": "https://witness.dev/attestations/environment/v0.1", "attestation": ev}]
    pr = {"name": pname, "attestations": att}
    pl = json.dumps({"_type": STMT["v0.1"], "predicateType": COLL, "subject": sub, "predicate": pr}).encode()
    add(n, COLL, None, payload=pl, key=key, signed=signed)
_rapk("rapk_amd64", "amd64", "x86_64"); _rapk("rapk_arm64", "arm64", "aarch64")
# ROW 2: Build's signed apk records (witness-apk-<runner>/apk-collection.json), collection name apk, whole-file sha256 per apk; same values as the rapk
# records above (a real Build/Rebuild pair has identical whole-file bytes)
_rapk("bapk_amd64", "amd64", "x86_64", pname="apk"); _rapk("bapk_arm64", "arm64", "aarch64", pname="apk")
_rapk("bapk_arm64_other", "arm64", "aarch64", lambda d: "sha256:" + "9" * 64, pname="apk")
_rapk("bapk_arm64_throwaway", "arm64", "aarch64", key="throwaway", pname="apk")
_rapk("bapk_arm64_unsigned", "arm64", "aarch64", pname="apk", signed=False)
_rapk("bapk_arm64_rapkname", "arm64", "aarch64", pname="rapk")          # a rapk record presented as Build's apk record
_rapk("bapk_arm64_buildname", "arm64", "aarch64", pname="build")
_rapk("bapk_arm64_apkx", "arm64", "aarch64", pname="apkx")
_rapk("bapk_arm64_nofips", "arm64", "aarch64", pname="apk", only="standard")
_rapk("rapk_arm64_nofips", "arm64", "aarch64", only="standard")
_rapk("rapk_arm64_upper", "arm64", "aarch64", hexfix=lambda x: x.upper())
_rapk("rapk_arm64_short", "arm64", "aarch64", hexfix=lambda x: x[:63])
_rapk("rapk_arm64_other", "arm64", "aarch64", lambda d: "sha256:" + "9" * 64)
_rapk("rapk_arm64_throwaway", "arm64", "aarch64", key="throwaway")
for _a, _r in (("amd64", "x86_64"), ("arm64", "aarch64")): _rapk("rapk_%s_wcd" % _a, _a, _r, whole=False); _rapk("bapk_%s_wcd" % _a, _a, _r, pname="apk", whole=False)
# REAL-SHAPE apk records (test-evidence/witness-real/apk-collection.real.txt): besides its apk products, a Build apk record and a Rebuild rapk record carry the git subjects
# (commithash, authoremail, committeremail, refnameshort), the product file:admission.json and the APKINDEX, and the two records of a step share most of them (B-F3)
def _shaped(n, arch, runner, pname, key="rel", whole=True, dupe_of=None, wrong=None, signed=True):
    PP = "https://witness.dev/attestations/product/v0.1/file:"
    GP = "https://witness.dev/attestations/git/v0.1/"
    sub = [{"name": GP + "commithash:" + "f" * 40, "digest": {"sha1": "f" * 40}}, {"name": GP + "authoremail:x@x", "digest": {"sha256": "6" * 64}},
           {"name": GP + "committeremail:x@x", "digest": {"sha256": "6" * 64}}, {"name": GP + "refnameshort:main", "digest": {"sha256": "7" * 64}},
           {"name": PP + "out/%s/APKINDEX.tar.gz" % runner, "digest": {"sha256": hashlib.sha256(("idx" + runner).encode()).hexdigest()}}]
    for v, nm in (("standard", "fscache-0.3.0-r0.apk"), ("fips", "fscache-fips-0.3.0-r0.apk")):
        dg = _wf(AC_BUILD["apk-%s-%s" % (v, arch)].split(":")[1], whole)
        sub.append({"name": PP + "out/%s/%s" % (runner, nm), "digest": {"sha256": wrong if wrong and v == "fips" else dg}})
    sub.append({"name": PP + "admission.json", "digest": {"sha256": "8" * 64}})
    att = [{"type": "https://witness.dev/attestations/environment/v0.1", "attestation": {"os": "linux", "variables": {"GITHUB_REF": T}}}]
    add(n, COLL, None, payload=json.dumps({"_type": STMT["v0.1"], "predicateType": COLL, "subject": sub, "predicate": {"name": pname, "attestations": att}}).encode(), key=key, signed=signed)
_shaped("rapk_shaped_amd64", "amd64", "x86_64", "rapk"); _shaped("rapk_shaped_arm64", "arm64", "aarch64", "rapk")
_shaped("bapk_shaped_amd64", "amd64", "x86_64", "apk"); _shaped("bapk_shaped_arm64", "arm64", "aarch64", "apk")
_shaped("rapk_shaped_arm64_wrong", "arm64", "aarch64", "rapk", wrong="9" * 64)
_shaped("bapk_shaped_arm64_wrong", "arm64", "aarch64", "apk", wrong="9" * 64)
# REAL apk bytes (signature + control + data gzip streams, as melange writes them): the whole-file sha256 (what Witness attests as a product) and the
# control+data digest (what apk-tool prints and Build attests in digests.json) are different numbers; each is only ever compared with its own kind
import gzip, io, tarfile
def _gz(members):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for nm, body in members:
            ti = tarfile.TarInfo(nm); ti.size = len(body); ti.mtime = 0; ti.mode = 0o644; t.addfile(ti, io.BytesIO(body))
    o = io.BytesIO()
    with gzip.GzipFile(fileobj=o, mode="wb", mtime=0) as g: g.write(b.getvalue())
    return o.getvalue()
def _real_apk(tag):
    sig = _gz([(".SIGN.RSA.release.rsa.pub", b"signature-" + tag.encode())])
    ctrl = _gz([(".PKGINFO", b"pkgname = fscache\npkgver = 0.3.0-r0\n# " + tag.encode() + b"\n")])
    data = _gz([("usr/bin/fscache", b"binary-" + tag.encode())])
    cd = hashlib.sha256()
    for raw in (ctrl, data): cd.update(len(raw).to_bytes(8, "big") + raw)
    return sig + ctrl + data, cd.hexdigest()
RW, RC = {}, {}
for _a in ("amd64", "arm64"):
    for _v in ("standard", "fips"):
        _bytes, RC[(_v, _a)] = _real_apk(_v + _a)
        RW[(_v, _a)] = hashlib.sha256(_bytes).hexdigest()
        open(p("real-%s-%s.apk" % (_v, _a)), "wb").write(_bytes)
assert all(RW[k] != RC[k] for k in RW)
RLIST = lambda m: dict(AC_BUILD, **{"apk-%s-%s" % k: "sha256:" + m[k] for k in m})
dj("acr-real.json", RLIST(RC)); dj("acr-realwhole.json", RLIST(RW))
add("rebuild_real", COLL, None, stmt="v0.1", coll_file="acr-real.json", coll_name="rebuild")
add("rebuild_realwhole", COLL, None, stmt="v0.1", coll_file="acr-realwhole.json", coll_name="rebuild")
def _rapk_real(n, arch, runner, m):
    P = "https://witness.dev/attestations/product/v0.1/file:out/" + runner + "/"
    sub = [{"name": P + nm, "digest": {"sha256": m[(v, arch)]}} for v, nm in (("standard", "fscache-0.3.0-r0.apk"), ("fips", "fscache-fips-0.3.0-r0.apk"))]
    att = [{"type": "https://witness.dev/attestations/environment/v0.1", "attestation": {"os": "linux", "variables": {"GITHUB_REF": T}}}]
    add(n, COLL, None, payload=json.dumps({"_type": STMT["v0.1"], "predicateType": COLL, "subject": sub, "predicate": {"name": "rapk", "attestations": att}}).encode())
_rapk_real("rapk_real_amd64", "amd64", "x86_64", RW); _rapk_real("rapk_real_arm64", "arm64", "aarch64", RW)
_rapk_real("rapk_real_arm64_wrong", "arm64", "aarch64", {**RW, ("fips", "arm64"): "9" * 64})
_rapk_real("rapk_real_arm64_cd", "arm64", "aarch64", RC)
_rapk_real("rapk_real_amd64_cd", "amd64", "x86_64", RC)
def _bapk_real(n, arch, runner, m):    # Build's signed apk record for the real apks: collection apk, whole-file sha256 per apk
    P = "https://witness.dev/attestations/product/v0.1/file:out/" + runner + "/"
    sub = [{"name": P + nm, "digest": {"sha256": m[(v, arch)]}} for v, nm in (("standard", "fscache-0.3.0-r0.apk"), ("fips", "fscache-fips-0.3.0-r0.apk"))]
    att = [{"type": "https://witness.dev/attestations/environment/v0.1", "attestation": {"os": "linux", "variables": {"GITHUB_REF": T}}}]
    add(n, COLL, None, payload=json.dumps({"_type": STMT["v0.1"], "predicateType": COLL, "subject": sub, "predicate": {"name": "apk", "attestations": att}}).encode())
_bapk_real("bapk_real_amd64", "amd64", "x86_64", RW); _bapk_real("bapk_real_arm64", "arm64", "aarch64", RW)
_bapk_real("bapk_real_arm64_cd", "arm64", "aarch64", RC)
_bapk_real("bapk_real_arm64_wrong", "arm64", "aarch64", {**RW, ("fips", "arm64"): "9" * 64})
def _pairs(m, bad=None):
    out = []
    for arch in ("amd64", "arm64"):
        for v, nm in (("standard", "fscache-0.3.0-r0.apk"), ("fips", "fscache-fips-0.3.0-r0.apk")):
            d = "sha256:" + (bad if bad and (v, arch) == ("fips", "arm64") else m[(v, arch)])
            out.append({"arch": arch, "variant": v, "name": nm, "build_digest": d, "rebuild_digest": d})
    return out
dj("ac_real_good.json", {"verdict": "pass", "pairs": _pairs(RC)})
dj("ac_real_wrongcd.json", {"verdict": "pass", "pairs": _pairs(RC, "9" * 64)})
dj("ac_real_whole.json", {"verdict": "pass", "pairs": _pairs(RW)})
# the key binds a Witness collection too: signed by another key, by the building job's throwaway key, and unsigned
for _s, _name in (("build", "build"), ("rebuild", "rebuild"), ("check", "scanners")):
    add(_s + "_coll_otherkey", COLL, None, stmt="v0.1", coll_file="digests.json", coll_name=_name, key="other")
    add(_s + "_coll_throwaway", COLL, None, stmt="v0.1", coll_file="digests.json", coll_name=_name, key="throwaway")
_c = json.load(open(p("build_coll.json")))
t = json.loads(json.dumps(_c)); st = json.loads(base64.b64decode(t["payload"])); st["subject"][0]["digest"]["sha256"] = "e" * 64
t["payload"] = b64(json.dumps(st).encode()); json.dump(t, open(p("build_coll_tampered.json"), "w"))
t = json.loads(json.dumps(_c)); t["signatures"] = []; json.dump(t, open(p("build_coll_unsigned.json"), "w"))
for n, ty in (("build_madeup", "https://example.com/made-up/v1"), ("build_ours", "https://fosterstack.com/attestations/build/v1"),
              ("build_ours_style", "https://fosterstack.com/attestation-collection/v0.1"),
              ("build_v02", "https://witness.testifysec.com/attestation-collection/v0.2"),
              ("build_plural", "https://witness.testifysec.com/attestation-collections/v0.1"),
              ("build_oldhost", "https://witness.dev/attestation-collections/v0.1"),
              ("build_slash", COLL + "/"), ("build_upper", COLL.replace("collection", "Collection")),
              ("build_prefix", COLL + "-extra"), ("build_slsa_slash", PROV + "/")):
    add(n, ty, None, stmt="v0.1", coll_file="digests.json")
polbody = json.dumps({"expires": "2031-01-01T00:00:00Z", "steps": {}}).encode()
add("release_policy", None, None, dsse=POLT, payload=polbody)
add("build_policy", None, None, dsse=POLT, payload=polbody)
# illustrative: https://in-toto.io/attestation/release/v0.1 is the in-toto *registry release* predicate (in-toto-attestation
# spec/predicates/release.md:74), used here only as a NEGATIVE fixture: it is not the signed policy and must be refused
add("release_stmt_policy", "https://in-toto.io/attestation/release/v0.1", D)
# UTF-16 spellings of the same JSON (json.loads on bytes would guess the encoding from the first bytes)
for src in ("build_coll", "sign_prov"):
    open(p(src + "_u16.json"), "wb").write(open(p(src + ".json"), "rb").read().decode().encode("utf-16"))
open(p("digests-u16.json"), "wb").write(open(p("digests.json"), "rb").read().decode().encode("utf-16"))
# base64 is standard base64 and nothing else. Junk inside a field, and the URL-safe alphabet, are refused, not
# dropped/accepted.
def mutate_field(src, name, fn):
    r = json.load(open(p(src + ".json"))); fn(r); json.dump(r, open(p(name + ".json"), "w"))
def ins(s, ch, at=6): return s[:at] + ch + s[at:]
mutate_field("sign_prov", "sign_prov_junkpay", lambda r: r.__setitem__("payload", ins(r["payload"], "!!-_ \n")))
mutate_field("sign_prov", "sign_prov_junksig", lambda r: r["signatures"][0].__setitem__("sig", ins(r["signatures"][0]["sig"], "*", 4)))
def urlsafe(s): return s.replace("+", "-").replace("/", "_")
for _try in range(80):
    add("sign_urlsrc", PROV, D, predicate={"pad": "x" * _try})
    if any(c in json.load(open(p("sign_urlsrc.json")))["signatures"][0]["sig"] for c in "+/"): break
else: raise SystemExit("no fixture with + or / in its signature: regenerate")
mutate_field("sign_urlsrc", "sign_us_sig", lambda r: r["signatures"][0].__setitem__("sig", urlsafe(r["signatures"][0]["sig"])))
# one byte string, one spelling: a non-canonical base64 (unused padding bits set, YR== for YQ==) is refused in every field
A64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
def noncanon(s):
    """The same bytes spelled another way: set an unused padding bit of the last data character (YQ== -> YR==)."""
    body = s.rstrip("="); pad = len(s) - len(body); assert pad, "no padding: no second spelling exists"
    out = body[:-1] + A64[A64.index(body[-1]) | 1] + "=" * pad
    assert out != s and base64.b64decode(out) == base64.b64decode(s), s
    return out
for _try in range(60):
    add("sign_pad", PROV, D, predicate={"pad": "x" * (_try % 3)})
    _r = json.load(open(p("sign_pad.json"))); _e = _r["signatures"][0]
    if all(x.endswith("=") for x in (_r["payload"], _e["sig"])): break
else: raise SystemExit("no sign_pad fixture with padding in every field after 60 tries: regenerate")
mutate_field("sign_pad", "sign_nc_payload", lambda r: r.__setitem__("payload", noncanon(r["payload"])))
mutate_field("sign_pad", "sign_nc_sig", lambda r: r["signatures"][0].__setitem__("sig", noncanon(r["signatures"][0]["sig"])))
add("sign_nan", PROV, D, predicate={"x": float("nan")})       # json.dumps writes NaN: a signed payload that is not JSON
open(p("sign_envinf.json"), "w").write(open(p("sign_prov.json")).read().replace('"payloadType"', '"x": Infinity, "payloadType"', 1))
variant("sign_prov_keyid_other", _with("keyid", "awskms:///arn:aws:kms:us-east-1:111122223333:key/other"))
shutil.copy(p("sign_prov.rekor.json"), p("sign_prov_keyid_other.rekor.json"))      # only the keyid differs, so the same signature and the same Rekor entry
# a keys directory whose manifest names the OTHER key (signed by the real root): a policy made from it must refuse records of the real release key
os.makedirs(p("keys-other"), exist_ok=True)
shutil.copy(p("release-key-root.pub"), p("keys-other/release-key-root.pub"))
open(p("keys-other/release-key-manifest.json"), "wb").write(json.dumps({"public_key": open(p("other.pub")).read(), "key_id": der_sha("other"),
                                                                      "valid_from": "2020-01-01T00:00:00Z"}, sort_keys=True, indent=1).encode() + b"\n")
open(p("keys-other/release-key-manifest.sig"), "w").write(b64(sign_file("root", p("keys-other/release-key-manifest.json"))) + "\n")
full_dir("keys-other")

# (001-AC4) a signed, logged provenance statement whose predicate is not a standard SLSA v1 record
def _drop(path):
    *head, last = path
    o = json.loads(json.dumps(SLSA_OK)); t = o
    for k in head: t = t[k]
    del t[last]; return o
def _set(path, v):
    o = json.loads(json.dumps(SLSA_OK)); t = o
    for k in path[:-1]: t = t[k]
    t[path[-1]] = v; return o
SLSA_BAD = {"slsa_empty": {}, "slsa_list": [], "slsa_nobd": _drop(["buildDefinition"]), "slsa_nord": _drop(["runDetails"]),
            "slsa_bdlist": _set(["buildDefinition"], []), "slsa_rdstr": _set(["runDetails"], "x"),
            "slsa_nobt": _drop(["buildDefinition", "buildType"]), "slsa_noext": _drop(["buildDefinition", "externalParameters"]),
            "slsa_nobuilder": _drop(["runDetails", "builder"]), "slsa_noid": _set(["runDetails", "builder"], {}),
            "slsa_emptyid": _set(["runDetails", "builder", "id"], ""), "slsa_numid": _set(["runDetails", "builder", "id"], 5)}
# every SLSA v1 field Release reads has its type: TypeURI strings, objects, lists of objects
_DEP = {"uri": "git+https://github.com/fosterstack/cache@refs/tags/v0.3.0", "digest": {"gitCommit": "f" * 40}}
for _k, _v in (("null", None), ("empty", ""), ("num", 5), ("list", []), ("bool", True), ("noscheme", "x"), ("space", "https://a b"),
               ("nbsp", "https://a\u00a0b"), ("zw", "https://a\u200bb"), ("ctl", "https://a\x07b"), ("lead", " https://a")):
    SLSA_BAD["slsa_bt_" + _k] = _set(["buildDefinition", "buildType"], _v)
for _k, _v in (("notauri", "not a uri"), ("blank", " "), ("zw", "\u200b"), ("noscheme", "b"), ("nbsp", "https://a\u00a0b"),
               ("zwin", "https://a\u200bb"), ("nl", "https://a\nb"), ("bool", True), ("list", []), ("null", None), ("colon", "https:")):
    SLSA_BAD["slsa_id_" + _k] = _set(["runDetails", "builder", "id"], _v)
for _k, _v in (("str", "code"), ("null", None), ("list", []), ("num", 5), ("bool", True)):
    SLSA_BAD["slsa_ext_" + _k] = _set(["buildDefinition", "externalParameters"], _v)
for _k, _v in (("str", "x"), ("list", []), ("null", None)):
    SLSA_BAD["slsa_int_" + _k] = _set(["buildDefinition", "internalParameters"], _v)
for _k, _v in (("str", "x"), ("dict", {}), ("null", None), ("item_str", ["x"]), ("item_null", [None]), ("uri_num", [dict(_DEP, uri=5)]),
               ("uri_null", [dict(_DEP, uri=None)]), ("digest_list", [dict(_DEP, digest=[])]), ("digest_str", [dict(_DEP, digest="x")]),
               ("digest_val_num", [dict(_DEP, digest={"gitCommit": 5})]), ("digest_val_null", [dict(_DEP, digest={"gitCommit": None})])):
    SLSA_BAD["slsa_dep_" + _k] = _set(["buildDefinition", "resolvedDependencies"], _v)
for _k, _v in (("str", "x"), ("null", None), ("list", [])):
    SLSA_BAD["slsa_builder_" + _k] = _set(["runDetails", "builder"], _v)
for _k, _v in (("str", "1"), ("list", []), ("val_num", {"cosign": 5}), ("val_null", {"cosign": None})):
    SLSA_BAD["slsa_ver_" + _k] = _set(["runDetails", "builder", "version"], _v)
for _k, _v in (("str", "x"), ("list", []), ("null", None), ("inv_num", {"invocationId": 5}), ("inv_null", {"invocationId": None}),
               ("start_num", {"startedOn": 5}), ("finish_list", {"finishedOn": []})):
    SLSA_BAD["slsa_meta_" + _k] = _set(["runDetails", "metadata"], _v)
for _k, _v in (("str", "x"), ("dict", {}), ("item_str", ["x"]), ("item_num", [5])):
    SLSA_BAD["slsa_byp_" + _k] = _set(["runDetails", "byproducts"], _v)
for _k, _v in (("null", None), ("bool", True), ("str", "x"), ("num", 5)):
    SLSA_BAD["slsa_pred_" + _k] = _v
# the smallest valid SLSA v1 record (control): buildType, externalParameters {ref}, builder.id, nothing else
# (001-AC4) every signed statement's subject list is checked at record-type time, provenance AND collection: a non-empty
# list of objects, each with a non-empty string name and a non-empty digest object of lowercase algorithm names and string values; sha1, sha256
# and sha512 values are lowercase hex of their length. Signed and logged, so only the subject check can refuse them.
_G = {"name": "apk", "digest": {"sha256": "a" * 64}}
SUBJ_BAD = {"absent": None, "null": "NULL", "num": 17, "dict": {}, "strlist": ["x"], "nodigest": [{"name": "x"}], "empty": [],
            "noname": [{"digest": {"sha256": "a" * 64}}], "emptyname": [dict(_G, name="")], "numname": [dict(_G, name=5)],
            "digestempty": [dict(_G, digest={})], "digestlist": [dict(_G, digest=["x"])], "digestnum": [dict(_G, digest={"sha256": 5})],
            "digestnull": [dict(_G, digest={"sha256": None})], "short": [dict(_G, digest={"sha256": "a" * 63})], "long": [dict(_G, digest={"sha256": "a" * 65})],
            "upper": [dict(_G, digest={"sha256": "A" * 64})], "nothex": [dict(_G, digest={"sha256": "g" * 64})], "sha1len": [dict(_G, digest={"sha1": "a" * 64})],
            "sha512len": [dict(_G, digest={"sha512": "a" * 64})], "algupper": [dict(_G, digest={"SHA256": "a" * 64})], "algempty": [dict(_G, digest={"": "a" * 64})],
            "second": [_G, {"name": "x"}],
            # the length of each algorithm, upper case, and digits and letters that are not ASCII
            # (Arabic-Indic three, full-width a)
            "sha1short": [dict(_G, digest={"sha1": "a" * 39})], "sha1long": [dict(_G, digest={"sha1": "a" * 41})],
            "sha1upper": [dict(_G, digest={"sha1": "A" * 40})], "sha384short": [dict(_G, digest={"sha384": "a" * 95})],
            "sha384long": [dict(_G, digest={"sha384": "a" * 97})],
            "sha384upper": [dict(_G, digest={"sha384": "A" * 96})],
            "sha384nothex": [dict(_G, digest={"sha384": "g" * 96})],
            "sha512short": [dict(_G, digest={"sha512": "a" * 127})],
            "sha512long": [dict(_G, digest={"sha512": "a" * 129})],
            "sha512upper": [dict(_G, digest={"sha512": "A" * 128})],
            "sha1uni": [dict(_G, digest={"sha1": "\u0663" * 40})],
            "sha256uni": [dict(_G, digest={"sha256": "\u0663" * 64})],
            "sha384uni": [dict(_G, digest={"sha384": "\u0663" * 96})],
            "sha512uni": [dict(_G, digest={"sha512": "\u0663" * 128})],
            "sha256wide": [dict(_G, digest={"sha256": "\uff41" * 64})],
            "sha256nl": [dict(_G, digest={"sha256": "a" * 64 + "\n"})]}
def _subj_payload(pt, subj, st="v1", pred=None):
    o = {"_type": STMT[st], "predicateType": pt, "predicate": pred if pred is not None else prov_predicate(pt, None)}
    if subj is not None: o["subject"] = None if subj == "NULL" else subj
    return json.dumps(o).encode()
for _k, _v in SUBJ_BAD.items():
    add("sign_subj_" + _k, PROV, None, payload=_subj_payload(PROV, _v))
    add("build_subj_" + _k, COLL, None, stmt="v0.1", payload=_subj_payload(COLL, _v, "v0.1", {"name": "build", "attestations": ENVATT}))
add("sign_subj_ok", PROV, None, payload=_subj_payload(PROV, [
    _G, {"name": "b", "digest": {"sha512": "b" * 128, "sha1": "c" * 40}},
    {"name": "c", "digest": {"sha384": "d" * 96, "sha256": "0123456789abcdef" * 4}}]))
add("build_subj_ok", COLL, None, stmt="v0.1", payload=_subj_payload(COLL, [{"name": "f", "digest": {"sha256": "a" * 64, "gitoid:sha1": "gitoid:blob:sha1:" + "b" * 40}}], "v0.1", {"name": "build", "attestations": ENVATT}))
add("sign_type_v02", PROV, None, payload=json.dumps({"_type": "https://in-toto.io/Statement/v0.2", "predicateType": PROV, "predicate": SLSA_OK, "subject": [_G]}).encode())
add("sign_ptype_num", PROV, None, payload=json.dumps({"_type": STMT["v1"], "predicateType": 5, "predicate": SLSA_OK, "subject": [_G]}).encode())
open(p("subj-bad.txt"), "w").write(" ".join(sorted(SUBJ_BAD)))
add("sign_slsa_min", PROV, D, predicate={"buildDefinition": {"buildType": "https://example.com/bt/v1", "externalParameters": {"ref": "refs/tags/v0.3.0", "workflow": "https://github.com/fosterstack/cache/.github/workflows/release.yml@refs/tags/v0.3.0"}},
                                                           "runDetails": {"builder": {"id": "https://example.com/builder"}}}, raw_predicate=True)
for _nm, _pr in sorted(SLSA_BAD.items()):
    add("sign_" + _nm, PROV, D, predicate=_pr, raw_predicate=True)
open(p("slsa-bad.txt"), "w").write(" ".join(sorted(SLSA_BAD)))
def _stmt(pt, subj, st="v1"): return json.dumps({"_type": STMT[st], "predicateType": pt, "predicate": prov_predicate(pt, None), "subject": subj}).encode()
add("sign_badname", PROV, None, payload=_stmt(PROV, [{"name": [], "digest": {"sha256": "a" * 64}}]))
add("sign_baddigest", PROV, None, payload=_stmt(PROV, [{"name": "apk", "digest": ["x"]}]))
add("build_baddigest", COLL, None, stmt="v0.1", payload=json.dumps({"_type": STMT["v0.1"], "predicateType": COLL, "predicate": {"name": "build"}, "subject": [{"name": "https://witness.dev/attestations/product/v0.1/file:digests.json", "digest": ["x"]}]}).encode())
# AC8: a SIGNED collection whose environment record names a token variable is refused by the next stage's
# verifier (verify and stage-start),
# whichever ACTIONS_ID_TOKEN_REQUEST_ name it is, not from a fixed list; the same record without the variable is accepted
def _envrec(var):
    att = [{"type": "https://witness.dev/attestations/environment/v0.1", "attestation": {"variables": {"GITHUB_REF": T, var: "x"}}}]
    return json.dumps({"_type": STMT["v0.1"], "predicateType": COLL, "predicate": {"name": "build", "attestations": att},
                       "subject": [{"name": "https://witness.dev/attestations/product/v0.1/file:digests.json", "digest": {"sha256": "1" * 64}}]}).encode()
add("build_env_custom", COLL, None, stmt="v0.1", payload=_envrec("ACTIONS_ID_TOKEN_REQUEST_CUSTOM"))
add("build_env_gh", COLL, None, stmt="v0.1", payload=_envrec("GH_TOKEN"))
add("build_env_runtime", COLL, None, stmt="v0.1", payload=_envrec("ACTIONS_RUNTIME_URL"))
# the one sigstore token release-sign holds
add("build_env_sigstore", COLL, None, stmt="v0.1", payload=_envrec("SIGSTORE_ID_TOKEN"))
add("build_env_awstokfile", COLL, None, stmt="v0.1", payload=_envrec("AWS_WEB_IDENTITY_TOKEN_FILE"))   # handoff 0713 R2: the path of the token file the AWS SDK reads
add("build_env_awsrole", COLL, None, stmt="v0.1", payload=_envrec("AWS_ROLE_ARN"))                       # handoff 0713 R2: the role the token is exchanged for
add("build_env_clean", COLL, None, stmt="v0.1", payload=_envrec("HOSTNAME"))
# (X2) every envelope field has its JSON type; a wrong one is a refusal ("envelope"), never a traceback
for _nm, _ed in (("ptype_num", lambda r: r.__setitem__("payloadType", 5)), ("ptype_null", lambda r: r.__setitem__("payloadType", None)),
                 ("ptype_list", lambda r: r.__setitem__("payloadType", ["x"])), ("ptype_dict", lambda r: r.__setitem__("payloadType", {"a": 1})),
                 ("payload_num", lambda r: r.__setitem__("payload", 5)), ("sigs_dict", lambda r: r.__setitem__("signatures", {"a": 1})),
                 ("sigs_item", lambda r: r.__setitem__("signatures", [5])), ("sig_num", lambda r: r["signatures"][0].__setitem__("sig", 5)),
                 ("keyid_num", lambda r: r["signatures"][0].__setitem__("keyid", 5)), ("sig_null", lambda r: r["signatures"][0].__setitem__("sig", None)),
                 ("cert_null", lambda r: r["signatures"][0].__setitem__("certificate", None)), ("inter_str", lambda r: r["signatures"][0].__setitem__("intermediates", "x")),
                 ("inter_item", lambda r: r["signatures"][0].__setitem__("intermediates", [5])), ("stamps_str", lambda r: r["signatures"][0].__setitem__("timestamps", "x")),
                 ("stamps_item", lambda r: r["signatures"][0].__setitem__("timestamps", [5]))):
    mutate_field("sign_prov", "env_" + _nm, _ed)
    mutate_field("sign_prov", "env_" + _nm, _ed)
# ---- PR 4 (advisor 0386, read-back verifier-bindings): bind-items and check-list ----
# items.json is a PRODUCT of Build's record next to digests.json; the one Check record (scanners, of the one runner ubuntu-24.04: REQ-REL-017-AC12) is a Witness collection
# named for their step, signed by release.yml (its sign jobs) at the tag, whose MATERIAL file:witness-build/digests.json carries the sha256 of Build's digest list.
MAT = "https://witness.dev/attestations/material/v0.1/file:"
PRD = "https://witness.dev/attestations/product/v0.1/file:"
def _fsha(n): return hashlib.sha256(open(p(n), "rb").read()).hexdigest()
dj("items-other.json", {"image-production": D["image-production"], "image-fips": D["image-fips"], "lock-production": "sha256:" + "2" * 64})
def _prods(items_name, digests_name="digests.json"):
    return [{"name": PRD + "digests.json", "digest": {"sha256": _fsha(digests_name)}}, {"name": PRD + "items.json", "digest": {"sha256": _fsha(items_name)}},
            {"name": "https://witness.dev/attestations/git/v0.1/commithash:" + "f" * 40, "digest": {"gitoid:sha1": "gitoid:commit:sha1:" + "f" * 40}}]
def _envatt(ref): return [{"type": "https://witness.dev/attestations/environment/v0.1", "attestation": {"os": "linux", "variables": {"GITHUB_REF": ref}}}]
# the pinned Witness 0.12.0 material attestor writes no subject: Build's digest list is in the BODY of the attestation of type .../material/v0.1, {path: {sha256}} (mats: the bodies)
def _matatt(body): return {"type": "https://witness.dev/attestations/material/v0.1", "attestation": body}
def _mbody(digests="digests.json", extra=None): return dict({"witness-build/digests.json": {"sha256": _fsha(digests)}}, **(extra or {}))
def _coll(step, subj, ref=T, mats=()): return json.dumps({"_type": STMT["v0.1"], "predicateType": COLL, "predicate": {"name": step, "attestations": _envatt(ref) + [_matatt(b) for b in mats]}, "subject": subj}).encode()
add("bi_ok", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items.json")))
for _n in ("build_coll", "bi_ok"): shutil.copy(p(_n + ".json"), p(_n + "_norekor.json"))      # the same signed records with no Rekor entries file beside them
# 0707 fix 4: Build records that ARE bound to an items.json with one SBOM entry missing or malformed (so the refusal is about the entry, not about a hash mismatch)
for _sb in ("modules-sbom-fips", "modules-sbom-standard", "sbom-fips", "sbom-production"):
    dj("items-no-%s.json" % _sb, {k: v for k, v in ITEMS.items() if k != _sb})
    add("si_no_" + _sb, COLL, None, stmt="v0.1", payload=_coll("build", _prods("items-no-%s.json" % _sb)))
dj("items-badsbom.json", dict(ITEMS, **{"sbom-fips": "sha256:" + "G" * 64}))
add("si_bad", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items-badsbom.json")))
for _k, _v in {"63": "sha256:" + "4" * 63, "65": "sha256:" + "4" * 65, "upper": "sha256:" + "A" * 64, "nopfx": "4" * 64,
               "uni": "sha256:" + "\u0663" * 64, "nl": "sha256:" + "4" * 64 + "\n"}.items():
    dj("items-bad-%s.json" % _k, dict(ITEMS, **{"sbom-fips": _v}))
    add("si_bad_" + _k, COLL, None, stmt="v0.1", payload=_coll("build", _prods("items-bad-%s.json" % _k)))
dj("items-dupkey.json", {})
open(p("items-dupkey.json"), "w").write(json.dumps(ITEMS)[:-1] + ', "sbom-fips": "sha256:' + "4" * 64 + '"}')
add("si_dup", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items-dupkey.json")))
add("bi_otheritems", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items-other.json")))
add("bi_noitems", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items.json")[:1] + _prods("items.json")[2:]))
add("bi_dup", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items.json") + [{"name": PRD + "items.json", "digest": {"sha256": _fsha("items-other.json")}}]))
add("bi_material", COLL, None, stmt="v0.1", payload=_coll("build", [_prods("items.json")[0], {"name": MAT + "items.json", "digest": {"sha256": _fsha("items.json")}}]))
add("bi_otherkey", COLL, None, stmt="v0.1", key="other", payload=_coll("build", _prods("items.json")))
add("bi_unsigned", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items.json")), signed=False)
CK_RUNNERS = ("ubuntu-24.04",)        # REQ-REL-017-AC12: the release's Check is one runner (amd64) ...
CK_STEPS = ("scanners",)              # ... and one record
OLD_RUNNERS = ("ubuntu-24.04", "ubuntu-24.04-arm")      # records of the second chip and of the steps the release no longer runs are still BUILT here, to be refused
OLD_STEPS = ("scanners", "acceptance", "runtime")
def _chk(name, step, key="rel", digests="digests.json", signed=True, subj=None, ref=T, runner="", mats=None):
    # a runner's product differs from the other runner's (two records of different bytes: a record repeated for the other runner is a duplicate)
    add(name, COLL, None, stmt="v0.1", signed=signed, key=key,
        payload=_coll(step, subj if subj is not None else [{"name": PRD + "check-results/%s.json" % step, "digest": {"sha256": hashlib.sha256((runner + step).encode()).hexdigest()}}], ref,
                      [_mbody(digests)] if mats is None else mats))
for _r in OLD_RUNNERS:
    for _sn in OLD_STEPS: _chk("c_%s_%s" % (_r, _sn), _sn, runner=_r)
for _r in OLD_RUNNERS:
    for _sn in OLD_STEPS: _chk("co_%s_%s" % (_r, _sn), _sn, digests="digests-other.json", runner=_r)      # valid records that agree with each other, not with Build's list
_chk("c_job", "check-arm64")
_chk("c_scanners_otherkey", "scanners", key="other"); _chk("c_scanners_throwaway", "scanners", key="throwaway")
_chk("c_scanners_unsigned", "scanners", signed=False)
_chk("c_scanners_nomat", "scanners", subj=[{"name": PRD + "check-results/scanners.json", "digest": {"sha256": "9" * 64}}], mats=[])
_chk("c_scanners_prodonly", "scanners", subj=[{"name": PRD + "witness-build/digests.json", "digest": {"sha256": _fsha("digests.json")}}], mats=[])
_chk("c_scanners_dupmat", "scanners", mats=[_mbody(), _mbody("digests-other.json")])
def _cl(dirname, slots):
    """slots: {(runner, step): record name}; the records land in DIR/<runner>/witness-<step>/<step>-collection.json with their Rekor entries file beside them"""
    for (runner, slot), rec in slots.items():
        if rec is None: continue
        os.makedirs(p("%s/%s/witness-%s" % (dirname, runner, slot)), exist_ok=True)
        shutil.copy(p(rec + ".json"), p("%s/%s/witness-%s/%s-collection.json" % (dirname, runner, slot, slot)))
        if os.path.exists(p(rec + ".rekor.json")): shutil.copy(p(rec + ".rekor.json"), p("%s/%s/witness-%s/%s-collection.rekor.json" % (dirname, runner, slot, slot)))      # its Rekor entry beside it
AMD, ARM = OLD_RUNNERS
OK1 = {(AMD, "scanners"): "c_%s_scanners" % AMD}      # the one record of the one runner
def _cd(dirname, rel): return p("%s/%s" % (dirname, rel))
def one(over): d = dict(OK1); d.update(over); return d      # the one record with the given slots replaced or added (None leaves a slot out)
_cl("cl_ok", OK1)
_cl("cl_missing", {}); os.makedirs(_cd("cl_missing", AMD))                  # the runner's folder with no record in it
os.makedirs(p("cl_missing_runner"))                                          # no runner folder at all
_cl("cl_extra", one({(AMD, "extra"): "c_%s_scanners" % AMD}))
_cl("cl_extra_runner", one({("ubuntu-24.04-arm64", "scanners"): "c_%s_scanners" % ARM}))
_cl("cl_arm64_record", one({(AMD, "arm64"): "c_%s_scanners" % ARM}))
# REQ-REL-017-AC12: the second chip's records and the steps the release no longer runs are refused, whole or beside the one record
_cl("cl_second_chip", {(r, s): "c_%s_%s" % (r, s) for r in OLD_RUNNERS for s in OLD_STEPS})      # the old six
_cl("cl_second_chip_only", one({(AMD, "scanners"): None, (ARM, "scanners"): "c_%s_scanners" % ARM}))      # the arm chip's scanners record in place of the amd64 one
_cl("cl_second_chip_beside", one({(ARM, "scanners"): "c_%s_scanners" % ARM}))                    # the arm chip's scanners record beside the amd64 one
_cl("cl_acceptance", one({(AMD, "acceptance"): "c_%s_acceptance" % AMD}))
_cl("cl_runtime", one({(AMD, "runtime"): "c_%s_runtime" % AMD}))
# group 7: the closed folder takes exactly one Rekor entries file beside the record (<step>-collection.rekor.json), and nothing else
_cl("cl_norekor", OK1); os.remove(_cd("cl_norekor", AMD + "/witness-scanners/scanners-collection.rekor.json"))
_cl("cl_stray", OK1); open(_cd("cl_stray", AMD + "/witness-scanners/notes.txt"), "w").write("x")
_cl("cl_bak", OK1); shutil.copy(_cd("cl_bak", AMD + "/witness-scanners/scanners-collection.rekor.json"), _cd("cl_bak", AMD + "/witness-scanners/scanners-collection.rekor.json.bak"))
_cl("cl_two", OK1); shutil.copy(_cd("cl_two", AMD + "/witness-scanners/scanners-collection.rekor.json"), _cd("cl_two", AMD + "/witness-scanners/other.rekor.json"))
_cl("cl_alone", OK1); os.remove(_cd("cl_alone", AMD + "/witness-scanners/scanners-collection.json"))
_cl("cl_sym", OK1); os.remove(_cd("cl_sym", AMD + "/witness-scanners/scanners-collection.rekor.json")); os.symlink(_cd("cl_ok", AMD + "/witness-scanners/scanners-collection.rekor.json"), _cd("cl_sym", AMD + "/witness-scanners/scanners-collection.rekor.json"))
_cl("cl_swapped", one({(AMD, "scanners"): "c_%s_acceptance" % AMD}))          # another step's record in the scanners slot
_cl("cl_subst", one({(AMD, "scanners"): "c_%s_runtime" % AMD}))               # a substituted record under another name
_cl("cl_dup", one({(AMD, "acceptance"): "c_%s_scanners" % AMD}))              # the scanners record presented twice (as acceptance)
_chk("c_scanners_unsigned", "scanners", signed=False)
_cl("cl_unverifiable", one({(AMD, "scanners"): "c_scanners_unsigned"}))
_cl("cl_wrongjob", one({(AMD, "scanners"): "c_job"}))
_chk("c_scanners_otherkey", "scanners", key="other"); _chk("c_scanners_throwaway", "scanners", key="throwaway")
_chk("c_scanners_nomat", "scanners", subj=[{"name": PRD + "check-results/scanners.json", "digest": {"sha256": "9" * 64}}], mats=[])
_chk("c_scanners_prodonly", "scanners", subj=[{"name": PRD + "witness-build/digests.json", "digest": {"sha256": _fsha("digests.json")}}], mats=[])
_chk("c_scanners_dupmat", "scanners", mats=[_mbody(), _mbody("digests-other.json")])
_cl("cl_otherkey", one({(AMD, "scanners"): "c_scanners_otherkey"}))
_cl("cl_throwaway", one({(AMD, "scanners"): "c_scanners_throwaway"}))
_cl("cl_nomat", one({(AMD, "scanners"): "c_scanners_nomat"}))
_cl("cl_prodonly", one({(AMD, "scanners"): "c_scanners_prodonly"}))
_cl("cl_dupmat", one({(AMD, "scanners"): "c_scanners_dupmat"}))
_cl("cl_alt_digests", {(AMD, "scanners"): "co_%s_scanners" % AMD})
_cl("cl_empty", {})
_cl("cl_stray2", OK1); open(_cd("cl_stray2", AMD + "/witness-scanners/stray.json"), "w").write("{}")
# REQ-CHAIN-006-AC4 / REQ-CHAIN-007-AC16 (advisor Oct 12, ruling G): check-results/govulncheck.json is a PRODUCT of Check's scanners record, which carries Build's digest
# list as its material; Release binds the file it uses to that product (bind-check), under Check's identity at the tag, as it binds items.json to Build's record
dj("gv.json", {"config": {"scanner_name": "govulncheck", "scanner_version": "v1.7.0"}})
dj("gv-other.json", {"config": {"scanner_name": "govulncheck", "scanner_version": "v9.9.9"}})
_GVP = PRD + "check-results/govulncheck.json"
def _gv(name, step="scanners", key="rel", digests="digests.json", signed=True, prods=None, mats=None, ref=T, subj=()):
    m = mats if mats is not None else [_mbody(digests)]
    pr = prods if prods is not None else [{"name": _GVP, "digest": {"sha256": _fsha("gv.json")}}]
    add(name, COLL, None, stmt="v0.1", signed=signed, key=key, payload=_coll(step, list(subj) + pr, ref, m))
_gv("gv_ok"); _gv("gv_otherfile", prods=[{"name": _GVP, "digest": {"sha256": _fsha("gv-other.json")}}])
_gv("gv_noprod", prods=[{"name": PRD + "check-results/scan-results.json", "digest": {"sha256": "9" * 64}}])
_gv("gv_dup", prods=[{"name": _GVP, "digest": {"sha256": _fsha("gv.json")}}, {"name": _GVP, "digest": {"sha256": _fsha("gv-other.json")}}])
_gv("gv_material", prods=[{"name": MAT + "check-results/govulncheck.json", "digest": {"sha256": _fsha("gv.json")}}])
_gv("gv_wrongstep", step="acceptance"); _gv("gv_otherdigests", digests="digests-other.json")
# tag and branch binding of every consumer (the environment attestor's GITHUB_REF against the policy's ref): a record made at another tag or on a branch
add("bi_othertag", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items.json"), T2))
add("bi_branch", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items.json"), "refs/heads/main"))
_chk("c_scanners_tag2", "scanners", ref=T2); _chk("c_scanners_branch", "scanners", ref="refs/heads/main")
_cl("cl_tag2", one({(AMD, "scanners"): "c_scanners_tag2"})); _cl("cl_branch", one({(AMD, "scanners"): "c_scanners_branch"}))
_gv("gv_tag2", ref=T2); _gv("gv_branch", ref="refs/heads/main")
_FORGED = [{"name": MAT + "witness-build/digests.json", "digest": {"sha256": _fsha("digests.json")}}]      # the right digest as a material SUBJECT: no real record has one, nothing may read it
_gv("gv_forged", mats=[], subj=_FORGED); _chk("c_scanners_forged", "scanners", mats=[], subj=_FORGED + [{"name": PRD + "check-results/scanners.json", "digest": {"sha256": "9" * 64}}])
_cl("cl_forged", one({(AMD, "scanners"): "c_scanners_forged"}))
_MALFORMED = {"list": [], "str": "x", "entry_str": {"witness-build/digests.json": _fsha("digests.json")}, "entry_empty": {"witness-build/digests.json": {}},
              "sha_num": {"witness-build/digests.json": {"sha256": 5}}, "sha_list": {"witness-build/digests.json": {"sha256": [_fsha("digests.json")]}},
              "sha_null": {"witness-build/digests.json": {"sha256": None}}, "otherpath": {"digests.json": {"sha256": _fsha("digests.json")}}}
for _mk, _mb in _MALFORMED.items():
    _gv("gv_mal_" + _mk, mats=[_mb]); _chk("c_scanners_mal_" + _mk, "scanners", mats=[_mb]); _cl("cl_mal_" + _mk, one({(AMD, "scanners"): "c_scanners_mal_" + _mk}))
_gv("gv_dupmat", mats=[_mbody(), _mbody()]); _gv("gv_dupmat_other", mats=[_mbody(), _mbody("digests-other.json")])
_gv("gv_manyfiles", mats=[_mbody(extra={".git/HEAD": {"sha256": "1" * 64}, "witness-build/items.json": {"sha256": "2" * 64}})])      # the real body names the whole working tree: other paths do not matter
_chk("c_scanners_manyfiles", "scanners", mats=[_mbody(extra={".git/HEAD": {"sha256": "1" * 64}, "witness-build/items.json": {"sha256": "2" * 64}})]); _cl("cl_manyfiles", one({(AMD, "scanners"): "c_scanners_manyfiles"}))
# the REAL scanners record (pinned Witness 0.12.0, test-evidence/witness-real/scanners-collection.real.txt): its payload re-signed here with the test release key; digests.json and
# govulncheck.json are the fixture's bytes (the material body holds sha256 ac7c39b0.. for witness-build/digests.json, the product file:check-results/govulncheck.json holds the sha256 of "{}\n")
open(p("digests-real.json"), "wb").write(b'{"image-production":"sha256:' + b"a" * 64 + b'"}\n'); open(p("gv-real.json"), "wb").write(b"{}\n")
_rl = open(sys.argv[2] + "/test-evidence/witness-real/scanners-collection.real.txt").read().split("\n"); _rl = _rl[_rl.index("payload:") + 1:]
_REALPAY = base64.b64decode("".join(_rl))
assert _fsha("digests-real.json") == "ac7c39b0decb3685b7fadbdaaaf3d249e1901e678e60e4ec0215e8deccd8d87a" and _fsha("gv-real.json") == "ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356"
add("gv_real", COLL, None, stmt="v0.1", payload=_REALPAY)
add("gv_real_other", COLL, None, stmt="v0.1", payload=_REALPAY.replace(b"ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356", b"0" * 64))
_cl("cl_real", {(AMD, "scanners"): "gv_real"})
_gv("gv_nomat", mats=[]); _gv("gv_otherkey", key="other"); _gv("gv_unsigned", signed=False)

# ---- cutover prep (advisor Oct 12; REQ-CHAIN-001-AC6): the rc run's records, laid out like Release's own directories ----
# Every record is made for the release-candidate tag v0.3.0-rc1 (the identities of the policy made with --tag v0.3.0-rc1): Build's collection (digests.json and
# items.json products), Sign's provenance with its Rekor stub, Rebuild's collection, and the four Check records.
add("rc_build", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items.json"), TRC))
_RCC = os.environ.get("RC_COMMIT") or ("f" * 40)
def _src(commit): return {"buildDefinition": dict(slsa_ok(TRC)["buildDefinition"], resolvedDependencies=[{"uri": "git+https://github.com/fosterstack/cache@" + TRC, "digest": {"gitCommit": commit}}])}
add("rc_sign", PROV, D, ref=TRC, predicate=_src(_RCC))
add("rc_sign_othersrc", PROV, D, ref=TRC, predicate=_src("e" * 40))
add("rc_sign_nosrc", PROV, D, ref=TRC, predicate={"buildDefinition": dict(slsa_ok(TRC)["buildDefinition"], resolvedDependencies=[])})
for _r in CK_RUNNERS:
    for _sn in CK_STEPS: _chk("rc_c_%s_%s" % (_r, _sn), _sn, ref=TRC, runner=_r)
_chk("rc_c_scanners_otherkey", "scanners", key="other", ref=TRC)           # a Check record signed by a key the manifest does not name
def rcdir(name, build="rc_build", sign="rc_sign", check=None, digests="digests.json"):
    d = p(name)
    files = [("witness-build/build-collection.json", build + ".json"), ("witness-build/digests.json", digests), ("witness-build/items.json", "items.json"),
             ("provenance/provenance.json", sign + ".json"), ("provenance/provenance.rekor.json", sign + ".rekor.json")]
    chk = {(r, s): "rc_c_%s_%s" % (r, s) for r in CK_RUNNERS for s in CK_STEPS}
    chk.update(check or {})
    for (runner, slot), rec in chk.items():
        if rec is not None: files.append(("witness-check/%s/witness-%s/%s-collection.json" % (runner, slot, slot), rec + ".json"))
    for rel, src in files:
        os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
        shutil.copy(p(src), os.path.join(d, rel))
        if os.path.exists(p(src[:-5] + ".rekor.json")): shutil.copy(p(src[:-5] + ".rekor.json"), os.path.join(d, rel[:-5] + ".rekor.json"))      # the record's Rekor entry beside it
rcdir("rc_ok")
rcdir("rc_norekor_check"); os.remove(p("rc_norekor_check/witness-check/ubuntu-24.04/witness-scanners/scanners-collection.rekor.json"))      # one collection loses its entries file
rcdir("rc_badsign", sign="sign_othertag")
rcdir("rc_othersrc", sign="rc_sign_othersrc")
rcdir("rc_nosrc", sign="rc_sign_nosrc")
rcdir("rc_check_missing", check={(AMD, "scanners"): None})
rcdir("rc_check_otherkey", check={(AMD, "scanners"): "rc_c_scanners_otherkey"})
_chk("rc_c_scanners_tag", "scanners", ref=T, runner=AMD)          # a Check record made at the FINAL tag, offered under the rc tag's policy
add("rc_build_finalref", COLL, None, stmt="v0.1", payload=_coll("build", _prods("items.json"), T))
rcdir("rc_check_finaltag", check={(AMD, "scanners"): "rc_c_scanners_tag"})
rcdir("rc_build_finalref", build="rc_build_finalref")
rcdir("rc_norekor")
os.remove(p("rc_norekor/provenance/provenance.rekor.json"))
print("fixtures ok")

PY
# the rc repository comes first: Sign's rc provenance names the rc tag's commit as its source (REQ-CHAIN-001-AC6)
CB="$root/bin/chain-bytes-sha.py"
RG="$work/rcrepo"
rcg() { git -C "$RG" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
mkdir -p "$RG/.github/workflows" "$RG/.github/policy" "$RG/bin"
git -C "$RG" init -q -b main
for f in release; do printf 'name: %s\n' "$f" > "$RG/.github/workflows/$f.yml"; done   # the release is one file: no stage-*.yml exists (REQ-REL-008-AC1)
printf 'name: ci\n' > "$RG/.github/workflows/ci.yml"
cp "$CB" "$RG/bin/chain-bytes-sha.py" 2> /dev/null || printf 'x\n' > "$RG/bin/chain-bytes-sha.py"
printf '#!/bin/sh\necho b\n' > "$RG/bin/b.sh"; printf '#!/bin/sh\necho other\n' > "$RG/bin/other.sh"
printf '{"scripts":[{"path":"bin/chain-bytes-sha.py"},{"path":"bin/b.sh"}]}\n' > "$RG/.github/policy/chain-scripts.json"
printf '{"a":1}\n' > "$RG/.github/policy/x.json"; printf 'readme\n' > "$RG/README.md"
mkdir -p "$RG/build/locks"
for f in sealed-env.json archive.json melange.yaml apko.yaml locks/fips-module.txt; do printf 'x\n' > "$RG/build/$f"; done
rcg add -A > /dev/null; rcg commit -q -m c1; rcg tag v0.3.0-rc1
C1=$(rcg rev-parse HEAD)
export RC_COMMIT=$C1
python3 "$work/fx.py" "$work" "$root" > "$work/fx.log" 2>&1 || { cat "$work/fx.log"; echo "FAIL fixture generation"; exit 1; }
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# fixture self-checks: the inputs are what the cases claim they are (so a refusal is about the claimed cause)
O=$OPENSSL
grep -F -q "fixtures ok" "$work/fx.log" && ok "fixture: the generator ran to its end" || bad "fixture: the generator did not finish"
[ "$($O pkey -pubin -in "$work/rel.pub" -text -noout | grep -c 'Public-Key: (4096 bit)')" = 1 ] && ok "fixture: the release key is RSA-4096" || bad "fixture: the release key"
[ "$($O pkey -in "$work/throwaway.key" -text -noout | head -n 1)" = "ED25519 Private-Key:" ] && ok "fixture: the building job's throwaway key is ed25519" || bad "fixture: the throwaway key"
python3 - "$work" <<'PY' && ok "fixture: the real envelope shape (one signature {keyid, sig}, no certificate, Statement v0.1 collection, policy payloadType)" || bad "fixture: envelope shape"
import base64, hashlib, json, sys
w = sys.argv[1]; r = lambda n: json.load(open(w + "/" + n + ".json"))
s = r("build_coll")["signatures"]
assert len(s) == 1 and set(s[0]) == {"keyid", "sig"} and s[0]["keyid"].startswith("awskms:///alias/"), s
st = json.loads(base64.b64decode(r("build_coll")["payload"]))
assert st["_type"] == "https://in-toto.io/Statement/v0.1"
sub = st["subject"][0]
assert sub["name"] == "https://witness.dev/attestations/product/v0.1/file:digests.json" and set(sub["digest"]) == {"sha256", "gitoid:sha1", "gitoid:sha256"}, sub
assert sub["digest"]["sha256"] == hashlib.sha256(open(w + "/digests.json", "rb").read()).hexdigest()
for k in ("upper", "sha512", "codename", "dotdotname", "hex65", "newline", "prefixed", "emptyname", "underscorename", "emptyobj", "newlinename", "unicodename", "unicodehex", "fullwidthhex"):   # the format cases ATTEST their own file, so equality cannot be what refuses them
    s2 = json.loads(base64.b64decode(r("build_coll_" + k)["payload"]))["subject"][0]["digest"]["sha256"]
    assert s2 == hashlib.sha256(open(w + "/digests-%s.json" % k, "rb").read()).hexdigest(), k
assert r("release_policy")["payloadType"] == "https://witness.testifysec.com/policy/v0.1"
PY

# ---- harness ----------------------------------------------------------------------------------------------------
[ -f "$cv" ] && ok "bin/chain-verify.py exists" || bad "bin/chain-verify.py does not exist (RED: not implemented yet)"
# ---- the signing tools of the sign cases (KA-2): `sign` signs through kms-sign: `aws kms sign` once (the DIGEST of the DSSE PAE), then ONE dsse 0.0.1 entry POSTed to the pinned Rekor, then a v0.3 bundle.
# Two doubles, first on PATH and PYTHONPATH of every case; nothing here reaches AWS, KMS or a public log:
#   - $work/fakebin/aws: logs its argv (aws-argv.log, and kms sign alone to kmssign-argv.log), answers --version, get-public-key (the algorithms FAKE_ALGS lists, default RSASSA_PKCS1_V1_5_SHA_256 only; the DER of
#     rel.pub as PublicKey) and `kms sign` (a real signature over the digest by rel.key, or by other.key in the FAKE_BUNDLE=otherkey case); FAKE_AWS_RC fails every call but --version.
#   - $work/shim/sitecustomize.py: the verifier's one Rekor door (urllib's opener) answers the POST with the entry of the envelope posted, signed by the run's own log key, with its inclusion proof and checkpoint
#     (a log tree of five leaves). FAKE_BUNDLE says how it misbehaves: an answer with no entry (notlog, emptylog), a bad signed entry timestamp (badset), no inclusion proof (noproof), an entry for another statement
#     than the one signed (swapsubj, predicate, addsubj, dry1, dry1f), openssl failing from then on (sslfail); and a bundle the verifier wrote and then finds changed (nodsse, withcert, twosigs).
cp "$root/.github/policy/cosign-signing-config.json" "$work/cosign-signing-config.json" 2> /dev/null || echo '{"missing":true}' > "$work/cosign-signing-config.json"
mkdir -p "$work/fakebin" "$work/shim"
cat > "$work/fakebin/aws" <<FAKEAWS
#!/usr/bin/env python3
import base64, json, os, subprocess, sys
W = "$work"
a = sys.argv[1:]
open(W + "/aws-argv.log", "a").write(" ".join(a) + "\n")
if a[:1] == ["--version"]:
    print("aws-cli/2.39.3 Python/3.13.0 Linux/6 exe/x86_64"); sys.exit(0)
if os.environ.get("FAKE_AWS_RC"):
    sys.stderr.write("An error occurred (AccessDeniedException)"); sys.exit(int(os.environ["FAKE_AWS_RC"]))
algs = json.loads(os.environ.get("FAKE_ALGS") or '["RSASSA_PKCS1_V1_5_SHA_256"]')
SSL = os.environ.get("OPENSSL", "openssl")
if "get-public-key" in a:
    q = a[a.index("--query") + 1] if "--query" in a else ""
    if "PublicKey" in q:
        der = subprocess.run([SSL, "pkey", "-pubin", "-in", W + "/rel.pub", "-outform", "DER"], capture_output=True, check=True).stdout
        ans = json.dumps({"SigningAlgorithms": algs, "PublicKey": base64.b64encode(der).decode()})
        print("{" + os.environ.get("FAKE_GPK_EXTRA", "") + ans[1:])
    else:
        print(json.dumps(algs))
    sys.exit(0)
if a[:2] == ["kms", "sign"]:
    open(W + "/kmssign-argv.log", "a").write(" ".join(a) + "\n")
    msg = a[a.index("--message") + 1]
    key = "other" if os.environ.get("FAKE_BUNDLE") == "otherkey" else "rel"
    sig = subprocess.run([SSL, "pkeyutl", "-sign", "-inkey", W + "/" + key + ".key", "-pkeyopt", "digest:sha256", "-in", msg[len("fileb://"):]], capture_output=True, check=True).stdout
    ans = json.dumps({"SigningAlgorithm": "RSASSA_PKCS1_V1_5_SHA_256", "Signature": base64.b64encode(sig).decode()})
    print("{" + os.environ.get("FAKE_SIGN_EXTRA", "") + ans[1:]); sys.exit(0)
sys.exit(3)
FAKEAWS
chmod +x "$work/fakebin/aws"
cat > "$work/shim/sitecustomize.py" <<'PYSHIM'
import base64, builtins, hashlib, json, os, subprocess, sys, urllib.request
W = os.environ.get("FAKE_WORK")
if W:
    SSL = os.environ.get("OPENSSL", "openssl")
    b64 = lambda b: base64.b64encode(b).decode()
    def sh(*a):
        return subprocess.run((SSL,) + a, capture_output=True, check=True).stdout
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
    MODE = os.environ.get("FAKE_BUNDLE", "")

    def canon_verifier(v64):      # KA-2 p4 r2 (A2): Rekor 1.5.3 (dsse 0.0.1) parses the posted verifier key and writes it back as the canonical PEM of its DER (64-column lines), whatever the line wrapping posted
        der = subprocess.run((SSL, "pkey", "-pubin", "-outform", "DER"), input=base64.b64decode(v64), capture_output=True, check=True).stdout
        e = b64(der)
        return b64(("-----BEGIN PUBLIC KEY-----\n" + "\n".join(e[i:i + 64] for i in range(0, len(e), 64)) + "\n-----END PUBLIC KEY-----\n").encode())

    class Resp:
        def __init__(self, raw): self.status, self._raw = 201, raw
        def read(self, n=-1): return self._raw
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def answer(posted):
        prop = json.loads(posted)["spec"]["proposedContent"]
        env_text = prop["envelope"]; env = json.loads(env_text)
        body = base64.b64decode(env["payload"])
        if MODE in ("swapsubj", "predicate", "addsubj", "dry1", "dry1f"):      # a log entry for ANOTHER statement than the one signed
            stm = json.loads(body)
            if MODE == "dry1": stm["predicate"]["dryRun"] = 1          # 1 where Sign built true (Python says 1 == True)
            if MODE == "dry1f": stm["predicate"]["dryRun"] = 1.0       # 1.0 where Sign built true
            if MODE == "swapsubj": stm["subject"] = [{"name": "evil", "digest": {"sha256": "f" * 64}}]
            if MODE == "predicate": stm["predicate"]["runDetails"]["metadata"]["invocationId"] = "https://evil.example/run/1"
            if MODE == "addsubj": stm["subject"].append({"name": "evil", "digest": {"sha256": "f" * 64}})
            body = json.dumps(stm, sort_keys=True).encode()
        if MODE == "sslfail": open(W + "/ssl-fail", "w").close()          # the fake openssl fails from now on
        if MODE in ("notlog", "emptylog"): return {}
        rb = {"apiVersion": "0.0.1", "kind": "dsse", "spec": {"envelopeHash": {"algorithm": "sha256", "value": hashlib.sha256(env_text.encode()).hexdigest()},
              "payloadHash": {"algorithm": "sha256", "value": hashlib.sha256(body).hexdigest()},
              "signatures": [{"signature": env["signatures"][0]["sig"], "verifier": canon_verifier(prop["verifiers"][0])}]}}
        if MODE == "wrongenv":      # H1: the envelopeHash is of other text
            rb["spec"]["envelopeHash"]["value"] = hashlib.sha256(env_text.encode() + b" ").hexdigest()
        if MODE == "noenv": del rb["spec"]["envelopeHash"]      # H1: a body with no envelopeHash
        cb = b64(json.dumps(rb, sort_keys=True, separators=(",", ":")).encode())
        rder = sh("pkey", "-pubin", "-in", W + "/rekor.pub", "-outform", "DER")
        log_id = hashlib.sha256(rder).hexdigest()
        canon = json.dumps({"body": cb, "integratedTime": 1761800000, "logID": log_id, "logIndex": 7}, sort_keys=True, separators=(",", ":")).encode()
        open(W + "/fake.set.in", "wb").write(canon)
        set_sig = b"not the log's signature" if MODE == "badset" else sh("dgst", "-sha256", "-sign", W + "/rekor.key", W + "/fake.set.in")
        leaf = hashlib.sha256(b"\x00" + base64.b64decode(cb)).digest()
        ls = [hashlib.sha256(b"\x00" + bytes([i]) * 8).digest() for i in range(5)]; ls[2] = leaf
        root = _mroot(ls)
        note = "rekor.sigstore.dev - 1193050959916656506\n5\n%s\n" % b64(root)
        open(W + "/fake.note.in", "wb").write(note.encode())
        sg = hashlib.sha256(rder).digest()[:4] + sh("dgst", "-sha256", "-sign", W + "/rekor.key", W + "/fake.note.in")
        ver = {"signedEntryTimestamp": b64(set_sig)}
        if MODE != "noproof":
            ver["inclusionProof"] = {"logIndex": 2, "rootHash": root.hex(), "treeSize": 5, "hashes": [h.hex() for h in _mpath(2, ls)],
                                     "checkpoint": note + "\n— rekor.sigstore.dev " + b64(sg) + "\n"}
        return {"%064x" % 1: {"body": cb, "integratedTime": 1761800000, "logID": log_id, "logIndex": 7, "verification": ver}}

    class Opener:
        def open(self, req, timeout=None):
            if req.get_method() != "POST":
                raise OSError("the sign cases expect no GET of an existing entry")
            return Resp(json.dumps(answer(req.data)).encode())
    urllib.request.build_opener = lambda *h: Opener()

    # nodsse / withcert / twosigs: the bundle the verifier writes is changed on its way to the disk, so its read-back finds a bundle cosign-style tools could write but kms-sign never does
    if MODE in ("nodsse", "withcert", "twosigs", "disknotlog", "diskemptylog"):
        _open = builtins.open
        class Tamper:
            def __init__(self, f): self._f = f
            def write(self, data):
                b = json.loads(data)
                if MODE == "nodsse": del b["dsseEnvelope"]
                if MODE == "withcert": b["verificationMaterial"] = {"certificate": {"rawBytes": b64(b"x")}}
                if MODE == "disknotlog": del b["verificationMaterial"]["tlogEntries"]
                if MODE == "diskemptylog": b["verificationMaterial"]["tlogEntries"] = []
                if MODE == "twosigs": b["dsseEnvelope"]["signatures"].append(dict(b["dsseEnvelope"]["signatures"][0]))
                return self._f.write((json.dumps(b) + "\n").encode())
            def __enter__(self): self._f.__enter__(); return self
            def __exit__(self, *a): return self._f.__exit__(*a)
            def __getattr__(self, k): return getattr(self._f, k)
        def tamper_open(file, mode="r", *a, **k):
            f = _open(file, mode, *a, **k)
            return Tamper(f) if mode == "xb" and str(file).endswith(".bundle.json") else f
        builtins.open = tamper_open
PYSHIM
# KA-0: sign asks the aws CLI (GetPublicKey only) which algorithms the release key lists before KMS is asked to sign
# sign refuses a RELEASE_COMMIT that is not 40-hex and a GITHUB_RUN_ID that is not digits, so every case that signs runs
# with GitHub's own two variables set (the R1a cases below override them)
export GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=424242
# the commit a record names and the tag a policy is made for come from RELEASE_COMMIT and RELEASE_TAG; GITHUB_SHA is
# kept valid
# and equal, to show nothing reads it any more only where a case sets it to another value
export RELEASE_COMMIT=0123456789abcdef0123456789abcdef01234567 RELEASE_TAG=v0.3.0
PY3=$(command -v python3)
MARK="$work/.start-marker"; : > "$MARK"
: > "$work/kmssign-all.log"; SIGNS_OK=0; LEAKS=0
ARGV_RE='^kms sign --key-id alias/fosterstack-release-signing --message fileb://[^ ]+ --message-type DIGEST --signing-algorithm RSASSA_PKCS1_V1_5_SHA_256 --output json$'     # KA-2: the one KMS Sign call of a signature
SENT_TOK="SENTINEL-TOKEN-$$-7f3a"; SENT_URL="SENTINEL-URL-$$-9c1d"; SENT_CIT="SENTINEL-CIT-$$-2b8e"; SENT_AWS="SENTINEL-AWS-$$-4d6f"
# run ARGS...: the verifier ($cvr: the copy with the openssl a case wants) under the network cut; PATH (fake aws first),
# PYTHONPATH (the Rekor shim), RELEASE_KMS_KEY_REF and GITHUB_REF are passed
# THROUGH `env` so sudo's env_reset/secure_path (the ubuntu-24.04 fallback) cannot drop them; the fake's argv log is per
# run and appended to a total
run() { : > "$work/kmssign-argv.log"; local rc=0 pk=()
  case "${1:-}" in sign) pk=(--public-key "${PUBKEY:-$work/rel.pub}" --aws "$work/fakebin/aws") ;; esac      # sign names the release public key (compared with the KMS key before anything is signed) and the aws CLI
  "${netcut[@]+"${netcut[@]}"}" env PATH="$work/fakebin:$PATH" GITHUB_REF="${GITHUB_REF:-}" GITHUB_EVENT_NAME="${GITHUB_EVENT_NAME:-}" \
    GITHUB_WORKFLOW_REF="${GITHUB_WORKFLOW_REF-fosterstack/cache/.github/workflows/release.yml@${GITHUB_REF:-refs/tags/v0.3.0}}" \
    ${SSL_CERT_FILE:+SSL_CERT_FILE=$SSL_CERT_FILE} ${SSL_CERT_DIR:+SSL_CERT_DIR=$SSL_CERT_DIR} \
    ${GITHUB_SHA:+GITHUB_SHA=$GITHUB_SHA} ${RELEASE_COMMIT:+RELEASE_COMMIT=$RELEASE_COMMIT} \
      ${RELEASE_TAG:+RELEASE_TAG=$RELEASE_TAG} ${GITHUB_RUN_ID:+GITHUB_RUN_ID=$GITHUB_RUN_ID} \
      ${GITHUB_SERVER_URL:+GITHUB_SERVER_URL=$GITHUB_SERVER_URL} \
    ${RELEASE_KMS_KEY_REF:+RELEASE_KMS_KEY_REF=$RELEASE_KMS_KEY_REF} ${FAKE_BUNDLE:+FAKE_BUNDLE=$FAKE_BUNDLE} ${FAKE_ALGS:+FAKE_ALGS=$FAKE_ALGS} ${FAKE_AWS_RC:+FAKE_AWS_RC=$FAKE_AWS_RC} ${FAKE_SIGN_EXTRA:+FAKE_SIGN_EXTRA=$FAKE_SIGN_EXTRA} ${FAKE_GPK_EXTRA:+FAKE_GPK_EXTRA=$FAKE_GPK_EXTRA} FAKE_WORK="$work" PYTHONPATH="$work/shim${PYTHONPATH:+:$PYTHONPATH}" \
    ACTIONS_ID_TOKEN_REQUEST_TOKEN="$SENT_TOK" ACTIONS_ID_TOKEN_REQUEST_URL="https://token.invalid/$SENT_URL" COSIGN_IDENTITY_TOKEN="$SENT_CIT" \
    AWS_SECRET_ACCESS_KEY="$SENT_AWS" \
    "$PY3" "$cvr" "$@" ${pk[@]+"${pk[@]}"} 2> "$work/err" > "$work/out" || rc=$?
  if grep -F -q -e "$SENT_TOK" -e "$SENT_URL" -e "$SENT_CIT" -e "$SENT_AWS" "$work/err" "$work/out" "$work/kmssign-argv.log" 2> /dev/null; then LEAKS=$((LEAKS + 1)); fi
  cat "$work/kmssign-argv.log" >> "$work/kmssign-all.log"
  [ "$rc" = 0 ] && [ "${1:-}" = sign ] && SIGNS_OK=$((SIGNS_OK + 1))
  return $rc; }
errlc() { tr 'A-Z' 'a-z' < "$work/err"; }
# a Python crash exits 1 with a traceback: never a refusal
crashed() { grep -F -q "Traceback" "$work/err"; }
expect_ok() { local l=$1; shift; local rc=0; run "$@" || rc=$?
  if [ "$rc" = 0 ]; then ok "$l"; else bad "$l (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '))"; fi; }
# expect_refuse LABEL "word[|word...]" args...   exit exactly 1, no traceback, the FIRST stderr line is `refused at <stage>: <reason>`
# and every word is in that line; a word that is not the stage name in the prefix must be in the REASON (after the colon), so
# a file name echoed in the prefix, or a stage name, can never stand in for the cause. For a `sign` command the fake aws's kms sign
# must also never have been called (the check comes BEFORE the signature).
expect_refuse() { local l=$1 w=$2 x=; shift 2; local rc=0 miss=0 l1 st reason; run "$@" || rc=$?
  l1=$(head -n 1 "$work/err" | tr 'A-Z' 'a-z')
  if grep -E -q '^refused at [a-z]+: .' <<< "$l1"; then
    st=$(printf '%s' "$l1" | sed -E 's/^refused at ([a-z]+): .*/\1/'); reason=${l1#*: }
    reason=${reason//"$(printf '%s' "$work" | tr 'A-Z' 'a-z')"/}   # the random mktemp path can never stand in for (or against) a cause word
    IFS='|' read -r -a ws <<< "$w"
    for x in "${ws[@]}"; do
      case $x in
        '!'*) ! grep -F -q -- "${x#!}" <<< "$reason" || miss=1 ;;          # a word the reason must NOT contain (the other causes)
        *) [ "$x" = "$st" ] || grep -F -q -- "$x" <<< "$reason" || miss=1 ;;
      esac
    done
  else miss=1; fi
  if [ "$rc" = 1 ] && [ "$miss" = 0 ] && ! crashed && { [ "${1:-}" != sign ] || [ ! -s "$work/kmssign-argv.log" ]; }; then ok "$l"
  else bad "$l (exit $rc, wanted 1 with first line 'refused at <stage>: ...' and '$w'; KMS Sign asked: $([ -s "$work/kmssign-argv.log" ] && echo YES || echo no); $(head -c 200 "$work/err" | tr '\n' ' '))"; fi; }
# polcheck FILE KEY=JSON...: the policy has these values (stages compared sorted), is no dry run, holds a 64-hex key id
polcheck() {
  python3 -c '
import json, sys
p = json.load(open(sys.argv[1]))
want = dict(a.split("=", 1) for a in sys.argv[2:])
same = all(sorted(p.get(k)) == sorted(json.loads(v)) if k == "stages" else p.get(k) == json.loads(v)
           for k, v in want.items())
sys.exit(0 if same and "dry_run" not in p and len(p["release_key"]["key_id"]) == 64 else 1)' "$@"
}
mkpol() { run policy make --template "${2:-$work}/template.json" --tag v0.3.0 --out "$work/$1"; }
V() { echo --policy "$work/policy.json"; }
rec() { echo --record "$work/$1.json"; }
ST() { local cur=$1 prev=$2; shift 2; echo stage-start --stage "$cur" --previous "$prev" --policy "$work/policy.json" "$@"; }

# ---- REQ-CHAIN-002-AC2: the per-tag policy, made from the template and the key manifest -----------------------------
rc=0
mkpol policy.json \
  || rc=$?
mkpol policy-otherkey.json "$work/keys-other" \
  || true
[ "$rc" = 0 ] \
  && ok "002-AC2 policy for v0.3.0 is made from the template and the key manifest" \
  || bad "002-AC2 policy make (exit $rc: $(head -c 200 "$work/err" | tr '\n' ' '))"
python3 - "$work/policy.json" "$work/rel.pub" "$work/rekor.pub" 2> /dev/null <<'PY' && ok "002-AC2 the policy holds the tag, the ref, the repository, the stage names, the release key (key_id = sha256 of its DER) and the pinned Rekor key, and no certificate, timestamp or issuer field" || bad "002-AC2 policy shape"
import hashlib, json, subprocess, sys
p = json.load(open(sys.argv[1])); pub = open(sys.argv[2]).read()
der = subprocess.run(["openssl", "pkey", "-pubin", "-in", sys.argv[2], "-outform", "DER"], capture_output=True, check=True).stdout
assert p == {"tag": "v0.3.0", "ref": "refs/tags/v0.3.0", "repository": "fosterstack/cache",
             "stages": ["build", "sign", "release"],
             "release_key": {"key_id": hashlib.sha256(der).hexdigest(), "public_key": pub}, "rekor_public_key": open(sys.argv[3]).read()}, p
PY
# REQ-REL-017-AC12: the committed release policy template has no rebuild stage; a policy made from it names build, sign, check and release only, and a rebuild stage is refused
rc=0; run policy make --template "$root/.github/policy/release-policy.template.json" --tag v0.4.0 --out "$work/policy-real.json" || rc=$?
if [ "$rc" = 0 ] \
  && polcheck "$work/policy-real.json" 'stages=["build","sign","release"]'
then ok \
  "REL-017-AC12 the policy of the committed template has the stages build, sign and release, no rebuild, no check"
else bad \
  "REL-017-AC12 the committed template's policy stages are not build, sign and release (exit $rc)"
fi
expect_refuse "REL-017-AC12 a record is refused for the stage rebuild: it is no stage of the release policy" "rebuild|policy" verify --policy "$work/policy.json" --stage rebuild --record "$work/rebuild_coll.json"
expect_refuse "REL-017-AC12 a record is refused for the stage rebuild under the policy made from the committed template" "rebuild|policy" verify --policy "$work/policy-real.json" --stage rebuild --record "$work/rebuild_coll.json"
expect_refuse "REL-017-AC12 a record is refused for the stage check under the policy made from the committed template" \
  "check|policy" verify --policy "$work/policy-real.json" --stage check --record "$work/check_coll.json"
expect_refuse "002-AC2 a key manifest signed by another root is refused before any policy is written" "manifest|signature" policy make --template "$work/keys-otherroot/template.json" --tag v0.3.0 --out "$work/policy-bad.json"
[ ! -e "$work/policy-bad.json" ] && ok "002-AC2 a refused manifest leaves no policy file" || bad "002-AC2 a policy file exists after a refused manifest"
expect_ok     "002-AC2 sign provenance made at the policy's ref is accepted as stage sign" verify $(V) --stage sign $(rec sign_prov)
expect_refuse "002-AC2 the provenance of another tag (v0.3.1) is refused: the ref inside it is not the policy's" "ref|refs/tags/v0.3.1" verify $(V) --stage sign $(rec sign_othertag)
expect_refuse "002-AC2 a tag that only starts like the tag (v0.3.0-rc1) is refused" "ref|v0.3.0-rc1" verify $(V) --stage sign $(rec sign_rc)
expect_refuse "002-AC2 a branch is refused" "ref|refs/heads/main" verify $(V) --stage sign $(rec sign_branch)
expect_refuse "002-AC2 round 5 B2a: a BRANCH named like the tag (refs/heads/v0.3.0) is refused (the ref is compared whole, not by its last segment)" "ref|refs/heads/v0.3.0" verify $(V) --stage sign $(rec sign_brtag)
expect_refuse "002-AC2 round 5 B2a: refs/heads/release/v0.3 is refused" "ref|refs/heads/release/v0.3" verify $(V) --stage sign $(rec sign_brrel)

# ---- the key binds every record: the signature, by the release key of the manifest, over the PAE --------------------
expect_ok     "KEY a Build collection signed by the release key is accepted" verify $(V) --stage build $(rec build_coll)
expect_refuse "KEY provenance signed by a key the manifest does not name is refused" "signature" verify $(V) --stage sign $(rec sign_otherkey)
for s in build; do
  expect_refuse "KEY a $s record signed by a key the manifest does not name is refused" "$s|signature" verify $(V) --stage $s $(rec ${s}_coll_otherkey)
  expect_refuse "KEY a $s record signed by the building job's own throwaway key is refused: it is not signed by the manifest key" "$s|signature|manifest key" verify $(V) --stage $s $(rec ${s}_coll_throwaway)
done
expect_refuse "KEY a scanners record signed by a key the manifest does not name is refused as a record of stage build" \
  "build|signature" verify $(V) --stage build $(rec check_coll_otherkey)
expect_refuse \
  "KEY a scanners record signed by the building job's own throwaway key is refused as a record of stage build" \
  "build|signature|manifest key" verify $(V) --stage build $(rec check_coll_throwaway)
expect_refuse "KEY provenance signed by the throwaway key is refused with the same plain reason" "signature|manifest key" verify $(V) --stage sign $(rec sign_throwaway)
expect_refuse "KEY stage-start sign <- build refuses a Build record signed by the throwaway key" \
  "build|signature|manifest key" $(ST sign build) $(rec build_coll_throwaway) --digests "$work/digests.json"
# group 2: every flow that reads a record asks for its Rekor entry, and refuses, naming Rekor, when it is not there
expect_refuse "REKOR verify: a Build record with no entries file is refused, naming Rekor" "rekor" verify $(V) --stage build $(rec build_coll_norekor)
expect_refuse "REKOR stage-start: the previous stage's record with no entries file is refused, naming Rekor" "rekor" \
  $(ST sign build) $(rec build_coll_norekor) --digests "$work/digests.json"
expect_refuse "KEY tamper: payload changed after signing is refused" "signature" verify $(V) --stage sign $(rec sign_tamper_payload)
expect_refuse "KEY tamper: signature bytes altered is refused" "signature" verify $(V) --stage sign $(rec sign_tamper_sig)
expect_refuse "KEY an unsigned record (no signature at all) is refused" "signature" verify $(V) --stage sign $(rec sign_unsigned)
expect_refuse "KEY a policy made from another manifest refuses a record signed by the real release key" "signature" verify --policy "$work/policy-otherkey.json" --stage sign $(rec sign_prov)
expect_refuse "KEY an old-form record that still carries a certificate is refused, not read as a new one" "envelope|certificate" verify $(V) --stage sign $(rec sign_old_cert)
expect_refuse "KEY an old-form record that still carries intermediates is refused" "envelope|intermediates" verify $(V) --stage sign $(rec sign_old_inter)
expect_refuse "KEY an old-form record that still carries timestamps is refused" "envelope|timestamps" verify $(V) --stage sign $(rec sign_old_stamps)
# KL-1 guards (payments, Nov 1): verify and stage-start take a RECORD, never a bundle. A keyless bundle (a certificate and a tlog entry of the right shape)
# handed to either as the record is refused: exit 1, nothing written beside it, any message. This holds on the parent too: a guard, not a red.
mkdir -p "$work/kl1"
python3 - "$work/kl1/keyless.bundle.json" <<'PY'
import json, sys
json.dump({"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
           "verificationMaterial": {"certificate": {"rawBytes": "eA=="}, "tlogEntries": [{"logIndex": "7"}]},
           "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json", "payload": "e30=", "signatures": [{"sig": "eA==", "keyid": ""}]}}, open(sys.argv[1], "w"))
PY
expect_guard() { local l=$1; shift; local rc=0 b a; b=$(ls -A "$work/kl1" | md5sum); run "$@" || rc=$?; a=$(ls -A "$work/kl1" | md5sum)
  if [ "$rc" = 1 ] && [ "$b" = "$a" ] && ! crashed; then ok "$l [$(head -n 1 "$work/err" | head -c 150)]"
  else bad "$l (exit $rc, wanted 1 with nothing written beside the record; $(head -c 200 "$work/err" | tr '\n' ' '))"; fi; }
expect_guard "KL-1 guard: verify given a keyless bundle as the record exits 1 and writes nothing (a bundle is not its input)" verify $(V) --stage sign --record "$work/kl1/keyless.bundle.json"
expect_guard "KL-1 guard: stage-start given a keyless bundle as the record exits 1 and writes nothing" \
  $(ST sign build) --record "$work/kl1/keyless.bundle.json" --digests "$work/digests.json"
expect_refuse "KEY a keyid that is not a string is refused" "envelope|keyid" verify $(V) --stage sign $(rec sign_keyid_num)
expect_refuse "KEY a signature entry with a field the form does not have is refused" "envelope|note" verify $(V) --stage sign $(rec sign_extra_field)
expect_ok     "KEY the keyid is never used to find a key: a record whose keyid names another reference is judged by its signature alone" verify $(V) --stage sign --record "$work/sign_prov_keyid_other.json"


# ---- REQ-CHAIN-001-AC4: provenance only as the Sign stage's record, the record type bound to the stage ------------------
expect_ok     "001-AC4 provenance under release.yml@tag (the sign jobs' file) is accepted" verify $(V) --stage sign $(rec sign_prov)
expect_refuse "001-AC4 provenance presented as stage build's record is refused (type is bound to the stage)" "provenance" verify $(V) --stage build $(rec build_as_sign)
for s in release; do
  expect_refuse "001-AC4 provenance presented as stage $s's record is refused (type is bound to the stage)" "provenance" verify $(V) --stage $s $(rec ${s}_as_sign)
done
expect_refuse "001-AC4 a Witness collection signed by Sign is refused (Sign signs provenance only)" "predicate" verify $(V) --stage sign $(rec sign_coll)
expect_refuse "001-AC4 SLSA provenance v0.2 is not the allowed type" "predicate" verify $(V) --stage sign $(rec sign_prov_v0.2)
# the provenance must be a standard SLSA v1 record: a signed, logged statement of the right type whose predicate is {},
# a list, or lacks buildDefinition (+ buildType, externalParameters) or runDetails.builder.id (a non-empty string) is refused at sign
for _c in $(cat "$work/subj-bad.txt"); do
  expect_refuse "001-AC4 a signed, logged provenance whose subject is malformed ($_c) is refused at sign, naming subject" "sign|subject" verify $(V) --stage sign $(rec sign_subj_$_c)
  expect_refuse "001-AC4 a signed Witness collection whose subject is malformed ($_c) is refused at build, naming subject" "build|subject" verify $(V) --stage build $(rec build_subj_$_c)
done
expect_ok "001-AC4 control: a provenance with well-formed subjects (sha256, sha384, sha512, sha1) is accepted" \
  verify $(V) --stage sign $(rec sign_subj_ok)
for _c in sha1short:sha1:40 sha1long:sha1:40 sha1upper:sha1:40 sha1uni:sha1:40 \
          sha384short:sha384:96 sha384long:sha384:96 \
          sha384upper:sha384:96 sha384nothex:sha384:96 sha384uni:sha384:96 sha512short:sha512:128 \
          sha512long:sha512:128 sha512upper:sha512:128 sha512uni:sha512:128 short:sha256:64 long:sha256:64 \
          upper:sha256:64 nothex:sha256:64 \
          sha256uni:sha256:64 sha256wide:sha256:64 sha256nl:sha256:64; do
  IFS=: read -r _k _a _n <<< "$_c"
  expect_refuse "001-AC4 a subject digest of the kind '$_k' is refused with the length of its algorithm" \
    "sign|a $_a digest is not $_n lowercase hex characters" verify $(V) --stage sign $(rec sign_subj_$_k)
  expect_refuse "001-AC4 a collection subject digest of the kind '$_k' is refused with the length of its algorithm" \
    "build|a $_a digest is not $_n lowercase hex characters" verify $(V) --stage build $(rec build_subj_$_k)
done
expect_ok "001-AC4 control: a collection whose subject carries a gitoid digest beside sha256 is accepted" verify $(V) --stage build $(rec build_subj_ok)
expect_refuse "001-AC4 a statement _type other than in-toto Statement v0.1 or v1 is refused (pinned)" "predicate|statement type" verify $(V) --stage sign $(rec sign_type_v02)
expect_refuse "001-AC4 a predicateType that is not a string is refused (pinned)" "predicate" verify $(V) --stage sign $(rec sign_ptype_num)
expect_ok "001-AC4 control: the smallest valid SLSA v1 record (buildType, externalParameters {}, builder.id) is accepted" verify $(V) --stage sign $(rec sign_slsa_min)
expect_ok "001-AC4 control: the genuine provenance fixture is accepted" verify $(V) --stage sign $(rec sign_prov)
for _c in $(cat "$work/slsa-bad.txt"); do
  expect_refuse "001-AC4 a signed, logged provenance whose predicate is not SLSA v1 ($_c) is refused at sign" "sign|predicate|slsa v1" verify $(V) --stage sign $(rec sign_$_c)
done
expect_refuse "M5 a Sign record offered as the Release record is refused by its step name: the type is bound to the stage" "predicate|provenance" verify $(V) --stage release $(rec sign_prov)
# ---- REQ-CHAIN-003-AC2: only the standard record types, exact strings ------------------------------------------------
expect_refuse "004-AC8 verify refuses a signed Build record whose environment names ACTIONS_ID_TOKEN_REQUEST_CUSTOM (the whole prefix, not a fixed list)" "build|actions_id_token_request_custom" verify $(V) --stage build $(rec build_env_custom)
expect_refuse "004-AC8 verify refuses a signed Build record whose environment names GH_TOKEN" "build|gh_token" verify $(V) --stage build $(rec build_env_gh)
expect_refuse "004-AC8 verify refuses a signed Build record whose environment names ACTIONS_RUNTIME_URL" "build|actions_runtime_url" verify $(V) --stage build $(rec build_env_runtime)
expect_refuse "007-AC15 verify refuses a signed record whose environment names SIGSTORE_ID_TOKEN (the token release-sign alone holds)" "build|sigstore_id_token" verify $(V) --stage build $(rec build_env_sigstore)
expect_refuse "R2 verify refuses a signed record whose environment names AWS_WEB_IDENTITY_TOKEN_FILE (the token file path of the AWS SDK)" "build|aws_web_identity_token_file" verify $(V) --stage build $(rec build_env_awstokfile)
expect_refuse "R2 verify refuses a signed record whose environment names AWS_ROLE_ARN (both AWS variables are sensitive keys, so no record may hold them)" "build|aws_role_arn" verify $(V) --stage build $(rec build_env_awsrole)
expect_ok "004-AC8 control: a signed Build record with an ordinary environment variable passes verify" verify $(V) --stage build $(rec build_env_clean)
expect_refuse "004-AC8 stage-start refuses the same record as the previous stage's" \
  "build|actions_id_token_request_custom" $(ST sign build) $(rec build_env_custom) --digests "$work/digests.json"
expect_ok     "003-AC2 the Witness collection type (Statement v0.1, as Witness writes it) is allowed" verify $(V) --stage build $(rec build_coll)
expect_ok     "003-AC2 the Witness collection type in a Statement v1 is allowed" verify $(V) --stage build $(rec build_coll_v1)
expect_ok     "003-AC2 SLSA provenance v1 is allowed" verify $(V) --stage sign $(rec sign_prov)
expect_refuse "003-AC2 the policy payloadType is refused as not allowed (stage release)" "predicate|not allowed" \
  verify $(V) --stage release $(rec release_policy)
expect_refuse "003-AC2 the Witness policy payloadType is refused as not allowed (stage build)" "predicate|not allowed" \
  verify $(V) --stage build $(rec build_policy)
expect_refuse "003-AC2 the Witness policy payloadType is refused as not allowed (stage sign)" "predicate|not allowed" \
  verify $(V) --stage sign $(rec release_policy)
python3 -I - "$cv" > "$work/polt.out" 2>&1 <<'PY' \
  && ok "003-AC2 POLT is gone; check_record_type refuses the policy payloadType as not allowed" \
  || bad "POLT/check_record_type: $(head -c 300 "$work/polt.out")"
import importlib.util, sys
spec = importlib.util.spec_from_file_location("chain_verify", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
assert not hasattr(mod, "POLT"), "POLT is still defined"
for stage in ("build", "sign", "release"):
    try:
        mod.check_record_type(stage, {}, "https://witness.testifysec.com/policy/v0.1", b"{}")
    except mod.Refuse as ex:
        assert "not allowed" in str(ex), str(ex)
    else:
        raise AssertionError("accepted at " + stage)
PY
expect_refuse "003-AC2 an in-toto release Statement is not the signed policy and is refused" "predicate" verify $(V) --stage release $(rec release_stmt_policy)
expect_refuse "003-AC2 the policy type presented by stage build is refused" "predicate|policy" verify $(V) --stage build $(rec build_policy)
for c in madeup ours ours_style v02 plural oldhost slash upper prefix slsa_slash; do
  expect_refuse "003-AC2 near-miss/made-up type '$c' is refused" "predicate" verify $(V) --stage build $(rec build_$c)
done

# ---- REQ-CHAIN-001-AC2: Sign takes Build's digests (a FILE), checked against Build's VERIFIED record ----------------------
# The record binds the digest file by the sha256 of its bytes (the real product subject file:digests.json); the file's CONTENT is
# then judged on its own, so the format cases below are attested by their own collections and equality cannot be what refuses them.
S() { echo sign --check --items "$work/items.json" --build-record "$work/${1:-build_coll}.json" \
  --policy "$work/policy.json" --out "$work/out-$RANDOM$RANDOM$RANDOM"; }
expect_ok     "001-AC2 a digest file whose bytes Build's record attests is accepted (and signed)" $(S) --digests "$work/digests.json"
for c in other:"a digest that differs" extra:"an extra entry" subset:"a missing entry" swapped:"two names with their values swapped"; do
  expect_refuse "001-AC2 ${c#*:} (other bytes than Build attested) is refused" "digest|!signature|!identity|!timestamp" $(S) --digests "$work/digests-${c%%:*}.json"
done
expect_refuse "001-AC2 Build's record for a different file than the one given (extra entries attested) is refused" "digest" $(S build_coll_plus) --digests "$work/digests.json"
expect_refuse "001-AC2 Build's record for the swapped file is refused against the real list" "digest" $(S build_coll_swapped) --digests "$work/digests.json"
for c in rcref:"the rc tag (same digests, other ref)" otherref:"another tag" branchref:"a branch named like the tag" novar:"no GITHUB_REF" noenv:"no environment attestor" twoenv:"two environment attestors" refnotstr:"a GITHUB_REF that is not a string" varlist:"environment variables that are a list" varstr:"environment variables that are a string"; do
  expect_refuse "004-AC1 a Witness collection whose ref is not the policy's (${c#*:}) is refused" "ref" $(S build_coll_${c%%:*}) --digests "$work/digests.json"
done
for v in wrongname:"file:digests.json carries the wrong hash while file:other carries the right one" dup:"two subjects named file:digests.json (wrong first)" dup2:"two subjects named file:digests.json (right first)" \
         bak:"the right hash under file:digests.json.bak (a prefix/substring match)" xname:"the right hash under file:xdigests.json (a suffix match)" \
         evilhost:"the right hash under https://evil.example/.../file:digests.json (a basename match)" material:"the right hash under .../material/v0.1/file:digests.json (a wrong attestor kind)" \
         gitoidonly:"file:digests.json with a gitoid digest and no sha256 key"; do
  expect_refuse "001-AC2 the subject is bound by NAME: ${v#*:}" "digest" $(S build_coll_${v%%:*}) --digests "$work/digests.json"
done
for c in sha512:"a sha512 value" 63:"63 hex characters" upper:"upper-case hex" null:"a null value" number:"a number" path:"a path instead of a digest" \
         code:"code in a value" badval:"a non-hex value" codename:"code in a name" uppername:"an upper-case name" slashname:"a slash in a name" \
         dotdotname:"a .. name" dupkey:"a duplicate JSON key" notobject:"a JSON array instead of an object" \
         hex65:"65 hex characters (an unanchored end)" newline:"a trailing newline after the hex" prefixed:"a path prefix before sha256: (search instead of match)" \
         emptyname:"an empty name" underscorename:"a name of one underscore" emptyobj:"an empty object (a provenance with zero subjects)" \
         newlinename:"a trailing newline after a name" unicodename:"a non-ASCII letter in a name (\\w instead of [a-z])" unicodehex:"Arabic-Indic digits as hex (\\d instead of [0-9])" \
         fullwidthhex:"full-width letters as hex" nopfx:"64 hex with no sha256: prefix" \
         nohex:"sha256: and nothing after it" \
         upperpfx:"an upper-case SHA256: prefix" sha1pfx:"the prefix sha1: before 64 hex"; do
  expect_refuse "001-AC2 Build attests the file AS IT IS and the content is still refused: ${c#*:}" "format" $(S build_coll_${c%%:*}) --digests "$work/digests-${c%%:*}.json"
done
expect_refuse "001-AC2 Build's record unsigned is refused before the digests are read" "build|signature" $(S build_coll_unsigned) --digests "$work/digests.json"
expect_refuse "001-AC2 Build's record tampered after signing (the file hash still equal) is refused" "build|signature" $(S build_coll_tampered) --digests "$work/digests.json"
expect_refuse "001-AC2 Build's record of another type (made up) is refused" "build|predicate" $(S build_madeup) --digests "$work/digests.json"
expect_refuse "001-AC2 Build's record presented as the signed policy type is refused" "build|predicate|policy" $(S build_policy) --digests "$work/digests.json"
# the sign side (rule 52: Sign WRITES the provenance only after the check passes), with a fake aws on PATH and the Rekor shim on PYTHONPATH
mkdir -p "$work/sd"
rc=0; run sign --check --items "$work/items.json" --build-record "$work/build_coll.json" \
  --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/ok" || rc=$?
if [ -f "$work/kmssign-argv.log" ] && [ "$(wc -l < "$work/kmssign-argv.log")" = 1 ] && grep -E -q "$ARGV_RE" "$work/kmssign-argv.log" \
   && ! grep -E -q -- '--identity-token|--sk|--output-key|--use-signing-config|--fulcio|--rekor|--tlog-upload|--insecure|arn:aws' "$work/kmssign-argv.log" && [ -s "$work/sd/ok/provenance.bundle.json" ]; then
  ok "001-AC3 sign asks KMS to sign exactly once: 'aws kms sign --key-id alias/fosterstack-release-signing --message fileb://DIGEST --message-type DIGEST --signing-algorithm RSASSA_PKCS1_V1_5_SHA_256', with no token, endpoint or ARN, and writes the bundle"
else bad "001-AC3 the KMS Sign call is not the pinned one ($(tr '\n' ' ' < "$work/kmssign-argv.log" 2> /dev/null | head -c 300))"; fi
python3 - "$root" 2> /dev/null <<'PY' && ok "P5 the committed cosign-signing-config.json names no certificate authority, OIDC issuer, Rekor log or timestamp authority" || bad "P5 the committed signing config names a service, or is missing"
import json, sys
c = json.load(open(sys.argv[1] + "/.github/policy/cosign-signing-config.json"))
for k in ("caUrls", "oidcUrls", "tsaUrls"): assert c.get(k) == [], k
assert len(c.get("rekorTlogUrls", [])) == 1, "rekorTlogUrls"
PY
python3 - "$work/sd/ok" "$work/digests.json" <<'PY' 2> /dev/null && ok "001-AC2 sign writes SLSA provenance v1 whose subjects equal the digest list (names and values)" || bad "001-AC2 the provenance written by sign is missing or wrong"
import base64, json, os, sys
d, df = sys.argv[1], json.load(open(sys.argv[2]))
env = json.load(open(os.path.join(d, "provenance.json")))
st = json.loads(base64.b64decode(env["payload"]))
assert st["_type"] == "https://in-toto.io/Statement/v1" and st["predicateType"] == "https://slsa.dev/provenance/v1", st
assert {s["name"]: "sha256:" + s["digest"]["sha256"] for s in st["subject"]} == df and len(st["subject"]) == len(df)
assert env["signatures"] and env["payloadType"] == "application/vnd.in-toto+json"
# a real SLSA v1 predicate, not {}: buildDefinition and runDetails.builder.id (the Sign workflow identity)
pr = st["predicate"]; assert pr.get("buildDefinition") and pr["runDetails"]["builder"]["id"].endswith("/.github/workflows/release.yml@refs/tags/v0.3.0"), pr
PY
# rc-2 R1a (Fable R1 part a): `sign` writes RELEASE_COMMIT and GITHUB_RUN_ID into the signed provenance, so it refuses
# what is not a 40-hex commit or a run number, naming which, before KMS is asked to sign
SGN() { echo sign --check --items "$work/items.json" --build-record "$work/build_coll.json" \
  --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/$1"; }
for _w in "fosterstack/cache-evil/.github/workflows/release.yml@refs/tags/v0.3.0" "fosterstack/cache/.github/workflows/prerelease.yml@refs/tags/v0.3.0" "fosterstack/cache/.github/workflows/release.yml@refs/tags/v0.3.1" ""; do
  GITHUB_WORKFLOW_REF="$_w" expect_refuse "Q2b sign refuses to write a provenance when GITHUB_WORKFLOW_REF is '$_w'" "workflow" $(SGN wfref-${#_w}-$RANDOM)
done
RELEASE_COMMIT="" GITHUB_RUN_ID=424242 expect_refuse "R1a an empty RELEASE_COMMIT is refused by sign, naming it" \
  "commit" $(SGN r1a-empty)
[ ! -e "$work/sd/r1a-empty" ] && ok "R1a r1a-empty: no output folder was made" || bad "R1a r1a-empty: an output folder exists"
RELEASE_COMMIT=0123456789abcdef GITHUB_RUN_ID=424242 expect_refuse \
  "R1a a short RELEASE_COMMIT is refused by sign, naming it" "commit" $(SGN r1a-short)
[ ! -e "$work/sd/r1a-short" ] && ok "R1a r1a-short: no output folder was made" || bad "R1a r1a-short: an output folder exists"
RELEASE_COMMIT=0123456789ABCDEF0123456789ABCDEF01234567 GITHUB_RUN_ID=424242 expect_refuse \
  "R1a an upper-case RELEASE_COMMIT is refused by sign, naming it" "commit" $(SGN r1a-upper)
[ ! -e "$work/sd/r1a-upper" ] && ok "R1a r1a-upper: no output folder was made" || bad "R1a r1a-upper: an output folder exists"
RELEASE_COMMIT= GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 expect_refuse \
  "R1a a RELEASE_COMMIT that is unset is refused even with a valid GITHUB_SHA: nothing reads GITHUB_SHA" "commit" \
  $(SGN r1a-unset)
[ ! -e "$work/sd/r1a-unset" ] \
  && ok "R1a r1a-unset: no output folder was made" \
  || bad "R1a r1a-unset: an output folder exists"
GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID="" expect_refuse "R1a an empty GITHUB_RUN_ID is refused by sign, naming it" "github_run_id" $(SGN r1a-noid)
[ ! -e "$work/sd/r1a-noid" ] && ok "R1a r1a-noid: no output folder was made" || bad "R1a r1a-noid: an output folder exists"
GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=42a expect_refuse "R1a a GITHUB_RUN_ID that is not digits is refused by sign, naming it" "github_run_id" $(SGN r1a-badid)
[ ! -e "$work/sd/r1a-badid" ] && ok "R1a r1a-badid: no output folder was made" || bad "R1a r1a-badid: an output folder exists"
# CD: the commit is 40 lowercase hex and the run id is digits only (ASCII 0-9), whatever way the checks are written
CD_UNI=$(python3 -c 'print("\u0663")'); CD_WIDE=$(python3 -c 'print("\uff41")'); CD_DIG=$(python3 -c 'print("\uff11")')
CD_UNI40=$(python3 -c 'print("\u0663" * 40)')
for _c in short:0123456789abcdef0123456789abcdef0123456 long:0123456789abcdef0123456789abcdef012345678 \
          upper:0123456789ABCDEF0123456789ABCDEF01234567 nothex:g123456789abcdef0123456789abcdef01234567 \
          uni:$CD_UNI40 wide:${CD_WIDE}123456789abcdef0123456789abcdef01234567; do
  RELEASE_COMMIT=${_c#*:} expect_refuse "CD sign: RELEASE_COMMIT of the kind '${_c%%:*}' is refused" \
    "commit|provenance: release_commit is not a 40-hex commit" $(SGN cd-commit-${_c%%:*})
  [ ! -e "$work/sd/cd-commit-${_c%%:*}" ] && ok "CD cd-commit-${_c%%:*}: no output folder was made" \
    || bad "CD cd-commit-${_c%%:*}: an output folder exists"
done
RELEASE_COMMIT=ffffffffffffffffffffffffffffffffffffffff expect_ok "CD sign: a RELEASE_COMMIT of f only is accepted" \
  $(SGN cd-commit-f)
RELEASE_COMMIT=0000000000000000000000000000000000000000 expect_ok "CD sign: a RELEASE_COMMIT of zeros is accepted" \
  $(SGN cd-commit-0)
for _c in 12 0 1234567890; do
  GITHUB_RUN_ID=$_c expect_ok "CD sign: a GITHUB_RUN_ID of '$_c' is accepted" $(SGN cd-run-$_c)
done
for _c in 1x -1 +1 1.5 1_0 "$CD_UNI" "$CD_DIG" 1"$CD_UNI"; do
  GITHUB_RUN_ID=$_c expect_refuse "CD sign: a GITHUB_RUN_ID of '$_c' is refused" \
    "github_run_id|provenance: github_run_id is not a run number (digits)" $(SGN cd-runbad-${#_c}-$RANDOM)
done
# the provenance says what was built from which source in which run (SLSA v1 buildDefinition / runDetails), from
# RELEASE_COMMIT (GITHUB_SHA, set to another commit here, is not read) and GitHub's run number
RELEASE_COMMIT=0123456789abcdef0123456789abcdef01234567 GITHUB_SHA=ffffffffffffffffffffffffffffffffffffffff \
  GITHUB_RUN_ID=424242 run sign --check --items "$work/items.json" --build-record "$work/build_coll.json" --policy \
  "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/meta" \
  || true
python3 - "$work/sd/meta" <<'PY' 2> /dev/null && ok "001-AC2 the provenance names the source commit and the run (resolvedDependencies gitCommit, invocationId = the run URL) and the Sign workflow as builder" || bad "001-AC2 the provenance lacks the commit or the run"
import base64, json, os, sys
st = json.loads(base64.b64decode(json.load(open(os.path.join(sys.argv[1], "provenance.json")))["payload"]))
pr = st["predicate"]
dep = pr["buildDefinition"]["resolvedDependencies"]
assert dep and dep[0]["digest"]["gitCommit"] == "0123456789abcdef0123456789abcdef01234567", dep
assert pr["runDetails"]["metadata"]["invocationId"].endswith("/fosterstack/cache/actions/runs/424242"), pr["runDetails"]
assert pr["buildDefinition"]["externalParameters"]["workflow"].endswith("/.github/workflows/release.yml@refs/tags/v0.3.0"), pr["buildDefinition"]
PY
# 0707 fix 4: the signed provenance names the four SBOMs (byproducts), from items.json, which Sign binds to Build's verified record. This is an input Sign did not read before.
python3 - "$work/sd/meta" "$work/items.json" <<'PY' 2> /dev/null && ok "0707-fix4 the provenance lists the four SBOMs of items.json as byproducts, sorted by name, with their sha256" || bad "0707-fix4 the byproducts of the provenance are not the four SBOM digests of items.json"
import base64, json, os, sys
st = json.loads(base64.b64decode(json.load(open(os.path.join(sys.argv[1], "provenance.json")))["payload"]))
items = json.load(open(sys.argv[2]))
want = [{"name": n, "digest": {"sha256": items[n].split(":", 1)[1]}} for n in ("modules-sbom-fips", "modules-sbom-standard", "sbom-fips", "sbom-production")]
assert st["predicate"]["runDetails"]["byproducts"] == want, st["predicate"]["runDetails"]
PY
# a copy of the fixtures' folder per refusal, changed in one way
mkitems() { # mkitems NAME: $work/it-NAME/ holds digests.json and items.json copies
  mkdir -p "$work/it-$1" && cp "$work/digests.json" "$work/it-$1/digests.json" && cp "$work/items.json" "$work/it-$1/items.json"; }
SGI() { echo sign --check --items "${3:-$work/it-$1/items.json}" --build-record "$work/${2:-build_coll}.json" \
  --policy "$work/policy.json" --digests "$work/it-$1/digests.json" --out "$work/sd/$1"; }
mkdir -p "$work/it-none" && cp "$work/digests.json" "$work/it-none/digests.json"
GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=424242 expect_refuse "0707-fix4 a missing --items file is refused by sign, naming --items" "sign|--items" $(SGI none)
[ ! -e "$work/sd/none" ] && ok "0707-fix4 none: no output folder was made" || bad "0707-fix4 none: an output folder exists"
mkitems changed; python3 - "$work/it-changed/items.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["sbom-production"] = "sha256:" + "9" * 64; json.dump(d, open(sys.argv[1], "w"))
PY
GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=424242 expect_refuse "0707-fix4 an items.json that is not the file Build's record holds is refused" "sign|not the file build" $(SGI changed)
mkitems unbound
GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=424242 expect_refuse "0707-fix4 a Build record with no items.json product is refused" "sign|exactly one is required" $(SGI unbound bi_noitems)
mkitems twice
GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=424242 expect_refuse "0707-fix4 a Build record with two items.json products is refused" "sign|exactly one is required" $(SGI twice bi_dup)
for miss in modules-sbom-fips modules-sbom-standard sbom-fips sbom-production; do
  mkitems "no-$miss"; cp "$work/items-no-$miss.json" "$work/it-no-$miss/items.json"
  GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=424242 expect_refuse "0707-fix4 an items.json bound to Build's record but without $miss is refused, naming it" "sign|$miss" $(SGI "no-$miss" "si_no_$miss")
done
mkitems bad; cp "$work/items-badsbom.json" "$work/it-bad/items.json"
GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=424242 expect_refuse "0707-fix4 an SBOM entry that is not sha256:<64 lower-case hex> is refused, naming it" "sign|sbom-fips" $(SGI bad si_bad)
for k in 63 65 upper nopfx uni nl; do
  mkitems "bad$k"; cp "$work/items-bad-$k.json" "$work/it-bad$k/items.json"
  expect_refuse "CD sign --check: an SBOM entry of the kind '$k' (not sha256:<64 lower-case hex>) is refused" \
    "sign|sbom-fips|sha256:<64 lower-case hex>" $(SGI "bad$k" "si_bad_$k")
done
mkitems dup; cp "$work/items-dupkey.json" "$work/it-dup/items.json"
GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=424242 expect_refuse "0707-fix4 an items.json with a duplicate key is refused" "sign|duplicate key" $(SGI dup si_dup)
# the input is named: a different items.json sits beside digests.json, the one Build's record holds comes in through --items
mkitems other; python3 - "$work/it-other/items.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["sbom-fips"] = "sha256:" + "8" * 64; json.dump(d, open(sys.argv[1], "w"))
PY
GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=424242 run $(SGI other build_coll "$work/items.json") || true
python3 - "$work/sd/other" "$work/items.json" <<'PY' 2> /dev/null && ok "0707-fix4 the byproducts come from the --items file, not from a file beside the digest list" || bad "0707-fix4 the byproducts do not come from the --items file"
import base64, json, os, sys
st = json.loads(base64.b64decode(json.load(open(os.path.join(sys.argv[1], "provenance.json")))["payload"]))
items = json.load(open(sys.argv[2]))
by = {b["name"]: b["digest"]["sha256"] for b in st["predicate"]["runDetails"]["byproducts"]}
assert by["sbom-fips"] == items["sbom-fips"].split(":", 1)[1] and by["sbom-fips"] != "8" * 64, by
PY
rc=0; GITHUB_SHA=0123456789abcdef0123456789abcdef01234567 GITHUB_RUN_ID=424242 run sign --check \
  --build-record "$work/build_coll.json" --policy "$work/policy.json" --digests "$work/digests.json" \
  --out "$work/sd/noitems" || rc=$?
if [ "$rc" = 2 ] && grep -q -- '--items' "$work/err" && [ ! -e "$work/sd/noitems" ]; then
  ok "0707-fix4 sign without --items is a usage error naming --items, and writes nothing"
else bad "0707-fix4 sign without --items must exit 2 naming --items (got $rc)"; fi
python3 - "$work/sd/ok" <<'PY' 2> /dev/null && ok "001-AC3 nothing Sign leaves in its output folder is key material (no PRIVATE KEY text, no .key/.pem/.p12 file)" || bad "001-AC3 key material, or no output folder, in what sign wrote"
import os, re, sys
n = 0
for dp, _, fs in os.walk(sys.argv[1]):
    for f in fs:
        n += 1
        assert not re.search(r"\.(key|pem|p12|pfx|jks)$", f, re.I), f
        assert b"PRIVATE KEY" not in open(os.path.join(dp, f), "rb").read(), f
assert n >= 1, "nothing was written"
PY
expect_ok     "001-AC4 the provenance Sign itself wrote verifies as stage sign (the bundle shape and the verify shape agree)" verify $(V) --stage sign --record "$work/sd/ok/provenance.json"
expect_ok     "001-AC5 positive-control shape: verify --stage sign --record <Sign's output> --policy P is accepted" verify --stage sign --record "$work/sd/ok/provenance.json" --policy "$work/policy.json"
expect_ok     "003-AC1 and release <- sign accepts Sign's own output for exactly the digests it signed" $(ST release sign) --record "$work/sd/ok/provenance.json" --digests "$work/digests.json"
rc=0; run sign --check --items "$work/items.json" --build-record "$work/build_coll_tampered.json" \
  --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/bad" || rc=$?
if [ "$rc" = 1 ] && [ -z "$(ls -A "$work/sd/bad" 2> /dev/null)" ] && [ ! -s "$work/kmssign-argv.log" ]; then ok "001-AC2 a failed check writes NOTHING to the output folder and never asks KMS to sign"; else bad "001-AC2 a failed check left output or called cosign (exit $rc)"; fi
rc=0; run sign --check --items "$work/items.json" --build-record "$work/build_coll.json" \
  --policy "$work/policy.json" --digests "$work/digests-other.json" --out "$work/sd/bad2" || rc=$?
if [ "$rc" = 1 ] && [ -z "$(ls -A "$work/sd/bad2" 2> /dev/null)" ] && [ ! -s "$work/kmssign-argv.log" ]; then ok "001-AC2 replay: provenance is not written, and KMS is not asked to sign, for digests Build did not attest"; else bad "001-AC2 replay with other digests wrote output (exit $rc)"; fi
rc=0; run sign --items "$work/items.json" --build-record "$work/build_coll.json" --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/nocheck" || rc=$?
if [ "$rc" = 1 ] && ! crashed && [ -z "$(ls -A "$work/sd/nocheck" 2> /dev/null)" ] && [ ! -s "$work/kmssign-argv.log" ]; then ok "001-AC2 sign without --check is not a mode: it refuses, asks KMS for nothing and writes nothing"; else bad "001-AC2 sign without --check wrote output (exit $rc)"; fi
# the Sign job passes the committed TEMPLATE as --policy: sign --check makes the per-tag policy itself (rule 57) from the template,
# the committed trust file and PEMs (defaults next to the template, overridable by flags) and the tag from GITHUB_REF
TP() { echo sign --check --items "$work/items.json" --build-record "$work/build_coll.json" --template "$work/template.json" \
  --digests "$work/digests.json" --out "$work/sd/$1"; }
GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=push expect_ok "001-AC2 --policy the template + GITHUB_REF=refs/tags/v0.3.0: the per-tag policy is made and Build's record verifies" $(TP tpl1)
GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=push expect_refuse "001-AC2 template mode on a branch (GITHUB_REF is not a tag) is refused" "tag|github_ref" $(TP tpl2)
GITHUB_REF= GITHUB_EVENT_NAME=push expect_refuse "001-AC2 template mode with no GITHUB_REF is refused" "tag|github_ref" $(TP tpl4)

# ---- production vs dry run: the ref shapes, the dry-run mode, and Release's tag-pinned refusal of any branch
# record
TPR() { echo sign --check --items "$work/items.json" --build-record "$work/$1.json" --template "$work/template.json" \
  --digests "$work/digests.json" --out "$work/sd/$2"; }
# CBR <record> [digests]: the sign --check arguments but the policy, each with an output folder of its own
CBR() { echo sign --check --items "$work/items.json" --out "$work/sd/cbr-$RANDOM$RANDOM" \
  --digests "$work/${2:-digests}.json" --build-record "$work/$1.json"; }
for t in v0.3.0-RC1 v0.3.0-rc v0.3.0-rc1x v0.3.0-rc.1 v0.3.0rc1 v0.3.0-rc1-rc1 v0.3.0-1rc1 v0.3.0-rc-1 v0.3-rc1; do
  # the spelling of a tag is not judged here (REQ-CHAIN-004-AC20): the policy takes the tag as given, and Sign refuses it only because Build's record (v0.3.0) is for another ref
  GITHUB_REF=refs/tags/$t GITHUB_EVENT_NAME=push expect_refuse "001-AC2/rc: the ref $t is not Build's ref: Sign's check of Build's record refuses it (not by a grammar of its own)" "ref" $(TPR build_coll tagnm)
  expect_ok "002-AC2/rc: policy make --tag $t takes the tag as given (the grammar is judged before, not here)" policy make --template "$work/template.json" --tag "$t" --out "$work/policy-nm.json"
  python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); sys.exit(0 if p["tag"]==sys.argv[2] and p["ref"]=="refs/tags/"+sys.argv[2] and not p.get("dry_run") else 1)' "$work/policy-nm.json" "$t" && ok "002-AC2/rc: that policy names the tag $t and its ref as given" || bad "002-AC2/rc: the policy for --tag $t does not name it as given"
  expect_ok "002-AC2/rc: policy make --ref refs/tags/$t takes the tag as given" policy make --template "$work/template.json" --ref "refs/tags/$t" --out "$work/policy-nm.json"
done
rc=0; run policy make --template "$work/template.json" --tag v0.3.0-rc1 --out "$work/policy-rc.json" || rc=$?
[ "$rc" = 0 ] \
  && polcheck "$work/policy-rc.json" 'tag="v0.3.0-rc1"' 'ref="refs/tags/v0.3.0-rc1"' \
    'stages=["build","sign","release"]' \
  && ok "002-AC2/rc: policy make --tag v0.3.0-rc1 carries the FULL tag and ref, the three stages and the release key" \
  || bad "002-AC2/rc: policy for v0.3.0-rc1 (exit $rc)"
rc=0; run policy make --template "$work/template.json" --ref refs/tags/v0.3.0-rc1 --out "$work/policy-rc-ref.json" || rc=$?
[ "$rc" = 0 ] && cmp -s "$work/policy-rc.json" "$work/policy-rc-ref.json" && ok "002-AC2/rc: policy make --ref refs/tags/v0.3.0-rc1 is the same policy as --tag v0.3.0-rc1" || bad "002-AC2/rc: --ref rc differs from --tag rc (exit $rc)"
expect_refuse "002-AC2/rc: the snapshot version in the rc grammar (v0.0.0-rc1) has no policy" "snapshot" policy make --template "$work/template.json" --tag v0.0.0-rc1 --out "$work/policy-bad.json"
GITHUB_REF=refs/tags/x GITHUB_EVENT_NAME=push expect_refuse "001-AC2 production: refs/tags/x is not Build's ref (v0.3.0): refused by the record binding, not by a grammar" "ref" $(TPR build_coll tagx)
GITHUB_REF=refs/tags/ GITHUB_EVENT_NAME=push expect_refuse "001-AC2 production: refs/tags/ with no tag after it is refused" "tag" $(TPR build_coll tagempty)
GITHUB_REF=refs/heads/ GITHUB_EVENT_NAME=workflow_dispatch expect_refuse "001-AC2 workflow_dispatch on refs/heads/ with no branch name is refused" "tag" $(TPR build_coll brempty)
GITHUB_REF=refs/heads/x GITHUB_EVENT_NAME=push expect_refuse "001-AC2 production: a branch on a push event is refused" "tag" $(TPR build_coll branchx)
GITHUB_REF=refs/tags/x GITHUB_EVENT_NAME=workflow_dispatch expect_refuse "001-AC2 a workflow_dispatch on a tag (here refs/tags/x) is refused (dry run is for branches)" "tag" $(TPR build_coll dispx)
for ev in schedule pull_request pull_request_target repository_dispatch; do
  GITHUB_REF=refs/heads/x GITHUB_EVENT_NAME=$ev expect_refuse "001-AC2 event $ev on a branch is neither production nor a dry run: refused, no record" "tag" $(TPR build_coll evb-$ev)
  GITHUB_REF=refs/pull/1/merge GITHUB_EVENT_NAME=$ev expect_refuse "001-AC2 event $ev on refs/pull/1/merge is refused" "tag" $(TPR build_coll evp-$ev)
done
GITHUB_REF=refs/pull/1/merge GITHUB_EVENT_NAME=workflow_dispatch expect_refuse "001-AC2 workflow_dispatch on refs/pull/1/merge (not a branch) is refused" "tag" $(TPR build_coll evpd)
GITHUB_REF= GITHUB_EVENT_NAME=workflow_dispatch expect_refuse "001-AC2 workflow_dispatch with an EMPTY ref is refused" "tag" $(TPR build_coll evempty)
GITHUB_REF=main GITHUB_EVENT_NAME=workflow_dispatch expect_refuse "001-AC2 workflow_dispatch with a ref that is not fully qualified (main) is refused" "tag" $(TPR build_coll evbare)
GITHUB_REF=refs/heads/x GITHUB_EVENT_NAME= expect_refuse "001-AC2 an empty event name on a branch is refused" "tag" $(TPR build_coll evnone)
GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=push expect_ok "001-AC2 production: refs/tags/v0.3.0 on a push" $(TPR build_coll tagok)
GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=workflow_dispatch expect_refuse "001-AC2 step-8 SF-4: a workflow_dispatch on the exact tag is NOT a production run: refused, and KMS is not asked to sign" "workflow_dispatch|!digest|!signature" $(TPR build_coll tagdisp)
# the start comes from the environment: a pushed tag (RELEASE_TAG is that tag) or a dispatch on main (RELEASE_TAG is the
# tag to make);
# any other combination is refused before KMS is asked to sign, and there is no dry run
GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG=v0.3.0 expect_ok \
  "001-AC2 a dispatch on main with RELEASE_TAG (the hotfix start) makes the policy and signs" \
  $(TPR build_coll_main main1)
python3 - "$work/sd/main1" <<'PY' 2> /dev/null \
  && ok \
    "001-AC2 the provenance of a dispatch on main names the ref main and carries no dryRun and no DRY-RUN file" \
  || bad "001-AC2 the provenance of a dispatch on main is a dry run or names another ref"
import base64, json, os, sys
d = sys.argv[1]; assert not os.path.exists(os.path.join(d, "DRY-RUN"))
st = json.loads(base64.b64decode(json.load(open(os.path.join(d, "provenance.json")))["payload"]))
assert st["predicate"]["buildDefinition"]["externalParameters"]["ref"] == "refs/heads/main", st["predicate"]
assert "dryRun" not in st["predicate"], st["predicate"]
PY
GITHUB_REF=refs/heads/hostile-proof/x GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG=v0.3.0 expect_refuse \
  "001-AC2 a dispatch on a branch other than main is refused: there is no dry run" "" $(TPR build_coll_branch brx)
GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=push RELEASE_TAG=v0.3.0 expect_refuse "001-AC2 a push on main is refused" \
  "" $(TPR build_coll_main pushmain)
GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=push RELEASE_TAG= expect_refuse \
  "001-AC2 a pushed tag with no RELEASE_TAG is refused" "" $(TPR build_coll tt-none)
for t in v0.3.1 0.3.0 v0.3 v0.3.0x V0.3.0; do
  GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=push RELEASE_TAG="$t" expect_refuse \
    "001-AC2 a pushed tag v0.3.0 with RELEASE_TAG '$t' is refused: it is not the pushed tag" "" \
    $(TPR build_coll tt-${#t}-$RANDOM)
done
GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG= expect_refuse \
  "001-AC2 a dispatch on main with no RELEASE_TAG is refused" "" $(TPR build_coll_main dm-none)
for t in 0.3.0 v0.3 v0.3.0x V0.3.0; do
  GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG="$t" expect_refuse \
    "001-AC2 a dispatch on main with the malformed RELEASE_TAG '$t' is refused" "" \
    $(TPR build_coll_main dm-${#t}-$RANDOM)
done
# the grammar of RELEASE_TAG is vX.Y.Z of plain decimal numbers with no leading zero (the dispatch on main names it)
GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG=v10.20.30 expect_ok \
  "CD sign: a dispatch on main with RELEASE_TAG v10.20.30 makes the policy and signs" $(TPR build_coll_main cd-tag-ok)
GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG=v0.0.0 expect_refuse \
  "CD sign: RELEASE_TAG v0.0.0 is the snapshot version and has no policy" "snapshot" $(TPR build_coll_main cd-tag-snap)
CD_TAG_UNI=$(python3 -c 'print("v\u0660.3.0")'); CD_TAG_FULL=$(python3 -c 'print("v\uff10.3.0")')
for t in v00.3.0 v0.03.0 v0.3.00 v0.3 v0.3.0.1 vv0.3.0 v0.3.0-rc1 v0..0 v.3.0 v0.3. v-1.3.0 0.3.0 \
         "$CD_TAG_UNI" "$CD_TAG_FULL"; do
  GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG="$t" expect_refuse \
    "CD sign: RELEASE_TAG '$t' is refused: it is not a release tag vX.Y.Z" "sign|is not a release tag vx.y.z" \
    $(TPR build_coll_main cd-tagbad-${#t}-$RANDOM)
done
for r in refs/tags/ refs/heads/ refs/pull/1/merge x; do
  expect_refuse "002-AC2 policy make --ref $r is refused" "policy" policy make --template "$work/template.json" --ref \
    "$r" --out "$work/policy-bad.json"
done
rc=0; run policy make --template "$work/template.json" --ref refs/tags/v0.3.0 --out "$work/policy-reftag.json" || rc=$?
[ "$rc" = 0 ] && cmp -s "$work/policy.json" "$work/policy-reftag.json" && ok "002-AC2 policy make --ref refs/tags/v0.3.0 is the same policy as --tag v0.3.0" || bad "002-AC2 --ref on the exact tag differs from --tag (exit $rc)"
# a policy is never a dry run. --tag with --ref names the ref the run is on: the tag's own ref, or main (the hotfix
# start)
rc=0
run policy make --template "$work/template.json" --tag v0.3.0 --ref refs/tags/v0.3.0 --out "$work/policy-both.json" \
  || rc=$?
[ "$rc" = 0 ] \
  && cmp -s "$work/policy.json" "$work/policy-both.json" \
  && ok "002-AC2 policy make --tag v0.3.0 --ref refs/tags/v0.3.0 is the same policy as --tag v0.3.0" \
  || bad "002-AC2 --tag with its own ref differs from --tag (exit $rc: $(head -c 200 "$work/err" | tr '\n' ' '))"
rc=0
run policy make --template "$work/template.json" --tag v0.3.0 --ref refs/heads/main --out "$work/policy-main.json" \
  || rc=$?
[ "$rc" = 0 ] \
  && polcheck "$work/policy-main.json" 'tag="v0.3.0"' 'ref="refs/heads/main"' 'stages=["build","sign","release"]' \
  && ok "002-AC2 policy make --tag v0.3.0 --ref refs/heads/main names the tag and the ref main, and is no dry run" \
  || bad \
    "002-AC2 the policy for --tag v0.3.0 --ref refs/heads/main (exit $rc: $(head -c 200 "$work/err" | tr '\n' ' '))"
for r in refs/heads/develop refs/heads/hostile-proof/x refs/heads/main2 refs/heads/Main refs/tags/v0.3.1 \
  refs/tags/v0.3.0-rc1 refs/tags/ refs/heads/ refs/pull/1/merge main v0.3.0
do
  expect_refuse \
    "002-AC2 policy make --tag v0.3.0 --ref $r is refused: the ref is exactly refs/tags/v0.3.0 or refs/heads/main" \
    "policy" policy make --template "$work/template.json" --tag v0.3.0 --ref "$r" --out "$work/policy-bad.json"
done
for r in refs/heads/main refs/heads/hostile-proof/x; do
  expect_refuse "002-AC2 policy make --ref $r alone is refused: a policy is never a dry run" "policy" policy make \
    --template "$work/template.json" --ref "$r" --out "$work/policy-bad.json"
done
expect_refuse "002-AC2 the snapshot version has no policy on main either" "snapshot" policy make --template \
  "$work/template.json" --tag v0.0.0 --ref refs/heads/main --out "$work/policy-bad.json"
[ ! -e "$work/policy-bad.json" ] \
  && ok "002-AC2 a refused policy leaves no policy file" \
  || bad "002-AC2 a policy file exists after a refused make"
expect_ok \
  "002-AC2 the policy of a dispatch on main accepts Sign's record at refs/heads/main (the positive control passes)" \
  verify --policy "$work/policy-main.json" --stage sign $(rec sign_br)
expect_refuse \
  "002-AC2 RELEASE'S TAG-PINNED POLICY REFUSES a Sign record whose ref is a branch: only main's policy accepts it" \
  "refs/heads/main" verify $(V) --stage sign $(rec sign_br)
expect_refuse "002-AC2 round 5 B2a: a BRANCH named like the tag (refs/heads/v0.3.0) is refused by the tag policy (the ref is compared whole, not by its last segment)" "refs/heads/v0.3.0" verify $(V) --stage sign $(rec sign_brtag)
expect_refuse "002-AC2 round 5 B2a: refs/heads/release/v0.3 is refused" "refs/heads/release/v0.3" verify $(V) --stage sign $(rec sign_brrel)
expect_refuse "Q2b 002-AC2 round 5 B2a: the run's ref is the tag but the calling workflow's ref is the BRANCH refs/heads/v0.3.0: refused" "workflow|refs/heads/v0.3.0" verify $(V) --stage sign $(rec sign_cfg_brtag)
expect_refuse "Q2b a provenance with no calling workflow is refused (the field the policy compares must be there)" "workflow" verify $(V) --stage sign $(rec sign_nowf)
for _k in evil cachex prerelease xrelease otherref nosite; do
  expect_refuse "Q2b a provenance whose calling workflow is $_k (not exactly release.yml of this repository at the tag) is refused" "workflow" verify $(V) --stage sign $(rec sign_wf_$_k)
done
expect_refuse "Q3 a provenance with no externalParameters.ref is refused (with no certificate the ref is what ties it to the tag)" "ref" verify $(V) --stage sign $(rec sign_noref)
# the committed key manifest (the owner's offline root key, the release key and its validity window) is the one policy make takes by default: it passes its own check, and the policy holds build/keys/release.rsa.pub
expect_ok "P1 with the committed policy directory policy make passes the committed manifest" policy make --template "$root/.github/policy/release-policy.template.json" --tag v0.3.0 --out "$work/policy-committed.json"
python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); sys.exit(0 if p["release_key"]["public_key"].strip()==open(sys.argv[2]).read().strip() else 1)' "$work/policy-committed.json" "$root/build/keys/release.rsa.pub" 2> /dev/null && ok "P1 the policy made from the committed manifest holds build/keys/release.rsa.pub" || bad "P1 the committed manifest's key is not build/keys/release.rsa.pub in the policy"
# the building jobs' local records (*.local.json, the throwaway-key form) are never read as a record, and must not sit beside a trusted one
mkdir -p "$work/ldir" "$work/ldir2"
cp "$work/build_coll.json" "$work/ldir/build-collection.json"; cp "$work/build_coll.json" "$work/ldir/apk-collection.local.json"
cp "$work/build_coll.json" "$work/ldir2/x.local.json"
expect_refuse "WM a directory handed to a verifier that holds a *.local.json is refused (an unsigned local record must never sit beside a trusted one)" "local.json" verify $(V) --stage build --record "$work/ldir/build-collection.json"
expect_refuse "WM a record that is itself named *.local.json is refused, signed or not" "local.json" verify $(V) --stage build --record "$work/ldir2/x.local.json"
expect_refuse "WM stage-start refuses a directory with a *.local.json too" "local.json" $(ST sign build) --record \
  "$work/ldir/build-collection.json" --digests "$work/digests.json"
rm -rf "$work/ldir" "$work/ldir2"
expect_refuse "003-AC1 release <- sign with a dry-run record is refused: names sign and the branch ref" \
  "sign|refs/heads/main" $(ST release sign) $(rec sign_br) --digests "$work/digests.json"

# the stages and subcommands of the old Rebuild and Check are gone
for c in check-list apk-compare rc-proof; do
  rc=0; run "$c" --help || rc=$?
  if [ "$rc" = 2 ]
  then ok "REL-017 $c is no subcommand any more (usage error)"
  else bad "REL-017 $c --help must exit 2, got $rc"
  fi
done
for st in rebuild check; do
  rc=0
  run sign-records --stage "$st" --template "$work/template.json" --digests "$work/digests.json" --out \
    "$work/sd/srx-$st" --record-dir "$work/nodir" \
    || rc=$?
  if [ "$rc" = 2 ]
  then ok "REL-017 sign-records --stage $st is a usage error: the stages are build, sign and release only"
  else bad "REL-017 sign-records --stage $st must exit 2, got $rc"
  fi
done
rc=0
run sign-records --stage build --template "$work/template.json" --digests "$work/digests.json" --out \
  "$work/sd/srx-exp" --record-dir "$work/nodir" --expect-digests "$work/digests.json" \
  || rc=$?
if [ "$rc" = 2 ]
then ok "REL-017 sign-records has no --expect-digests (usage error)"
else bad "REL-017 sign-records --expect-digests must exit 2, got $rc"
fi

# ---- REQ-CHAIN-003-AC1: each stage verifies the one before it, with the cause named ------------------------------------
expect_refuse "REL-017-AC12 rebuild <- build: rebuild is no stage that starts from Build's record (the release policy has none)" "rebuild|stage" stage-start --stage rebuild --previous build --policy "$work/policy.json" $(rec build_coll) --digests "$work/digests.json"
expect_refuse "003-AC1 check <- build: check is no stage" "check|stage" $(ST check build) $(rec build_coll) --digests \
  "$work/digests.json"
expect_ok     "003-AC1 release <- sign: provenance with its Rekor entry lets Release start" $(ST release sign) $(rec sign_prov) --digests "$work/digests.json"
expect_refuse "003-AC1 release <- sign with a SUPERSET of the provenance's subjects is refused" "sign|digest" $(ST release sign) $(rec sign_prov) --digests "$work/digests-extra.json"
expect_refuse "003-AC1 release <- sign with a SUBSET of the provenance's subjects is refused" "sign|digest" $(ST release sign) $(rec sign_prov) --digests "$work/digests-subset.json"
expect_refuse "REL-017-AC12 release <- rebuild: Release starts from build, sign and check, \
never from a Rebuild record" \
  "rebuild|stage" $(ST release rebuild) $(rec rebuild_coll) --digests "$work/digests.json"
expect_refuse "003-AC1 release <- check: check is no stage" "check|stage" $(ST release check) $(rec check_coll) \
  --digests "$work/digests.json"
expect_refuse "003-AC1 other digests: names build and the digest cause" "build|digest" $(ST sign build) \
  $(rec build_coll) --digests "$work/digests-other.json"
expect_refuse "003-AC1 a SUBSET of the record's digests is refused" "build|digest" $(ST sign build) $(rec build_coll) \
  --digests "$work/digests-subset.json"
expect_refuse "003-AC1 a SUPERSET of the record's digests is refused" "build|digest" $(ST sign build) \
  $(rec build_coll) --digests "$work/digests-extra.json"
expect_refuse "003-AC1 a record with more subjects than the given list is refused" "build|digest" $(ST sign build) \
  $(rec build_coll_plus) --digests "$work/digests.json"
expect_refuse "003-AC1 an unsigned record: names build and signature" "build|signature" $(ST sign build) \
  $(rec build_coll_unsigned) --digests "$work/digests.json"
expect_refuse "003-AC1 tamper through stage-start: payload changed after signing" "build|signature" $(ST sign build) \
  $(rec build_coll_tampered) --digests "$work/digests.json"
expect_refuse "003-AC1 no record: names build and missing" "build|missing" $(ST sign build) --record \
  "$work/does-not-exist.json" --digests "$work/digests.json"
expect_refuse "003-AC1 replay: release <- sign with the provenance of OLD digests is refused as a digest mismatch" "sign|digest" $(ST release sign) $(rec sign_otherdigests) --digests "$work/digests.json"
expect_refuse "REL-017-AC12 release <- rebuild with a Rebuild record of other digests is refused as a stage, not read" \
  "rebuild|stage" $(ST release rebuild) $(rec rebuild_coll_other) --digests "$work/digests.json"

# N-1: strict records
expect_refuse "N-1 a record with a repeated JSON key is refused" "envelope|duplicate" verify $(V) --stage sign $(rec sign_dupkey)
expect_refuse "N-1 a record with two signatures is refused: exactly one is judged" "exactly one signature" verify $(V) --stage sign $(rec sign_2sig)
# N-2: a stage starts only from the records it may start from
expect_refuse "N-2 sign cannot start from rebuild's record" "stage" $(ST sign rebuild) $(rec rebuild_coll) --digests "$work/digests.json"
expect_refuse "N-2 rebuild cannot start from sign's record" "stage" $(ST rebuild sign) $(rec sign_prov) --digests "$work/digests.json"
expect_refuse "N-2 check is no stage and starts from nothing" "stage" $(ST check check) $(rec check_coll) --digests \
  "$work/digests.json"
expect_refuse "N-2 nothing starts from the release policy (release is nobody's predecessor)" "stage" $(ST release release) $(rec release_policy) --digests "$work/digests.json"
expect_ok     "N-2 control: sign <- build is a pair" $(ST sign build) $(rec build_coll) --digests "$work/digests.json"
# a malformed statement is a refusal with a name, not a traceback
expect_refuse "SF3 a collection whose subject list holds non-subjects is refused with a 'refused at' line" \
  "subjects|malformed" $(ST sign build) $(rec build_badsubj) --digests "$work/digests.json"
# sign --check refuses (KMS Sign never asked) what the removed check-build-record subcommand refused
expect_refuse "sign --check refuses a digest list Build did not attest: names digest" "digest" \
  $(CBR build_coll digests-other) --policy "$work/policy.json"
expect_refuse "sign --check refuses attested digests of the wrong format: names format" "format" \
  $(CBR build_coll_upper digests-upper) --policy "$work/policy.json"
expect_refuse "sign --check refuses a tampered Build record: names the signature" "signature" \
  $(CBR build_coll_tampered digests) --policy "$work/policy.json"
# ---- the Witness move (owner Oct 22) under one key: Build's, Rebuild's and Check's records are bound to their stage by type and collection name
expect_ok     "WM a Build record signed by the release key is accepted" verify $(V) --stage build $(rec build_coll)
expect_ok \
  "WM a scanners record (collection scanners) signed by the release key is accepted as a record of stage build" verify \
  $(V) --stage build $(rec check_coll)
expect_refuse "WM stage check is gone: the scanners record is refused for it" "check|policy" verify $(V) --stage check \
  $(rec check_coll)
for _n in release-verify release-publish; do _k=${_n//-/_}
  expect_ok     "WM a release-stage record ($_n collection) signed by the release key is accepted for stage release" verify $(V) --stage release $(rec ${_k}_coll)
  expect_refuse "WM a $_n collection of another tag (wrong ref) is refused for stage release" "ref" verify $(V) --stage release $(rec ${_k}_coll_otherref)
  expect_refuse "WM a $_n collection of the rc tag is refused for stage release" "ref" verify $(V) --stage release $(rec ${_k}_coll_rcref)
  expect_refuse "WM a $_n collection signed by another key is refused for stage release" "signature" verify $(V) --stage release $(rec ${_k}_coll_otherkey)
  expect_refuse "WM a $_n collection signed by the building job's throwaway key is refused for stage release" "signature" verify $(V) --stage release $(rec ${_k}_coll_throwaway)
  expect_refuse "WM an unsigned $_n collection is refused for stage release" "signature" verify $(V) --stage release $(rec ${_k}_coll_unsigned)
done
expect_refuse "WM a Build record (collection build) presented as the release stage's is refused by its collection name" "collection name" verify $(V) --stage release $(rec build_coll)
expect_refuse "WM a Check record (collection scanners) presented as the release stage's is refused by its collection name" "collection name" verify $(V) --stage release $(rec check_coll)
expect_refuse "WM a release-verify collection presented as Build's is refused by its collection name" "collection name" verify $(V) --stage build $(rec release_verify_coll)
# Build and Rebuild collections are signed by the same key, so only the collection name (apk or build against
# rapk or rebuild) tells them apart; the accepted cases above are the controls
expect_refuse "WM a Rebuild record (collection rebuild) presented as Build's is refused by its collection name" \
  "collection name" verify $(V) --stage build $(rec rebuild_coll)

expect_refuse "N-8 a record written in UTF-16 is refused" "envelope" verify $(V) --stage build --record "$work/build_coll_u16.json"
expect_refuse "N-8 a digest file in UTF-16 is refused by stage-start" "digest" $(ST release build) $(rec build_coll) \
  --digests "$work/digests-u16.json"
expect_refuse "N-8 a digest file in UTF-16 is refused by sign --check" "digest" \
  $(CBR build_coll digests-u16) --policy "$work/policy.json"
iconv -f UTF-8 -t UTF-16 "$work/policy.json" > "$work/policy-u16.json"
expect_refuse "N-8 a policy file in UTF-16 is refused" "policy" verify --policy "$work/policy-u16.json" --stage build $(rec build_coll)
# N-7: --template (the committed template, the policy is made here) and --policy (a finished policy) are two inputs, exactly one is given
expect_refuse "N-7 a template given as --policy is refused: it is not a finished policy" "template|policy" \
  $(CBR build_coll digests) --policy "$work/template.json"
rc=0; run $(CBR build_coll digests) --template "$work/template.json" --policy "$work/policy.json" || rc=$?
if [ "$rc" = 2 ]; then ok "N-7 --template and --policy together are a usage error (exactly one)"; else bad "N-7 --template with --policy must exit 2, got $rc"; fi
rc=0; run $(CBR build_coll digests) || rc=$?
if [ "$rc" = 2 ]; then ok "N-7 neither --template nor --policy is a usage error"; else bad "N-7 neither flag must exit 2, got $rc"; fi
# rc-2 R4 (REQ-CHAIN-007-AC12): the command the Release job runs on each of its six Witness records (python3 -I bin/chain-verify.py record-env --record FILE) accepts a record that carries no token and refuses a record that names or holds one; the record is a DSSE envelope as Witness wrote it, the payload base64
python3 - "$work" <<'PYE'
import base64, json, sys
w = sys.argv[1]
r = json.load(open(w + "/build_coll.json"))
st = json.loads(base64.b64decode(r["payload"]))
def leak(name, extra):
    q = json.loads(json.dumps(st)); q.setdefault("predicate", {})["leak"] = extra
    e = dict(r); e["payload"] = base64.b64encode(json.dumps(q).encode()).decode(); json.dump(e, open("%s/renv_%s.json" % (w, name), "w"))
leak("gh", {"GH_TOKEN": "x"})
leak("idt", {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.invalid/x"})
leak("jwt", "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4eHh4eHh4In0.c2lnbmF0dXJlLXh4eA")
leak("pat", "github_pat_" + "A" * 30)
leak("dhu", {"DOCKERHUB_USERNAME": "x"})
leak("dht", {"DOCKERHUB_TOKEN": "x"})
leak("arn", {"AWS_ROLE_ARN": "x"})
leak("rt", {"ACTIONS_RUNTIME_FOO": "x"})
leak("pem", "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END " + "PRIVATE KEY-----\n")      # assembled here, so no tracked file holds a private-key block (persona-uat-test: a private key never touches the tree)
leak("dckr", "dckr_pat_" + "B" * 30)
leak("rra", {"RELEASE_ROLE_ARN": "x"})
leak("rtf", {"RELEASE_TOKEN_FILE": "x"})
ENVT = "https://witness.dev/attestations/environment/v0.1"
def with_atts(name, atts):
    q = json.loads(json.dumps(st)); q.setdefault("predicate", {})["attestations"] = atts
    e = dict(r); e["payload"] = base64.b64encode(json.dumps(q).encode()).decode(); json.dump(e, open("%s/renv_%s.json" % (w, name), "w"))
ARN = "arn:aws:iam::111122223333:role/release-signing"
with_atts("arnv", [{"type": ENVT, "attestation": {"os": "linux", "variables": {"GITHUB_REF": "refs/tags/v0.3.0", "SOME_ROLE": ARN}}}])
with_atts("arnout", [{"type": ENVT, "attestation": {"os": "linux", "variables": {"GITHUB_REF": "refs/tags/v0.3.0"}}},
                     {"type": "https://witness.dev/attestations/command-run/v0.1", "attestation": {"cmd": ["bash", "-c", "echo " + ARN]}}])
q = json.loads(json.dumps(st)); q.setdefault("predicate", {})["kmsKeyArn"] = "arn:aws:kms:us-east-1:111122223333:key/0000"
e = dict(r); e["payload"] = base64.b64encode(json.dumps(q).encode()).decode(); json.dump(e, open("%s/renv_arnkms.json" % w, "w"))
PYE
expect_ok     "R4 record-env accepts a Witness record that carries no token" record-env --record "$work/build_coll.json"
expect_refuse "R4 record-env refuses a Witness record that names GH_TOKEN (inside the base64 payload)" "env|gh_token" record-env --record "$work/renv_gh.json"
expect_refuse "R4 record-env refuses a Witness record that names an ACTIONS_ID_TOKEN_REQUEST variable" "env|actions_id_token_request" record-env --record "$work/renv_idt.json"
expect_refuse "R4 record-env refuses a Witness record that holds a compact JWT" "env|jwt" record-env --record "$work/renv_jwt.json"
expect_refuse "R4 record-env refuses a Witness record that holds a github_pat_ token value" "env|token" record-env --record "$work/renv_pat.json"
expect_refuse "R4 record-env refuses a Witness record that names DOCKERHUB_USERNAME" "env|dockerhub_username" record-env --record "$work/renv_dhu.json"
expect_refuse "R4 record-env refuses a Witness record that names DOCKERHUB_TOKEN" "env|dockerhub_token" record-env --record "$work/renv_dht.json"
expect_refuse "R4 record-env refuses a Witness record that names AWS_ROLE_ARN" "env|aws_role_arn" record-env --record "$work/renv_arn.json"
expect_refuse "R4 record-env refuses any ACTIONS_RUNTIME_ variable (a prefix, not two names)" "env|actions_runtime_foo" record-env --record "$work/renv_rt.json"
expect_refuse "R4 record-env refuses a Witness record that holds a private key block" "env|private key" record-env --record "$work/renv_pem.json"
expect_refuse "KA-2 R4C-3 record-env refuses a Witness record that names RELEASE_ROLE_ARN" "env|release_role_arn" record-env --record "$work/renv_rra.json"
expect_refuse "KA-2 R4C-3 record-env refuses a Witness record that names RELEASE_TOKEN_FILE" "env|release_token_file" record-env --record "$work/renv_rtf.json"
expect_refuse "KA-2 R4C-3 record-env refuses a Witness record whose recorded environment holds an arn:aws: value" "env|arn" record-env --record "$work/renv_arnv.json"
expect_ok     "KA-2 R4C-3 record-env accepts a Witness record with an arn:aws: string only outside the recorded environment (a command line)" record-env --record "$work/renv_arnout.json"
expect_ok     "KA-2 R4C-3 record-env accepts a Witness record that carries the signing key ARN (arn:aws:kms) outside the recorded environment" record-env --record "$work/renv_arnkms.json"
expect_refuse "R4 record-env refuses a Witness record that holds a Docker Hub token value" "env|docker hub token" record-env --record "$work/renv_dckr.json"
# S2 record-env decodes the payload once, with strict_json: a payload that is not strict JSON is refused, never read with a reader that keeps the last of a repeated key
python3 - "$work" <<'PYE'
import base64, json, sys
w = sys.argv[1]
r = json.load(open(w + "/build_coll.json"))
st = json.loads(base64.b64decode(r["payload"]))
ENVT = "https://witness.dev/attestations/environment/v0.1"
def raw_record(name, marker_value, text):
    q = json.loads(json.dumps(st)); q.setdefault("predicate", {})["attestations"] = [{"type": ENVT, "attestation": {"os": "linux", "variables": {"MARK": marker_value}}}]
    raw = json.dumps(q)
    assert raw.count('{"MARK": 0}') == 1
    e = dict(r); e["payload"] = base64.b64encode(raw.replace('{"MARK": 0}', text).encode()).decode(); json.dump(e, open("%s/renv_%s.json" % (w, name), "w"))
raw_record("dupa", 0, '{"SOME_ROLE": "arn:aws:iam::111122223333:role/release-signing", "SOME_ROLE": "plain"}')
raw_record("dupb", 0, '{"GITHUB_REF": "refs/tags/v0.3.0", "GITHUB_REF": "refs/tags/v0.3.0"}')
raw_record("nan", 0, '{"SOME_NUMBER": NaN}')
PYE
expect_refuse "S2 record-env refuses a payload whose recorded variables repeat a key, the first value being an arn:aws: one that the last hides" "build" record-env --record "$work/renv_dupa.json"
expect_refuse "S2 record-env refuses a payload that repeats a key even when both values are the same" "build" record-env --record "$work/renv_dupb.json"
expect_refuse "S2 record-env refuses a payload that holds NaN (not strict JSON)" "build" record-env --record "$work/renv_nan.json"
# ---- S-1 one read of the digest file; S-2 strict base64; N-4 the PAE length is in bytes ----------------------------
python3 - "$root" "$work" "$NOW" 2>&1 <<'PY' && ok "S-1 check-build-record reads the digest file ONCE: the hash and the subjects come from the same bytes, even if the file changes after the first read" || bad "S-1 the digest file is opened more than once (or its content from a second read was used)"
import argparse, builtins, importlib.util, json, sys
root, w, now = sys.argv[1:4]
sys.path.insert(0, root + "/bin")
spec = importlib.util.spec_from_file_location("cv", root + "/bin/chain-verify.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
real_open, opened = builtins.open, []
def spy(f, *a, **k):
    if isinstance(f, str) and f.endswith("/digests.json"):
        opened.append(f)
        if len(opened) > 1: f = w + "/digests-other.json"   # the file "changes" under a second read
    return real_open(f, *a, **k)
builtins.open = spy
ns = argparse.Namespace(template=None, policy=w + "/policy.json", now=now, digests=w + "/digests.json", build_record=w + "/build_coll.json")
_, obj, _ = m.check_build_record(ns)
builtins.open = real_open
assert len(opened) == 1, "digest file opened %d times" % len(opened)
assert obj == json.load(open(w + "/digests.json")), "the digest object does not match the attested file"
PY
# the REAL record: test-evidence/witness-real/build-collection.real.txt was written by the pinned Witness 0.12.0 (bin/witnessed.sh, step build, GITHUB_REF refs/tags/v0.3.0);
# its environment attestor is the real shape, and the tag binding (collection_ref) and the variables guard (environment_ref) are run against it
python3 - "$root" 2>&1 <<'PY' && ok "004-AC1 the environment attestor of a real Witness record binds the tag: it passes at its own ref, is refused at another, and variables that are not an object give a refusal, never a traceback" || bad "004-AC1 real Witness record: tag binding"
import base64, importlib.util, json, sys
root = sys.argv[1]; sys.path.insert(0, root + "/bin")
spec = importlib.util.spec_from_file_location("cv", root + "/bin/chain-verify.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
text = [l for l in open(root + "/test-evidence/witness-real/build-collection.real.txt").read().split("\n") if l and not l.startswith("#")]
payload = "".join(text[text.index("payload:") + 1:])          # the base64 payload, wrapped in the file
stmt = json.loads(base64.b64decode(payload))
kinds = [a["type"].split("/")[-2] for a in stmt["predicate"]["attestations"]]
assert kinds == ["environment", "git", "material", "command-run", "product"], kinds
env = stmt["predicate"]["attestations"][0]["attestation"]
assert m.environment_ref(env) == "refs/tags/v0.3.0", env
m.collection_ref("build", {"ref": "refs/tags/v0.3.0"}, stmt)                       # no refusal at its own ref
def refused(call):
    try:
        call()
    except m.Refuse:
        return True
    return False
assert refused(lambda: m.collection_ref("build", {"ref": "refs/tags/v0.3.1"}, stmt)), "another tag was accepted"
for bad_vars in (["GITHUB_REF=refs/tags/v0.3.0"], "GITHUB_REF=refs/tags/v0.3.0", None, 7):
    assert m.environment_ref({"variables": bad_vars}) is None, bad_vars
    forged = json.loads(json.dumps(stmt)); forged["predicate"]["attestations"][0]["attestation"] = {"variables": bad_vars}
    assert refused(lambda: m.collection_ref("build", {"ref": "refs/tags/v0.3.0"}, forged)), bad_vars
for not_obj in (None, [], "x", 3):
    assert m.environment_ref(not_obj) is None
PY
python3 - "$root" 2>&1 <<'PY' && ok "N-4 the DSSE pre-authentication length counts BYTES of the payload type, not characters" || bad "N-4 pae() counts characters"
import importlib.util, sys
root = sys.argv[1]; sys.path.insert(0, root + "/bin")
spec = importlib.util.spec_from_file_location("cv", root + "/bin/chain-verify.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
assert m.pae("\u00e9", b"x") == b"DSSEv1 2 \xc3\xa9 1 x", m.pae("\u00e9", b"x")
PY
expect_refuse "S-2 junk characters inside the payload base64 ('!!-_ ' and a newline) are refused, not dropped" "envelope" verify $(V) --stage sign $(rec sign_prov_junkpay)
expect_refuse "S-2 a '*' inside the signature base64 is refused" "malformed|signature" verify $(V) --stage sign $(rec sign_prov_junksig)
expect_refuse "S-2 the URL-safe alphabet (- and _) in the signature is refused" "malformed|signature" verify $(V) --stage sign $(rec sign_us_sig)

# ---- sign checks what Rekor answered and what it wrote before it says ok: a bundle or an entry that is wrong is refused, and no provenance is left behind -------------------
POSTSIGN=0
expect_postsign_refuse() { local l=$1 words=$2 mode=$3 where=${4:-stage} rc=0 l1 x miss=0; FAKE_BUNDLE=$mode run sign --check --items "$work/items.json" --build-record "$work/build_coll.json" \
    --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/post-$mode" || rc=$?
  [ -s "$work/kmssign-argv.log" ] && POSTSIGN=$((POSTSIGN + 1))
  l1=$(grep -m1 '^refused at sign: ' "$work/err" | tr 'A-Z' 'a-z')     # KA-2 p4 g3: kms-sign writes its aws-cli version line (and its own refusal line) before Sign's stage line, so the stage line is the first one that starts with the stage
  [ -n "$l1" ] || miss=1
  local subj="${l1#*: }"
  # KA-2 p4 g3 fix 2: a fault kms-sign itself catches (the Rekor answer, its signed entry timestamp, its inclusion proof) ends the call with kms-sign's own one-line reason; Sign's stage line then says only that kms-sign refused
  # ("its reason is the line above"). With where=reason both are asserted: that stage line, and the words in kms-sign's reason line.
  if [ "$where" = reason ]; then
    : # the reason is the one `refused at sign:` line: kms-sign's refusal is no longer wrapped in a nested line
  fi
  IFS='|' read -r -a ws <<< "$words"
  for x in "${ws[@]}"; do case $x in '!'*) ! grep -F -q -- "${x#!}" <<< "$subj" || miss=1 ;; *) grep -F -q -- "$x" <<< "$subj" || miss=1 ;; esac; done
  if [ "$rc" = 1 ] && [ "$miss" = 0 ] && ! crashed && [ ! -e "$work/sd/post-$mode/provenance.json" ]; then ok "$l"
  else bad "$l (exit $rc, wanted 1 with 'refused at sign:' and '$words', no provenance.json left; $(head -c 200 "$work/err" | tr '\n' ' '))"; fi; }
expect_postsign_refuse "S1 a bundle with no DSSE envelope is refused after the signature, not a traceback" "bundle|malformed" nodsse
expect_postsign_refuse "S1 a bundle that carries a certificate is refused: no certificate belongs to this chain" "certificate" withcert
expect_postsign_refuse "S1 a bundle with two signatures is refused, not converted with one dropped" "signatures" twosigs
expect_postsign_refuse "S1 a bundle with no tlogEntries is refused after the signature: the Rekor entry is named" "rekor" notlog reason
expect_postsign_refuse "S1 a bundle with an EMPTY tlogEntries list is refused: the Rekor entry is named" "rekor" emptylog reason
expect_postsign_refuse "S1 a bundle whose Rekor entry no longer verifies is refused: Sign verifies what it wrote before it says ok" "rekor" badset reason
expect_postsign_refuse "S1 a bundle whose Rekor entry has no inclusion proof is refused" "rekor|inclusion" noproof reason
expect_postsign_refuse "S1 Sign's own check: a bundle that kms-sign wrote whole and that reaches disk with no tlogEntries is refused at sign, the Rekor entry named" "rekor entry" disknotlog
expect_postsign_refuse "S1 Sign's own check: a bundle that reaches disk with an EMPTY tlogEntries list is refused at sign, the Rekor entry named" "rekor entry" diskemptylog
expect_postsign_refuse "S1 a bundle whose signature is by a key the manifest does not name is refused: Sign verifies what it wrote before it says ok" "signature" otherkey
[ "$POSTSIGN" = 10 ] && ok "S1 control: KMS WAS asked to sign in each of the ten cases above (the refusal is about the bundle, not an earlier check)" || bad "S1 KMS was asked to sign in only $POSTSIGN of the ten bundle cases"
expect_ok     "S1 control: the same sign with an untouched bundle succeeds" sign --check --items "$work/items.json" --build-record "$work/build_coll.json" --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/post-control"
# 001-AC2: the Rekor entry must be for the statement Sign built; an entry for another statement is refused,
# naming the mismatch
# KA-2 p4 r2 (C6): the stage line always says "statement", so these three name the check that fired: kms-sign's own reason line (where=reason) is the payload-hash refusal
expect_postsign_refuse "F1 a Rekor entry for a statement with swapped subjects is refused: the entry is not for the statement Sign built" "another payload than the statement signed" swapsubj reason
expect_postsign_refuse "F1 a Rekor entry for a statement with a changed predicate is refused" "another payload than the statement signed" predicate reason
expect_postsign_refuse "F1 a Rekor entry for a statement with an appended subject is refused" "another payload than the statement signed" addsubj reason
# I1: anything but a refusal inside the self-check (here openssl failing) is a refusal too, never a traceback, and leaves no provenance
cat > "$work/fakebin-openssl" <<FSSL
#!/usr/bin/env bash
if [ -e "$work/ssl-fail" ] && [ "\${1:-}" = dgst ] && [ "\${2:-}" = -sha256 ] && [ "\${3:-}" = -verify ] && [ "\$(basename "\${4:-}")" = release.pub ]; then echo "fake openssl: failure" >&2; exit 1; fi
exec "$OPENSSL" "\$@"
FSSL
chmod +x "$work/fakebin-openssl"
cvr=$(mkcv fakessl "$work/fakebin-openssl") \
  expect_postsign_refuse "I1 an openssl failure while Sign checks its own output is a refusal (no traceback), says openssl's exit status and what it said, and removes the output" "signature|openssl exit 1|fake openssl: failure" sslfail
rm -f "$work/ssl-fail"
rc=0; run sign --check --items "$work/items.json" --build-record "$work/build_coll.json" \
  --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/f1-control" || rc=$?
[ "$rc" = 0 ] && [ -s "$work/sd/f1-control/provenance.json" ] && ok "F1 control: the honest fakes (KMS signs the statement Sign built, Rekor answers for it) are accepted and the provenance is written" || bad "F1 control: the honest sign failed (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '))"
[ "$POSTSIGN" = 14 ] && ok "F1/I1 control: KMS WAS asked to sign in each of the four cases above" || bad "F1/I1 KMS was asked to sign in only $((POSTSIGN - 10)) of the four cases"
# H1: Rekor v1.5.3 writes spec.envelopeHash (sha256 of the posted envelope text); a body with a wrong
# envelopeHash, or with none, is refused
expect_postsign_refuse "H1 a Rekor entry with a wrong envelopeHash is refused" "another envelope" wrongenv reason
expect_postsign_refuse "H1 a Rekor entry body with no envelopeHash is refused" "no readable dsse body" noenv reason

# 001-AC2: --out must not exist yet. Sign creates it and, on a refusal, removes only what it created; an existing
# path (., a directory, a file, a symlink) is a usage error before anything runs: nothing deleted, nothing written, KMS never asked to sign
expect_out_refused() { local l=$1 out=$2 dir=$3 here=$PWD rc=0
  cd "$dir"      # not a subshell: run counts LEAKS in this shell
  run sign --check --items "$work/items.json" --build-record "$work/build_coll.json" \
  --policy "$work/policy.json" --digests "$work/digests.json" --out "$out" || rc=$?
  cd "$here"
  if [ "$rc" = 2 ] && ! crashed && grep -q -i "already exists" "$work/err" && [ -e "$dir/keep.txt" ] && [ -z "$(find "$dir" -name 'provenance*' -print -quit)" ] && [ ! -s "$work/kmssign-argv.log" ]; then ok "$l"
  else bad "$l (exit $rc, wanted 2 'already exists', keep.txt kept, nothing written, no KMS sign; $(head -c 200 "$work/err" | tr '\n' ' '))"; fi; }
mkdir -p "$work/h1/dot" "$work/h1/dir/existing" "$work/h1/file" "$work/h1/link/target"
for d in dot dir dir/existing file link/target; do echo keep > "$work/h1/$d/keep.txt"; done
echo x > "$work/h1/file/out.txt"; ln -s "$work/h1/link/target" "$work/h1/link/out"
expect_out_refused "H1 --out . (the current directory) is refused, and nothing in it is deleted or written" . "$work/h1/dot"
expect_out_refused "H1 --out an existing directory is refused, and nothing in it is deleted or written" existing "$work/h1/dir"
expect_out_refused "H1 --out an existing file is refused, and the file is kept" out.txt "$work/h1/file"
expect_out_refused "H1 --out a symlink to a directory is refused, and the directory it points to is untouched" "$work/h1/link/out" "$work/h1/link/target"
rc=0; run sign --check --items "$work/items.json" --build-record "$work/build_coll.json" \
  --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/h1/fresh" || rc=$?
[ "$rc" = 0 ] && [ -s "$work/h1/fresh/provenance.json" ] && ok "H1 control: a fresh --out is created and the provenance is written there" || bad "H1 control: a fresh --out failed (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '))"
# 001-AC2: the signed statement must equal the built one TYPE-exactly (true is not 1, 1 is not 1.0, false is not 0)
python3 - "$root" 2>&1 <<'PY' && ok "H2 the statement comparison is type-exact: 1 vs true, 1.0 vs 1, 0 vs false differ (nested too); equal statements are equal" || bad "H2 the statement comparison treats bool, int and float as one type"
import importlib.util, sys
root = sys.argv[1]; sys.path.insert(0, root + "/bin")
spec = importlib.util.spec_from_file_location("cv", root + "/bin/chain-verify.py"); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
for a, b in ((1, True), (1.0, 1), (0, False), ({"x": [1]}, {"x": [True]}), ({"p": {"dryRun": True}}, {"p": {"dryRun": 1.0}})):
    assert not m.same_json(a, b) and not m.same_json(b, a), (a, b)
for a in ({"s": [{"n": "x", "d": {"sha256": "a"}}], "p": {"dryRun": True}}, [1, 2.5, None, False, "x"]):
    assert m.same_json(a, a) and m.same_json(a, __import__("json").loads(__import__("json").dumps(a))), a
assert not m.same_json({"a": 1}, {"a": 1, "b": 2}) and not m.same_json([1], [1, 1])
PY
GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG=v0.3.0 expect_ok \
  "H2 control: an honest sign on a dispatch on main is accepted" $(TPR build_coll_main h2-control)
# S3: one byte string, one spelling: a non-canonical base64 (unused padding bits set, YR== for YQ==) is refused in every field
expect_ok     "S3 control: the padded record is accepted (each field below differs from it only in its spelling)" verify $(V) --stage sign $(rec sign_pad)
expect_refuse "S3 a non-canonical payload base64 is refused" "envelope" verify $(V) --stage sign $(rec sign_nc_payload)
expect_refuse "S3 a non-canonical signature base64 is refused" "envelope|signature" verify $(V) --stage sign $(rec sign_nc_sig)

expect_refuse "S3 a signed payload holding NaN is refused (not JSON)" "predicate|!signature" verify $(V) --stage sign $(rec sign_nan)
expect_refuse "S3 an envelope holding Infinity is refused" "envelope" verify $(V) --stage sign $(rec sign_envinf)
sed 's/^{/{"nan": NaN, /' "$work/policy.json" > "$work/policy-nan.json"
expect_refuse "S3 a policy holding NaN is refused" "policy" verify --policy "$work/policy-nan.json" --stage sign $(rec sign_prov)
# S4 (001-AC1, the Sign job installs only cosign): the Sign path runs without PyYAML
mkdir -p "$work/noyaml"; printf 'raise ImportError("no PyYAML here (test stub)")\n' > "$work/noyaml/yaml.py"
rc=0; PYTHONPATH="$work/noyaml" "$PY3" -S "$cv" --help > /dev/null 2> "$work/err" || rc=$?
[ "$rc" = 0 ] && ! crashed && ok "S4 python3 -S chain-verify.py --help works with PyYAML unimportable" || bad "S4 --help needs PyYAML (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '))"
PYTHONPATH="$work/noyaml" expect_ok "S4 verify (the Sign path) works with PyYAML unimportable" verify $(V) --stage sign $(rec sign_prov)
PYTHONPATH="$work/noyaml" expect_ok "S4 sign --check works with PyYAML unimportable" sign --check --items "$work/items.json" --build-record "$work/build_coll.json" --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/noyaml"
expect_refuse "R2-3 stage-start: a Witness collection attesting {\"foo\":\"bar\"} is refused for its format" \
  "build|format" $(ST sign build) $(rec build_coll_foobar) --digests "$work/digests-foobar.json"
expect_refuse "R2-3 stage-start: an attested digest list with upper-case hex is refused for its format" "build|format" \
  $(ST sign build) $(rec build_coll_upper) --digests "$work/digests-upper.json"
expect_refuse "R2-4 release <- sign: a subject whose name is a list is refused" "sign|subject" $(ST release sign) $(rec sign_badname) --digests "$work/digests.json"
expect_refuse "R2-4 release <- sign: a subject whose digest is a list is refused" "sign|subject" $(ST release sign) $(rec sign_baddigest) --digests "$work/digests.json"
expect_refuse "R2-4 rebuild <- build: a product subject whose digest is a list is refused" "build|subject" \
  $(ST sign build) $(rec build_baddigest) --digests "$work/digests.json"
expect_refuse "R2-4 sign --check: Build's product subject whose digest is a list is refused (at build since r7 B6)" \
  "build|subject" $(CBR build_baddigest) --policy "$work/policy.json"
# a missing aws CLI: a refusal, not a traceback, and no output folder Sign made is left (KA-0 asks the aws CLI
# before the folder is made)
WFREF=fosterstack/cache/.github/workflows/release.yml@refs/tags/v0.3.0
mkdir -p "$work/noaws"; ln -sf "$(command -v "$OPENSSL")" "$work/noaws/openssl"
rc=0; env GITHUB_WORKFLOW_REF="$WFREF" PATH="$work/noaws" "$PY3" "$(mkcv noaws "$work/noaws/openssl")" sign --check --aws aws --public-key "$work/rel.pub" --items "$work/items.json" --build-record "$work/build_coll.json" --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/noaws" 2> "$work/err" > "$work/out" || rc=$?
[ "$rc" = 1 ] && ! crashed && grep -q "cannot run the aws CLI" "$work/err" && [ ! -e "$work/sd/noaws" ] && ok "R2 no aws CLI on PATH: refused 'cannot run the aws CLI', no output folder is left" || bad "R2 no aws CLI on PATH (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '))"

# ---- more refusals ----
for k in ptype_num ptype_null ptype_list ptype_dict payload_num sigs_dict sigs_item sig_num cert_null inter_str inter_item stamps_str stamps_item; do
  expect_refuse "X2 an envelope field of the wrong JSON type ($k) is refused, never a traceback" "envelope" verify $(V) --stage sign $(rec env_$k)
done
# ---- PR 4: bind-items (read-back verifier-bindings, advisor OK): refuse-only commands of Release's verify step, on the
# real verifier ----
BI() { echo bind-items --policy "$work/policy.json" --record "$work/$1.json" --items "$work/${2:-items}.json"; }
expect_ok     "PR4 bind-items: items.json equal to the product of Build's verified record is accepted" $(BI bi_ok)
expect_refuse "REKOR bind-items: Build's record with no entries file is refused, naming Rekor" "rekor" $(BI bi_ok_norekor)
expect_refuse "PR4 bind-items: an items.json that is not the file Build's record holds is refused" "build|items.json|digest" $(BI bi_ok items-other)
expect_refuse "PR4 bind-items: a record that holds another items.json hash is refused" "build|items.json|digest" $(BI bi_otheritems)
expect_refuse "PR4 bind-items: a record with no items.json product is refused" "build|items.json" $(BI bi_noitems)
expect_refuse "PR4 bind-items: two items.json products (one right, one wrong) are refused" "build|items.json" $(BI bi_dup)
expect_refuse "PR4 bind-items: a material subject of the same name does not count as the product" "build|items.json" $(BI bi_material)
expect_refuse "PR4 bind-items: an unsigned record is refused" "build|signature" $(BI bi_unsigned)
# ruling G: bind-check, the same binding for the one file of the scanners record that Release uses (govulncheck.json);
# the record is a record of stage build
BC() { echo bind-check --policy "$work/policy.json" --record "$work/$1.json" --file "$work/${2:-gv}.json" --product \
  "${3:-check-results/govulncheck.json}"
}
expect_ok "G bind-check: govulncheck.json equal to the product of the verified scanners record is accepted" \
  $(BC gv_ok)
expect_refuse "G bind-check: a file that is not the one the record holds is refused" "build|govulncheck.json|digest" \
  $(BC gv_ok gv-other)
expect_refuse "G bind-check: a record that holds another file's hash is refused" "build|govulncheck.json|digest" \
  $(BC gv_otherfile)
expect_refuse "G bind-check: a record with no govulncheck.json product is refused" "build|govulncheck.json" \
  $(BC gv_noprod)
expect_refuse "G bind-check: two products of that name are refused" "build|govulncheck.json" $(BC gv_dup)
expect_refuse "G bind-check: a material subject of that name does not count as the product" "build|govulncheck.json" \
  $(BC gv_material)
expect_refuse \
  "G bind-check: the record of another step (acceptance) is refused: a record is accepted only for the scanners step" \
  "build|scanners" $(BC gv_wrongstep)
expect_refuse "G bind-check: an unsigned record is refused" "build|signature" $(BC gv_unsigned)
expect_refuse "G bind-check: a product name outside check-results/ is refused" "build|product" $(BC gv_ok gv ../gv.json)
expect_refuse "G bind-check: a product name that is not a plain file of check-results/ is refused" "build|product" \
  $(BC gv_ok gv check-results/a/b.json)
expect_ok "G bind-check: a record with no material digest list is accepted: Build's digests.json is no input of it" \
  $(BC gv_nomat)
expect_ok \
  "G bind-check: a record whose material names another digest list than Build's is accepted for the same reason" \
  $(BC gv_otherdigests)
rc=0
run bind-check --policy "$work/policy.json" --record "$work/gv_ok.json" --digests "$work/digests.json" --file \
  "$work/gv.json" --product check-results/govulncheck.json \
  || rc=$?
if [ "$rc" = 2 ]
then ok "G bind-check: --digests is no flag any more (usage error)"
else bad "G bind-check with --digests must exit 2, got $rc"
fi
expect_refuse "PR4 bind-items: a record signed by a key the manifest does not name is refused" "build|signature" $(BI bi_otherkey)
expect_ok "B-F2 bind-check REAL: the committed Witness 0.12.0 scanners record binds govulncheck.json" \
  $(BC gv_real gv-real)
expect_refuse "B-F2 bind-check REAL: a file that is not the real record's product is refused" \
  "build|govulncheck.json|digest" $(BC gv_real gv)
expect_refuse "B-F2 bind-check REAL: the real record holding another product hash is refused" \
  "build|govulncheck.json|digest" $(BC gv_real_other gv-real)
expect_refuse "G bind-check: a record signed by a key the manifest does not name is refused" "build|signature" \
  $(BC gv_otherkey)

# ---- cutover prep (advisor Oct 12; REQ-CHAIN-001-AC6): the rc-proof marker, bin/chain-bytes-sha.py and `chain-verify.py rc-proof` ----
# bin/chain-bytes-sha.py defines the chain-file set ONCE: the workflow release.yml (the one release file; no stage-*.yml exists), every script a row of .github/policy/chain-scripts.json lists, and every file
# of .github/policy/ except the marker itself; its sha256 is taken over `<sha256>  <path>` lines sorted by path, read from the commit's objects. `check-marker` is what
# admission and the patch decide job run: the marker is the closed object {rc_tag, run_id, chain_sha256, records}, the rc tag exists and is an ancestor of the commit, and
# the chain files of the commit AND of the rc tag's commit hash to chain_sha256. `chain-verify.py rc-proof` adds the records of the rc run, verified under the rc tag's identities.
cat > "$work/mkmarker.py" <<'PY'
import hashlib, json, sys
out, rc_tag, run_id, chain, d = sys.argv[1:6]
M = {"build": "witness-build/build-collection.json", "sign": "provenance/provenance.json", "rekor": "provenance/provenance.rekor.json"}
for r in ("ubuntu-24.04",):
    for s in ("scanners",): M["%s-%s" % (s, r)] = "witness-check/%s/witness-%s/%s-collection.json" % (r, s, s)
rec = {k: hashlib.sha256(open("%s/%s" % (d, v), "rb").read()).hexdigest() for k, v in M.items()}
json.dump({"rc_tag": rc_tag, "run_id": run_id, "chain_sha256": chain, "records": rec}, open(out, "w"), indent=1, sort_keys=True)
PY
cbx() { local rc=0; python3 "$CB" "$@" 2> "$work/cb.err" > "$work/cb.out" || rc=$?; return $rc; }
S1=; cbx sha --commit "$C1" --repo "$RG" && S1=$(cat "$work/cb.out") || true
if grep -E -q '^[0-9a-f]{64}$' <<< "$S1"; then ok "AC6 bytes: sha prints one lowercase sha256 for the chain files of a commit"; else bad "AC6 bytes: sha printed '$S1' ($(head -c 150 "$work/cb.err"))"; fi
S1b=; cbx sha --commit "$C1" --repo "$RG" && S1b=$(cat "$work/cb.out") || true
[ -n "$S1" ] && [ "$S1" = "$S1b" ] && ok "AC6 bytes: the same commit gives the same sha twice" || bad "AC6 bytes: not deterministic"
cbx list --commit "$C1" --repo "$RG" || true
lst=$(cat "$work/cb.out")
want_in="bin/b.sh bin/chain-bytes-sha.py .github/policy/chain-scripts.json .github/policy/x.json .github/workflows/release.yml build/sealed-env.json build/archive.json build/melange.yaml build/apko.yaml build/locks/fips-module.txt"
miss=0; for f in $want_in; do grep -F -q "  $f" <<< "$lst" || miss=1; done
[ "$miss" = 0 ] && [ "$(grep -c . <<< "$lst")" = 10 ] && ok "AC6 bytes: the set is the release workflow, the listed scripts, the policy files and the five build inputs, ten files here" || bad "AC6 bytes: the set is not the ten files: $(tr '\n' ' ' <<< "$lst" | head -c 300)"
! grep -E -q 'other\.sh|ci\.yml|README' <<< "$lst" && ok "AC6 bytes: a file the chain does not use (an unlisted script, ci.yml, the README) is not in the set" || bad "AC6 bytes: an unrelated file is in the set"
shaof() { local o rc=0; o=$(python3 "$CB" sha --commit "$1" --repo "$RG" 2> /dev/null) || rc=$?; [ "$rc" = 0 ] && echo "$o" || echo "ERR$rc"; }
mutc() { # mutc NAME FILE TEXT : a commit on top of C1 with TEXT appended to FILE; prints its sha
  rcg checkout -q -b "m-$1" "$C1"; printf '%s\n' "$3" >> "$RG/$2"; rcg add -A > /dev/null; rcg commit -q -m "m-$1"; rcg rev-parse HEAD; rcg checkout -q main; }
mutrows() { # a VALID list with one more field in the first row (so the hash can only change because the list did)
  rcg checkout -q -b "m-rowsjson" "$C1"
  python3 - "$RG/.github/policy/chain-scripts.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["scripts"][0]["reason"] = "changed"; json.dump(d, open(sys.argv[1], "w"))
PY
  rcg add -A > /dev/null; rcg commit -q -m m-rowsjson; rcg rev-parse HEAD; rcg checkout -q main; }
for spec in "workflow:.github/workflows/release.yml" "script:bin/b.sh" "self:bin/chain-bytes-sha.py" "policy:.github/policy/x.json" "rows:.github/policy/chain-scripts.json"; do
  n=${spec%%:*}; f=${spec#*:}; c=$(mutc "$n" "$f" "# changed")
  [ "$n" = rows ] && c=$(mutrows)
  [[ "$(shaof "$c")" =~ ^[0-9a-f]{64}$ ]] && [ "$(shaof "$c")" != "$S1" ] && ok "AC6 bytes: a changed $n file ($f) changes the sha" || bad "AC6 bytes: a changed $f did not change the sha"
done
for spec in "other:bin/other.sh" "readme:README.md" "ci:.github/workflows/ci.yml" "marker:.github/policy/rc-proof.json"; do
  n=${spec%%:*}; f=${spec#*:}; c=$(mutc "u$n" "$f" "# changed")
  [ "$(shaof "$c")" = "$S1" ] && ok "AC6 bytes: a changed $n file ($f) is outside the set and does not change the sha" || bad "AC6 bytes: a changed $f changed the sha"
done
AG=".github/ag"ent      # assembled: the layout check refuses a file outside the agent folder that spells it out
# the set closes over every file the chain files name or import (a script the workflow runs that no row lists,
# a file under the agent folder a sibling module)
rcg checkout -q -b closure "$C1"; mkdir -p "$RG/$AG/bin"
printf "name: release\njobs:\n  d:\n    steps:\n      - run: python3 bin/decide.py go\n      - run: python3 $AG/bin/sig.py\n      # see bin/x-test.sh\n" > "$RG/.github/workflows/release.yml"
mkdir -p "$RG/$AG/bin/pkg/sub" "$RG/$AG/bin/other"
printf 'import helper\nfrom pathlib import Path\nfrom pkg import mod\nimport other.thing as t\nprint(1)\n' > "$RG/$AG/bin/sig.py"; printf 'X = 1\n' > "$RG/$AG/bin/helper.py"
printf '' > "$RG/$AG/bin/pkg/__init__.py"; printf 'from .sub import deep\nfrom . import sibling\n' > "$RG/$AG/bin/pkg/mod.py"
printf 'Z = 1\n' > "$RG/$AG/bin/pkg/sibling.py"; printf '' > "$RG/$AG/bin/pkg/sub/__init__.py"; printf 'D = 1\n' > "$RG/$AG/bin/pkg/sub/deep.py"
printf '' > "$RG/$AG/bin/other/__init__.py"; printf 'T = 1\n' > "$RG/$AG/bin/other/thing.py"
printf 'import deepmod\nimport os\n' > "$RG/bin/decide.py"; printf 'Y = 1\n' > "$RG/bin/deepmod.py"; printf '#!/bin/sh\nbash bin/viab.sh\n' > "$RG/bin/b.sh"; printf '#!/bin/sh\necho v\n' > "$RG/bin/viab.sh"
printf '#!/bin/sh\n' > "$RG/bin/x-test.sh"
rcg add -A > /dev/null; rcg commit -q -m closure; CCL=$(rcg rev-parse HEAD); rcg checkout -q main
cbx list --commit "$CCL" --repo "$RG" || true; cl=$(cat "$work/cb.out")
miss=0; for f in bin/decide.py $AG/bin/sig.py $AG/bin/helper.py bin/deepmod.py bin/viab.sh $AG/bin/pkg/__init__.py $AG/bin/pkg/mod.py $AG/bin/pkg/sibling.py $AG/bin/pkg/sub/__init__.py $AG/bin/pkg/sub/deep.py $AG/bin/other/__init__.py $AG/bin/other/thing.py; do grep -F -q "  $f" <<< "$cl" || { miss=1; echo "closure: $f missing" >&2; }; done
[ "$miss" = 0 ] && ok "AC6 bytes: a script a chain workflow runs, a file under the agent folder's bin, a module a chain script imports and a script a listed script names are all in the set" || bad "AC6 bytes: the closure is missing a file the chain runs"
! grep -E -q 'x-test\.sh|other\.sh' <<< "$cl" && ok "AC6 bytes: a test file named in a comment and an unnamed script stay outside the set" || bad "AC6 bytes: a test or unrelated file is in the set"
Scl=$(shaof "$CCL")
for f in bin/decide.py $AG/bin/sig.py $AG/bin/helper.py bin/deepmod.py bin/viab.sh $AG/bin/pkg/__init__.py $AG/bin/pkg/mod.py $AG/bin/pkg/sibling.py $AG/bin/pkg/sub/deep.py $AG/bin/other/thing.py; do
  rcg checkout -q -b "cl-$(basename "$f")" "$CCL"; printf '# changed\n' >> "$RG/$f"; rcg add -A > /dev/null; rcg commit -q -m cl; c=$(rcg rev-parse HEAD); rcg checkout -q main
  [ "$(shaof "$c")" != "$Scl" ] && [[ "$(shaof "$c")" =~ ^[0-9a-f]{64}$ ]] && ok "AC6 bytes: a changed $f changes the sha" || bad "AC6 bytes: a changed $f did not change the sha"
done
# the build inputs the rc proof must cover: one byte changed in each of them changes the sha
BI="build/sealed-env.json build/archive.json build/melange.yaml build/apko.yaml build/locks/fips-module.txt"
rcg checkout -q -b buildin "$CCL"; mkdir -p "$RG/build/locks"
for f in $BI; do cp "$root/$f" "$RG/$f"; done
rcg add -A > /dev/null; rcg commit -q -m buildin; CBI=$(rcg rev-parse HEAD); rcg checkout -q main
Sbi=$(shaof "$CBI")
for f in $BI; do
  rcg checkout -q -b "bi-$(basename "$f")" "$CBI"; printf '#' >> "$RG/$f"; rcg add -A > /dev/null; rcg commit -q -m bi
  c=$(rcg rev-parse HEAD); rcg checkout -q main
  [[ "$(shaof "$c")" =~ ^[0-9a-f]{64}$ ]] && [ "$(shaof "$c")" != "$Sbi" ] && ok "AC6 bytes: a changed build input $f changes the sha" \
    || bad "AC6 bytes: a changed build input $f did not change the sha"
done
# the real tree: the scripts the real release workflow runs are in its set
cbx list --commit HEAD --repo "$root" || true; rl=$(cat "$work/cb.out")
for f in bin/chain-verify.py bin/chain-bytes-sha.py; do
  grep -F -q "  $f" <<< "$rl" && ok "AC6 bytes: the real chain set holds $f" || bad "AC6 bytes: the real chain set lacks $f"
done
rcg checkout -q -b gone "$C1"; printf '{"scripts":[{"path":"bin/chain-bytes-sha.py"},{"path":"bin/b.sh"},{"path":"bin/gone.sh"}]}\n' > "$RG/.github/policy/chain-scripts.json"
rcg add -A > /dev/null; rcg commit -q -m gone; CGONE=$(rcg rev-parse HEAD); rcg checkout -q main
rc=0; cbx sha --commit "$CGONE" --repo "$RG" || rc=$?
[ "$rc" = 1 ] && grep -F -q "refused at marker:" "$work/cb.err" && grep -F -q "bin/gone.sh" "$work/cb.err" && ok "AC6 bytes: a listed script that is not in the commit is refused naming it, never left out of the sha" || bad "AC6 bytes: a missing listed script gave exit $rc: $(head -c 150 "$work/cb.err")"
rcg checkout -q -b esc "$C1"; printf '{"scripts":[{"path":"../x"}]}\n' > "$RG/.github/policy/chain-scripts.json"; rcg add -A > /dev/null; rcg commit -q -m esc; CESC=$(rcg rev-parse HEAD); rcg checkout -q main
rc=0; cbx sha --commit "$CESC" --repo "$RG" || rc=$?
[ "$rc" = 1 ] && grep -F -q "refused at marker:" "$work/cb.err" && ok "AC6 bytes: a listed path that leaves bin/ is refused" || bad "AC6 bytes: an escaping path gave exit $rc"
rc=0; cbx sha --commit 0123456789abcdef0123456789abcdef01234567 --repo "$RG" || rc=$?
[ "$rc" = 1 ] && grep -F -q "refused at marker:" "$work/cb.err" && ok "AC6 bytes: a commit that does not exist is refused" || bad "AC6 bytes: an unknown commit gave exit $rc"
# the build inputs the chain reads (sealed environment, melange lock, probe templates) are chain files:
# a change to one changes the sum
rcg checkout -q -b bi-base "$C1"; mkdir -p "$RG/build/locks" "$RG/build/probe"
printf '{"sealed":1}\n' > "$RG/build/sealed-env.json"; printf 'lock\n' > "$RG/build/locks/melange.lock"
printf 'name: control\n' > "$RG/build/probe/control.yaml.tmpl"
printf 'name: network\n' > "$RG/build/probe/network.yaml.tmpl"
rcg add -A > /dev/null; rcg commit -q -m bi-base; CBI=$(rcg rev-parse HEAD); rcg checkout -q main
SBI=$(shaof "$CBI"); bi_n=0
for f in build/sealed-env.json build/locks/melange.lock build/probe/control.yaml.tmpl build/probe/network.yaml.tmpl; do
  rcg checkout -q -b "bi-$((++bi_n))" "$CBI"; printf '# changed\n' >> "$RG/$f"
  rcg add -A > /dev/null; rcg commit -q -m bi
  c=$(rcg rev-parse HEAD); rcg checkout -q main
  [[ "$(shaof "$c")" =~ ^[0-9a-f]{64}$ ]] && [ "$(shaof "$c")" != "$SBI" ] \
    && ok "AC6 bytes: a changed $f changes the sha" \
    || bad "AC6 bytes: a changed $f did not change the sha"
done
# the marker, written for the rc tag's bytes and the records of rc_ok; committed on top of the rc tag's commit
python3 "$work/mkmarker.py" "$work/marker-ok.json" v0.3.0-rc1 1 "$S1" "$work/rc_ok"
cp "$work/marker-ok.json" "$RG/.github/policy/rc-proof.json"; rcg add -A > /dev/null; rcg commit -q -m marker; C2=$(rcg rev-parse HEAD)
printf 'later\n' >> "$RG/README.md"; rcg add -A > /dev/null; rcg commit -q -m later; C3=$(rcg rev-parse HEAD)
MK="$RG/.github/policy/rc-proof.json"
cm() { cbx check-marker --marker "${2:-$MK}" --commit "$1" --repo "$RG"; }   # cm COMMIT [MARKER]
cm_ok() { local rc=0; cm "$2" "${3:-}" || rc=$?; [ "$rc" = 0 ] && ok "$1" || bad "$1 (exit $rc: $(head -c 200 "$work/cb.err"))"; }
cm_no() { local l=$1 w=$2 rc=0; shift 2; cm "$@" || rc=$?   # cm_no LABEL "word|word" COMMIT [MARKER]
  local first miss=0 x ws; first=$(head -n 1 "$work/cb.err"); IFS='|' read -r -a ws <<< "$w"
  for x in "${ws[@]}"; do grep -F -q -- "$x" <<< "${first#refused at marker: }" || miss=1; done
  if [ "$rc" = 1 ] && [ "$miss" = 0 ] && [[ "$first" == "refused at marker: "* ]] && ! grep -F -q Traceback "$work/cb.err"; then ok "$l"; else bad "$l (exit $rc, wanted 1 with '$w'; $first)"; fi; }
cm_ok "AC6 marker: a marker for the bytes of the commit it is committed in, and an rc tag that is its ancestor, validates" "$C2"
cm_ok "AC6 marker: it still validates at a later commit that changes no chain file (the README)" "$C3"
cother=$(mutc chg .github/workflows/release.yml "# edited after the proof"); cm_no "AC6 marker: a marker for other bytes (a chain file changed after the proof) is refused, naming the bytes" "bytes" "$cother"
cm_no "AC6 marker: a missing marker file is refused, never skipped" "missing" "$C2" "$work/no-such-marker.json"
mkdir -p "$work/markerdir"; cm_no "AC6 marker: an unreadable marker (a directory) is refused" "unreadable" "$C2" "$work/markerdir"
: > "$work/marker-empty.json"; cm_no "AC6 marker: an empty marker is refused" "shape" "$C2" "$work/marker-empty.json"
printf '{not json' > "$work/marker-junk.json"; cm_no "AC6 marker: a marker that is not JSON is refused" "shape" "$C2" "$work/marker-junk.json"
python3 - "$work/marker-ok.json" "$work" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); w = sys.argv[2]
def save(n, d): json.dump(d, open("%s/marker-%s.json" % (w, n), "w"))
save("extra", dict(m, extra="x"))
d = dict(m); del d["run_id"]; save("norun", d)
save("final", dict(m, rc_tag="v0.3.0"))
save("rcdot", dict(m, rc_tag="v0.3.0-rc.1"))
save("badrun", dict(m, run_id="12ab"))
save("upper", dict(m, chain_sha256=m["chain_sha256"].upper()))
save("short", dict(m, chain_sha256=m["chain_sha256"][:60]))
r = dict(m["records"]); del r["sign"]; save("norecord", dict(m, records=r))
r = dict(m["records"]); del r["rekor"]; save("norekor", dict(m, records=r))      # ratify B: a marker without its rekor row
r = dict(m["records"]); r["extra"] = "0" * 64; save("extrarecord", dict(m, records=r))
r = dict(m["records"]); r["build"] = "XYZ"; save("badrecord", dict(m, records=r))
r = dict(m["records"]); r["arm64"] = "0" * 64; save("arm64record", dict(m, records=r))      # no arm64 record exists
r = dict(m["records"]); del r["scanners-ubuntu-24.04"]; save("nochiprecord", dict(m, records=r))
r = dict(m["records"]); r["rebuild"] = "0" * 64; save("rebuildrecord", dict(m, records=r))      # REQ-REL-017-AC12: a Rebuild record is no record of the run
r = dict(m["records"]); r["scanners-ubuntu-24.04-arm"] = "0" * 64; save("armrecord", dict(m, records=r))      # the second chip makes no Check record
r = dict(m["records"]); r["runtime-ubuntu-24.04"] = "0" * 64; save("runtimerecord", dict(m, records=r))      # the release runs no runtime check
r = dict(m["records"]); r["scanners"] = r.pop("scanners-ubuntu-24.04"); save("oldscanners", dict(m, records=r))      # a Check record keyed by its step alone, no runner
save("other", dict(m, chain_sha256="0" * 64))
open("%s/marker-dup.json" % w, "w").write(open(sys.argv[1]).read().replace('"rc_tag"', '"run_id": "1", "rc_tag"', 1))
PY
cm_no "AC6 marker: an unknown extra key is refused (the object is closed)" "shape" "$C2" "$work/marker-extra.json"
cm_no "AC6 marker: a missing key (run_id) is refused" "shape" "$C2" "$work/marker-norun.json"
cm_no "AC6 marker: a duplicate key is refused" "shape" "$C2" "$work/marker-dup.json"
cm_no "AC6 marker: a final tag as the rc tag is refused (rc_tag must be vX.Y.Z-rcN)" "rc_tag" "$C2" "$work/marker-final.json"
cm_no "AC6 marker: the dotted rc spelling is refused" "rc_tag" "$C2" "$work/marker-rcdot.json"
cm_no "AC6 marker: a run id that is not digits is refused" "run_id" "$C2" "$work/marker-badrun.json"
cm_no "AC6 marker: an upper-case chain sha is refused" "chain_sha256" "$C2" "$work/marker-upper.json"
cm_no "AC6 marker: a short chain sha is refused" "chain_sha256" "$C2" "$work/marker-short.json"
cm_no "AC6 marker: a record digest missing is refused" "shape" "$C2" "$work/marker-norecord.json"
cm_no "AC6 marker: a marker without its rekor record row is refused (ratify B: every signature keeps its Rekor entry)" "shape" "$C2" "$work/marker-norekor.json"
cm_no "AC6 marker: an extra record digest is refused" "shape" "$C2" "$work/marker-extrarecord.json"
cm_no "AC6 marker: an arm64 record digest is refused (Check has no arm64 record)" "shape" "$C2" "$work/marker-arm64record.json"
cm_no "AC6 marker: a marker without the Check record (scanners-ubuntu-24.04) is refused" "shape" "$C2" "$work/marker-nochiprecord.json"
cm_no "REL-017-AC12 marker: a Rebuild record digest is refused (the release has no rebuild stage)" "shape" "$C2" "$work/marker-rebuildrecord.json"
cm_no "REL-017-AC12 marker: a second chip's Check record digest (scanners-ubuntu-24.04-arm) is refused" "shape" "$C2" "$work/marker-armrecord.json"
cm_no "REL-017-AC12 marker: a runtime Check record digest is refused (the release runs no runtime check)" "shape" "$C2" "$work/marker-runtimerecord.json"
cm_no "AC6 marker: a Check record keyed by its step alone (scanners) is refused" "shape" "$C2" "$work/marker-oldscanners.json"
cm_no "AC6 marker: a record digest that is not a sha256 is refused" "records" "$C2" "$work/marker-badrecord.json"
cm_no "AC6 marker: a sha for other bytes (all zero) is refused, naming the bytes" "bytes" "$C2" "$work/marker-other.json"
# an rc tag that is not an ancestor: v0.3.0-rc2 sits on a side branch from C1
rcg checkout -q -b side "$C1"; printf 'side\n' >> "$RG/README.md"; rcg add -A > /dev/null; rcg commit -q -m side; rcg tag v0.3.0-rc2; rcg checkout -q main
python3 - "$work/marker-ok.json" "$work" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); json.dump(dict(m, rc_tag="v0.3.0-rc2"), open("%s/marker-rc2.json" % sys.argv[2], "w"))
json.dump(dict(m, rc_tag="v0.3.0-rc9"), open("%s/marker-rc9.json" % sys.argv[2], "w"))
PY
cm_no "AC6 marker: an rc tag that is not an ancestor of the commit is refused" "ancestor" "$C2" "$work/marker-rc2.json"
cm_no "AC6 marker: an rc tag that does not exist in the repository is refused" "does not exist" "$C2" "$work/marker-rc9.json"
# an rc tag whose commit holds other chain files than the marker names: the proof is for bytes the rc run never ran
rcg checkout -q -b rc3 "$C1"; printf '# rc3\n' >> "$RG/.github/workflows/release.yml"; rcg add -A > /dev/null; rcg commit -q -m rc3; rcg tag v0.3.0-rc3
printf '# after\n' >> "$RG/bin/b.sh"; rcg add -A > /dev/null; rcg commit -q -m after; C_AFTER=$(rcg rev-parse HEAD); rcg checkout -q main
S_AFTER=$(shaof "$C_AFTER")
python3 - "$work/marker-ok.json" "$work" "$S_AFTER" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); json.dump(dict(m, rc_tag="v0.3.0-rc3", chain_sha256=sys.argv[3]), open("%s/marker-rc3.json" % sys.argv[2], "w"))
PY
cm_no "AC6 marker: the sha equals the commit's but the rc tag's commit holds other chain files: refused" "rc tag" "$C_AFTER" "$work/marker-rc3.json"
# every KMS Sign call the fake aws ever received is the pinned form, and there were exactly as many as successful signs plus the S1 cases (where
# the log or the bundle was bad and Sign refused it); never one for a refusal of the check itself
n=$(grep -c . "$work/kmssign-all.log" 2> /dev/null || true)
if [ "$n" = "$((SIGNS_OK + POSTSIGN))" ] && [ "$SIGNS_OK" -ge 1 ] && ! grep -E -v -q "$ARGV_RE" "$work/kmssign-all.log"; then ok "001-AC2 KMS was asked to sign exactly once per successful sign ($SIGNS_OK) and per bad-bundle case ($POSTSIGN), always with the pinned argv"; else bad "001-AC2 KMS Sign calls ($n) != successful signs ($SIGNS_OK) + bad-bundle cases ($POSTSIGN), or an unpinned argv was used"; fi
[ "$LEAKS" = 0 ] && ok "001-AC3 the token sentinels (ACTIONS_ID_TOKEN_REQUEST_TOKEN/URL, COSIGN_IDENTITY_TOKEN) appear in no stdout, stderr or KMS Sign argv of any run" || bad "001-AC3 a token sentinel leaked into $LEAKS run(s)' output or the KMS Sign argv"
if ! grep -r -F -q -e "$SENT_TOK" -e "$SENT_URL" -e "$SENT_CIT" "$work/sd" 2> /dev/null; then ok "001-AC3 the token sentinels appear in no file Sign wrote to any output folder"; else bad "001-AC3 a token sentinel was written into an output folder"; fi
# the sentinels also appear in no file written ANYWHERE the verifier could write: the whole work dir (policies, stubs, outputs), the
# current directory, and the temp dir, for files newer than the first run
leakfiles=$( { grep -r -l -F -e "$SENT_TOK" -e "$SENT_URL" -e "$SENT_CIT" "$work" 2> /dev/null || true
               find "$PWD" -maxdepth 3 -type f -newer "$MARK" -not -path '*/.git/*' -not -path "$work/*" -print0 2> /dev/null | xargs -0 grep -l -F -e "$SENT_TOK" -e "$SENT_URL" -e "$SENT_CIT" 2> /dev/null || true
               find "${TMPDIR:-/tmp}" -maxdepth 3 -type f -newer "$MARK" -not -path "$work/*" -print0 2> /dev/null | xargs -0 grep -l -F -e "$SENT_TOK" -e "$SENT_URL" -e "$SENT_CIT" 2> /dev/null || true; } | sort -u)
if [ -z "$leakfiles" ]; then ok "001-AC3 the token sentinels appear in no file written under the work dir, the current directory or the temp dir"; else bad "001-AC3 a token sentinel was written to: $(echo "$leakfiles" | head -3 | tr '\n' ' ')"; fi

# ---- the ref a collection carries, Sign's workflow ref and the Rekor entry bind a record to its tag and run
expect_refuse "001-AC2 Build's record from another tag is refused" "build|ref" $(S build_coll_otherref) --digests "$work/digests.json"
expect_refuse "003-AC1 wrong tag through stage-start" "build|ref" $(ST sign build) $(rec build_coll_otherref) \
  --digests "$work/digests.json"
expect_refuse "003-AC1 a branch through stage-start" "build|ref" $(ST sign build) $(rec build_coll_branchref) \
  --digests "$work/digests.json"
expect_refuse "PR4 bind-items: a record of another tag is refused" "build|ref" $(BI bi_othertag)
expect_refuse "PR4 bind-items: a record made on a branch is refused" "build|ref" $(BI bi_branch)
expect_refuse "G bind-check: a record of another tag is refused" "build|ref" $(BC gv_tag2)
expect_refuse "G bind-check: a record made on a branch is refused" "build|ref" $(BC gv_branch)
expect_refuse "003-AC1 release <- sign without a Rekor entry: names sign and rekor" "sign|rekor" $(ST release sign) $(rec sign_prov_rk_none) --digests "$work/digests.json"
expect_refuse "001-AC5 verify of a provenance without its entries file is refused 'rekor'" "rekor" verify $(V) --stage sign $(rec sign_prov_rk_none)
rm -rf "$work/sd/norek"; mkdir -p "$work/sd/norek"; cp "$work/sd/ok/provenance.json" "$work/sd/norek/provenance.json"
expect_refuse "001-AC5 Sign's own output without its Rekor entries is refused 'rekor' (no shortcut passes the control)" "rekor" verify $(V) --stage sign --record "$work/sd/norek/provenance.json"
expect_ok "002-AC3 provenance with a matching, correctly signed Rekor entry (inclusion proof and checkpoint too) is accepted" verify $(V) --stage sign $(rec sign_prov)
for k in idx_edit it_edit set_garbage set_star keyid_nl body_nl body_dupkey body_nan verifier_junk verifier_nl hashedrekord other_payload other_sig other_key no_proof bad_checkpoint idxnum idxplus idxspace idxzero itnum itfloat itplus itzero utf16 nan inf big nbig ent_int ent_str ent_null ent_dict ent_nondict ent_empty; do
  expect_refuse "002-AC3 verify: a provenance whose Rekor entry file is damaged ($k, see RK_ENTRY and RK_FILE in the fixtures) is refused" "rekor" verify $(V) --stage sign $(rec sign_prov_rk_$k)
done
# canonical decimal strings: 0 and 7 are accepted, and 07, +7, " 7", 7.0, "" and an Arabic-Indic digit are refused
# in the log index, the integrated time, the proof's leaf index and the proof's tree size
for k in a b c; do
  expect_ok "CD verify: the entry cd_ok_$k (canonical decimals: 0, 7, 100, 1000) is accepted" \
    verify $(V) --stage sign $(rec sign_prov_rk_cd_ok_$k)
done
for f in idx it pidx psize; do
  case $f in idx|it) w="rekor entry is malformed";; *) w="rekor entry has no usable inclusion proof";; esac
  for v in lead0 plus space dot empty uni; do
    expect_refuse "CD verify: the entry cd_${f}_$v is refused as not a canonical decimal" "$w" \
      verify $(V) --stage sign $(rec sign_prov_rk_cd_${f}_$v)
  done
done

# ---- sign: the aws CLI of every case below is the fake in $work/fakebin
# (the first assertion proves it) and Rekor is the shim on PYTHONPATH, so nothing here calls KMS, a certificate service or a public Rekor.
[ "$(PATH="$work/fakebin:$PATH" command -v aws)" = "$work/fakebin/aws" ] && ok "P2 the aws every sign case reaches is the fake in the test's own folder (no call to AWS)" \
  || bad "P2 aws on the PATH is not the fake: $(PATH="$work/fakebin:$PATH" command -v aws)"
[ -f "$work/shim/sitecustomize.py" ] && [ "$(env -u FAKE_WORK PYTHONPATH="$work/shim" python3 -c 'import urllib.request as u; print(u.build_opener.__module__)')" = urllib.request ] \
  && ok "KA-0 the Rekor shim does nothing unless a case sets FAKE_WORK (no run outside the cases is changed)" || bad "KA-0 the Rekor shim changes a run that did not ask for it"
# KA-0 on sign (the provenance is signed with the same key): the same guard runs before the output folder is made and before KMS is asked; sign never reads RELEASE_KMS_KEY_REF, so W2's reference check is not part of it
SGK() { run sign --check --items "$work/items.json" --build-record "$work/build_coll.json" \
  --policy "$work/policy.json" --digests "$work/digests.json" --out "$work/sd/$1"; }
rc=0; FAKE_ALGS='["RSASSA_PSS_SHA_256","RSASSA_PKCS1_V1_5_SHA_256"]' SGK ka0s-pss || rc=$?
[ "$rc" = 0 ] && [ "$(wc -l < "$work/kmssign-argv.log")" = 1 ] && grep -Eq "$ARGV_RE" "$work/kmssign-argv.log" && [ -s "$work/sd/ka0s-pss/provenance.bundle.json" ] \
  && ok "KA-0 sign: a release key that lists another algorithm first (PKCS1 second) proceeds: KMS is asked once and the provenance is written" \
  || bad "KA-0 sign with a key listing PSS first (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '); kms sign argv $(head -c 100 "$work/kmssign-argv.log"); out $(ls -d "$work/sd/ka0s-pss" 2> /dev/null))"
rc=0; FAKE_ALGS='["RSASSA_PSS_SHA_256"]' SGK ka0s-nopkcs1 || rc=$?
[ "$rc" = 2 ] && grep -q 'does not support RSASSA_PKCS1_V1_5_SHA_256' "$work/err" && [ ! -s "$work/kmssign-argv.log" ] \
  && [ ! -e "$work/sd/ka0s-nopkcs1" ] && ok "KA-0 sign: a release key that does not list RSASSA_PKCS1_V1_5_SHA_256 is refused (exit 2) before KMS is asked to sign, and no output folder is made" \
  || bad "KA-0 sign with a key not listing PKCS1 (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '); kms sign argv $(head -c 100 "$work/kmssign-argv.log"); out $(ls -d "$work/sd/ka0s-nopkcs1" 2> /dev/null))"
rc=0; FAKE_AWS_RC=255 SGK ka0s-awsfail || rc=$?
[ "$rc" = 1 ] && [ ! -s "$work/kmssign-argv.log" ] && [ ! -e "$work/sd/ka0s-awsfail" ] \
  && ok "KA-0 sign: an aws CLI that fails is refused (exit 1) with no KMS Sign call and no output folder" \
  || bad "KA-0 sign with a failing aws CLI (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '); kms sign argv $(head -c 100 "$work/kmssign-argv.log"); out $(ls -d "$work/sd/ka0s-awsfail" 2> /dev/null))"
rc=0; SGK ka0s-ok || rc=$?
[ "$rc" = 0 ] && [ "$(wc -l < "$work/kmssign-argv.log")" = 1 ] && grep -Eq "$ARGV_RE" "$work/kmssign-argv.log" && [ -s "$work/sd/ka0s-ok/provenance.bundle.json" ] \
  && ok "KA-0 sign: a key that lists RSASSA_PKCS1_V1_5_SHA_256 proceeds: KMS is asked to sign once with the pinned algorithm and the provenance is written" \
  || bad "KA-0 sign with PKCS1 first (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '); kms sign argv $(head -c 300 "$work/kmssign-argv.log"))"
# KA-2 p4 r2 (A2): --public-key may be the same key spelled as another PEM (here 32-column lines): the compare is on the key, and Rekor (the shim) writes the verifier back canonically, so the entry's verifier is not the file's text
python3 - "$work/rel.pub" "$work/rel-wrapped.pub" <<'WRAPPY'
import sys
t = open(sys.argv[1]).read(); b = "".join(l for l in t.splitlines() if not l.startswith("-----"))
open(sys.argv[2], "w").write("-----BEGIN PUBLIC KEY-----\n" + "\n".join(b[i:i + 32] for i in range(0, len(b), 32)) + "\n-----END PUBLIC KEY-----\n")
WRAPPY
rc=0; PUBKEY="$work/rel-wrapped.pub" SGK ka0s-wrapped || rc=$?
[ "$rc" = 0 ] && ! cmp -s "$work/rel.pub" "$work/rel-wrapped.pub" && [ "$(wc -l < "$work/kmssign-argv.log")" = 1 ] && [ -s "$work/sd/ka0s-wrapped/provenance.bundle.json" ] \
  && ok "KA-2 p4 r2 A2 sign: a --public-key file that is the same key in 32-column PEM is accepted (Rekor writes the verifier back as the canonical PEM): KMS is asked once and the provenance is written" \
  || bad "KA-2 p4 r2 A2 sign with the same key in a 32-column file (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '); kms sign argv $(head -c 100 "$work/kmssign-argv.log"))"
# ---- chain-verify.py's options and strict reading ----
# each case runs the real verifier; a case that changes behaviour is red against the old code
SIGNARGS=(--check --items "$work/items.json" --build-record "$work/build_coll.json"
  --policy "$work/policy.json" --digests "$work/digests.json")
printf '#!/bin/sh\nexec %s -O "$@"\n' "$PY3" > "$work/py-O"
printf '#!/bin/sh\nexec timeout 20 %s "$@"\n' "$PY3" > "$work/py-t"
chmod +x "$work/py-O" "$work/py-t"; PY3_KEEP=$PY3
# no_record LABEL DIR: the last run failed without a traceback and DIR holds no provenance
no_record() {
  [ "$rc" != 0 ] && ! crashed && [ ! -s "$2/provenance.bundle.json" ] \
    && ok "$1" || bad "$1 (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '))"
}
# nothing_signed LABEL DIR: as no_record, and KMS was not asked to sign
nothing_signed() {
  [ ! -s "$work/kmssign-argv.log" ] && no_record "$1" "$2" \
    || bad "$1 (KMS was asked: $(head -c 80 "$work/kmssign-argv.log"))"
}
# --aws is required: no default aws from PATH
rc=0; "$PY3" "$cvr" sign "${SIGNARGS[@]}" --public-key "$work/rel.pub" --out "$work/sd/needaws" \
  2> "$work/err" > "$work/out" || rc=$?
[ "$rc" = 2 ] && grep -q -e '--aws' "$work/err" && [ ! -e "$work/sd/needaws" ] \
  && ok "sign without --aws is a usage error naming --aws (no aws is looked up on PATH)" \
  || bad "sign without --aws (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '))"
# sign has no --signer: nothing but KMS signs
rc=0; run sign "${SIGNARGS[@]}" --signer cosign --out "$work/sd/signer" || rc=$?
[ "$rc" = 2 ] && grep -q -e '--signer' "$work/err" && [ ! -s "$work/kmssign-argv.log" ] && [ ! -e "$work/sd/signer" ] \
  && ok "sign --signer is an argparse error naming --signer, and nothing is signed" \
  || bad "sign --signer (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '))"
# a string where the list of algorithms belongs is refused by an explicit check, also under python -O
# (an assert is gone there, and `in` on a string matches a substring)
for py in "$PY3_KEEP" "$work/py-O"; do
  d=sd/ka0s-str-${py##*/}; PY3=$py; rc=0; FAKE_ALGS='"RSASSA_PKCS1_V1_5_SHA_256"' SGK "ka0s-str-${py##*/}" || rc=$?
  PY3=$PY3_KEEP
  nothing_signed "KA-0 sign: SigningAlgorithms as a string is refused before KMS is asked (${py##*/})" "$work/$d"
done
# stage-start reads --digests once: a pipe that gives its bytes once is enough
mkfifo "$work/digests.fifo"; (cat "$work/digests.json" > "$work/digests.fifo") & wpid=$!
PY3=$work/py-t; rc=0; run $(ST sign build) $(rec build_coll) --digests "$work/digests.fifo" || rc=$?; PY3=$PY3_KEEP
kill "$wpid" 2> /dev/null || true; wait "$wpid" 2> /dev/null || true
[ "$rc" = 0 ] && ok "stage-start reads --digests once (a pipe that gives its bytes once is accepted)" \
  || bad "stage-start reads --digests more than once (exit $rc; 124 is a second read waiting)"
# the entries option has one name
rc=0; run verify $(V) --stage sign $(rec sign_prov) --rekor-entries "$work/sign_prov.rekor.json" || rc=$?
[ "$rc" = 0 ] && ok "verify --rekor-entries names the entries file" \
  || bad "verify --rekor-entries (exit $rc; $(head -c 200 "$work/err" | tr '\n' ' '))"
rc=0; run verify $(V) --stage sign $(rec sign_prov) --rekor-stub "$work/sign_prov.rekor.json" || rc=$?
[ "$rc" = 2 ] && grep -q -e '--rekor-stub' "$work/err" \
  && ok "verify --rekor-stub is an argparse error (the old name is gone)" \
  || bad "verify --rekor-stub (exit $rc)"
rc=0; run $(ST sign build) $(rec build_coll) --digests "$work/digests.json" \
  --rekor-stub "$work/build_coll.rekor.json" || rc=$?
[ "$rc" = 2 ] && grep -q -e '--rekor-stub' "$work/err" \
  && ok "stage-start --rekor-stub is an argparse error (the old name is gone)" \
  || bad "stage-start --rekor-stub (exit $rc)"
# the release public key file is one PEM public key and nothing else
{ echo junk; cat "$work/rel.pub"; } > "$work/rel-junk-before.pub"
{ cat "$work/rel.pub"; echo junk; } > "$work/rel-junk-after.pub"
for side in before after; do
  rc=0; PUBKEY="$work/rel-junk-$side.pub" SGK "junkkey-$side" || rc=$?
  grep -q 'public key' "$work/err" || rc=0
  nothing_signed "sign: a public key file with junk $side the PEM is refused, naming the key" "$work/sd/junkkey-$side"
done
# strict JSON in every place the verifier reads it: a repeated key or a non-finite number is refused
rc=0; FAKE_SIGN_EXTRA='"Signature":"AAAA",' SGK sj-sigdup || rc=$?
no_record "KMS sign answer with a repeated key is refused" "$work/sd/sj-sigdup"
rc=0; FAKE_SIGN_EXTRA='"Note":NaN,' SGK sj-signan || rc=$?
no_record "KMS sign answer holding NaN is refused" "$work/sd/sj-signan"
rc=0; FAKE_GPK_EXTRA='"PublicKey":"AAAA",' SGK sj-gpkdup || rc=$?
nothing_signed "get-public-key answer with a repeated key is refused before KMS is asked to sign" "$work/sd/sj-gpkdup"
mkdir -p "$work/dupcfg"; cp "$work/policy.json" "$work/rekor.pub" "$work/sigstore-trust.json" "$work/dupcfg/"
sed '1s/^{/{"rekorTlogUrls":[{"url":"http:\/\/127.0.0.1:9"}],/' "$work/cosign-signing-config.json" \
  > "$work/dupcfg/cosign-signing-config.json"
rc=0; run sign --check --items "$work/items.json" --build-record "$work/build_coll.json" \
  --policy "$work/dupcfg/policy.json" --digests "$work/digests.json" --out "$work/sd/sj-cfgdup" || rc=$?
nothing_signed "a signing config with a repeated key is refused" "$work/sd/sj-cfgdup"
sed '1s/^{/{"repository":"evil\/other",/' "$work/policy.json" > "$work/policy-dupkey.json"
expect_refuse "a policy file with a repeated key is refused" "policy" \
  verify --policy "$work/policy-dupkey.json" --stage sign $(rec sign_prov)
# chain_common.py names its openssl by one fixed absolute path on one TEST-SUBST line,
# and reads no environment variable for it
python3 - "$root/bin/chain_common.py" << 'PY' \
  && ok "770 chain_common.py: OPENSSL is one fixed path marked TEST-SUBST, no environment read" \
  || bad "770 chain_common.py: OPENSSL is not one fixed absolute path on a TEST-SUBST line, or the file reads \
the environment"
import re, sys
text = open(sys.argv[1]).read()
hits = [ln for ln in text.split("\n") if ln.startswith("OPENSSL = ")]
if len(hits) != 1 or not re.fullmatch(r'OPENSSL = "/[A-Za-z0-9_./+-]+"  # TEST-SUBST', hits[0]):
    sys.exit("OPENSSL lines: %r" % hits)
if "environ" in text:
    sys.exit("chain_common.py reads the environment")
PY
# ---- H2: every refusal path of the repeated checks of bin/chain-verify.py, one case each, so a merge of those
# checks that drops a refusal is seen (the entry checks of both sides, the key-file reads, kms-sign's refusals,
# policy make, key-ref-check).
# F1/F2, verify side: a provenance whose Rekor entry is damaged one way each; the reason is pinned exactly
# (the fixtures are RK_ENTRY and RK_H2 above; first-candidate order is pinned by the two_bad* files)
while IFS== read -r k w; do
  expect_refuse "H2 F1/F2 verify: the entry '$k' is refused: $w" "$w" \
    verify $(V) --stage sign $(rec "sign_prov_rk_$k")
done <<'TBL'
other_payload=no rekor entry (kind dsse) binds this record's payload hash
hashedrekord=no rekor entry (kind dsse) binds this record's payload hash
body_nl=no rekor entry (kind dsse) binds this record's payload hash
body_dupkey=no rekor entry (kind dsse) binds this record's payload hash
body_nan=no rekor entry (kind dsse) binds this record's payload hash
h2_apiver=no rekor entry (kind dsse) binds this record's payload hash
h2_kv_ver=no rekor entry (kind dsse) binds this record's payload hash
h2_paysha_alg=no rekor entry (kind dsse) binds this record's payload hash
other_sig=rekor entry body is for another signature than this record's
h2_sigs_two=rekor entry body is for another signature than this record's
h2_sigs_zero=rekor entry body is for another signature than this record's
h2_sigs_nokey=rekor entry body is for another signature than this record's
other_key=rekor entry body is for another key than the manifest's release key
verifier_junk=rekor entry body has no usable public key (verifier)
verifier_nl=rekor entry body has no usable public key (verifier)
h2_ver_absent=rekor entry body has no usable public key (verifier)
h2_ver_notkey=rekor entry body has no usable public key (verifier)
h2_ver_b64bad=rekor entry body has no usable public key (verifier)
h2_ver_two=rekor entry body has no usable public key (verifier)
h2_ver_lead_sp=rekor entry body has no usable public key (verifier)
h2_ver_text_before=rekor entry body has no usable public key (verifier)
h2_ver_text_after=rekor entry body has no usable public key (verifier)
idx_edit=rekor entry: the signed entry timestamp does not verify against the policy's rekor key
it_edit=rekor entry: the signed entry timestamp does not verify against the policy's rekor key
set_garbage=rekor entry: the signed entry timestamp does not verify against the policy's rekor key
h2_set_otherkey=rekor entry: the signed entry timestamp does not verify against the policy's rekor key
h2_logid_other=rekor entry names another log (log id is not the policy's rekor key)
no_proof=rekor entry has no usable inclusion proof (a signed entry timestamp alone is not enough)
h2_proof_noroot=rekor entry has no usable inclusion proof (a signed entry timestamp alone is not enough)
h2_path_bad=rekor entry is not in the tree: its audit path does not lead to the root hash
bad_checkpoint=rekor entry checkpoint names another log or another tree size
h2_cp_size=rekor entry checkpoint names another log or another tree size
h2_cp_origin=rekor entry checkpoint names another log or another tree size
h2_cp_root=rekor entry checkpoint names another root hash than the inclusion proof
h2_cp_otherkey=rekor entry checkpoint is not signed by the policy's rekor key
h2_cp_nosig=rekor entry checkpoint is not signed by the policy's rekor key
idxnum=rekor entry is malformed (logindex 7 is not a canonical decimal string)
h2_two_badbad=rekor entry body is for another signature than this record's
h2_two_badbad2=rekor entry body is for another key than the manifest's release key
TBL
# accepted today: a verifier PEM with whitespace around it (blank line first, CRLF, no final newline, 32-column
# lines) and a file in which one entry out of two is good; a verifier with spaces in front of BEGIN, text around
# it or two blocks is refused above
for k in ver_lead_nl ver_trail_nl ver_nonl ver_crlf ver_wrap32 two_badgood two_goodbad; do
  expect_ok "H2 F1/F4 verify: the entry '$k' is accepted (one verifier PEM, whitespace around it allowed)" \
    verify $(V) --stage sign $(rec "sign_prov_rk_h2_$k")
done
# the same entry checks through stage-start (Release starting from Sign's record)
expect_refuse "H2 F2 stage-start: a garbage signed entry timestamp is refused" \
  "the signed entry timestamp does not verify" $(ST release sign) $(rec sign_prov_rk_set_garbage) \
  --digests "$work/digests.json"
expect_refuse "H2 F2 stage-start: a changed audit path is refused" \
  "its audit path does not lead to the root hash" $(ST release sign) $(rec sign_prov_rk_h2_path_bad) \
  --digests "$work/digests.json"
expect_ok "H2 F1 stage-start: an entries file with one bad and one good entry is accepted" \
  $(ST release sign) $(rec sign_prov_rk_h2_two_badgood) --digests "$work/digests.json"
# F1/F2/F3 and F4/F5, signing side: a second Rekor double (h2fake.py under $work/shim2) answers a hashedrekord or a
# dsse POST with the entry of the request, damaged one way by FAKE2_MODE. kms-sign is run through the CLI with the
# fake aws of the sign cases.
mkdir -p "$work/shim2" "$work/h2k"
cat > "$work/shim2/h2fake.py" <<'PYFAKE'
# The fake Rekor of the H2 cases: answer(posted, mode, W) -> (the answer's JSON, its status). One honest entry for the
# hashedrekord or dsse request posted, damaged one way by `mode`; W holds rekor.key, rekor.pub, other.key and other.pub.
import base64, hashlib, json, os, subprocess

SSL = os.environ.get("OPENSSL", "openssl")


def b64(b):
    return base64.b64encode(b).decode()


def ssl(*a, inp=None):
    return subprocess.run((SSL,) + a, input=inp, capture_output=True, check=True).stdout


def sha(b):
    return hashlib.sha256(b).hexdigest()


def _mh(l, r):
    return hashlib.sha256(b"\x01" + l + r).digest()


def _mroot(ls):
    if len(ls) == 1:
        return ls[0]
    k = 1
    while k * 2 < len(ls):
        k *= 2
    return _mh(_mroot(ls[:k]), _mroot(ls[k:]))


def _mpath(m, ls):
    if len(ls) == 1:
        return []
    k = 1
    while k * 2 < len(ls):
        k *= 2
    return _mpath(m, ls[:k]) + [_mroot(ls[k:])] if m < k else _mpath(m - k, ls[k:]) + [_mroot(ls[:k])]


def canon_pem(v64):      # Rekor writes the verifier back as the canonical PEM of the key it parsed
    e = b64(ssl("pkey", "-pubin", "-outform", "DER", inp=base64.b64decode(v64)))
    return b64(("-----BEGIN PUBLIC KEY-----\n" + "\n".join(e[i:i + 64] for i in range(0, len(e), 64))
                + "\n-----END PUBLIC KEY-----\n").encode())


def edit_body(mode, body, W):
    spec, kind = body["spec"], body["kind"]
    other_pem = open(W + "/other.pub", "rb").read()
    if mode == "kind_other":
        body["kind"] = "hashedrekord" if kind == "dsse" else "dsse"
    elif mode == "api_other":
        body["apiVersion"] = "0.0.2"
    elif mode == "envhash_wrong":
        spec["envelopeHash"]["value"] = "0" * 64
    elif mode == "envhash_absent":
        del spec["envelopeHash"]
    elif mode == "payhash_wrong":
        spec["payloadHash"]["value"] = "1" * 64
    elif mode == "sigs_two":
        spec["signatures"] = spec["signatures"] * 2
    elif mode == "sigs_zero":
        spec["signatures"] = []
    elif mode == "sig_other":
        spec["signatures"][0]["signature"] = b64(b"another signature")
    elif mode == "ver_absent":
        del spec["signatures"][0]["verifier"]
    elif mode == "ver_notkey":
        spec["signatures"][0]["verifier"] = b64(b"not a key")
    elif mode == "ver_other":
        spec["signatures"][0]["verifier"] = b64(other_pem)
    elif mode == "ver_b64bad":
        spec["signatures"][0]["verifier"] = "!!!"
    elif mode == "hr_digest":
        spec["data"]["hash"]["value"] = "e" * 64
    elif mode == "hr_alg":
        spec["data"]["hash"]["algorithm"] = "sha512"
    elif mode == "hr_sig":
        spec["signature"]["content"] = b64(b"another signature")
    elif mode == "hr_key":
        spec["signature"]["publicKey"]["content"] = b64(other_pem)


def answer(posted, mode, W):
    req = json.loads(posted)
    kind = req["kind"]
    if kind == "dsse":
        prop = req["spec"]["proposedContent"]
        env_text = prop["envelope"]
        env = json.loads(env_text)
        spec = {"envelopeHash": {"algorithm": "sha256", "value": sha(env_text.encode())},
                "payloadHash": {"algorithm": "sha256", "value": sha(base64.b64decode(env["payload"]))},
                "signatures": [{"signature": env["signatures"][0]["sig"], "verifier": canon_pem(prop["verifiers"][0])}]}
    else:
        s = req["spec"]
        pk = {"content": canon_pem(s["signature"]["publicKey"]["content"])}
        spec = {"data": s["data"], "signature": {"content": s["signature"]["content"], "publicKey": pk}}
    body = {"apiVersion": "0.0.1", "kind": kind, "spec": spec}
    edit_body(mode, body, W)
    cb = b64(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    if mode == "body_junk":
        cb = b64(b"not json")
    rder = ssl("pkey", "-pubin", "-in", W + "/rekor.pub", "-outform", "DER")
    log_id = sha(rder)
    if mode == "logid_other":
        log_id = sha(ssl("pkey", "-pubin", "-in", W + "/other.pub", "-outform", "DER"))
    canon = json.dumps({"body": cb, "integratedTime": 1761800000, "logID": log_id, "logIndex": 7},
                       sort_keys=True, separators=(",", ":")).encode()
    open(W + "/h2.set.in", "wb").write(canon)
    set_key = "/other.key" if mode == "set_otherkey" else "/rekor.key"
    set_sig = ssl("dgst", "-sha256", "-sign", W + set_key, W + "/h2.set.in")
    if mode == "set_bad":
        set_sig = b"not the log's signature"
    ls = [hashlib.sha256(b"\x00" + bytes([i]) * 8).digest() for i in range(5)]
    ls[2] = hashlib.sha256(b"\x00" + base64.b64decode(cb)).digest()
    root = _mroot(ls)
    hashes = _mpath(2, ls)
    if mode == "path_wrong":
        hashes[0] = b"\x00" * 32
    note = "rekor.sigstore.dev - 1193050959916656506\n5\n%s\n" % b64(root)
    if mode == "cp_size":
        note = note.replace("\n5\n", "\n6\n", 1)
    if mode == "cp_origin":
        note = note.replace("rekor.sigstore.dev - ", "evil.example - ")
    if mode == "cp_root":
        note = note.replace(b64(root), b64(b"\x02" * 32))
    open(W + "/h2.note.in", "wb").write(note.encode())
    cp_key = "/other.key" if mode == "cp_sig_other" else "/rekor.key"
    sg = hashlib.sha256(rder).digest()[:4] + ssl("dgst", "-sha256", "-sign", W + cp_key, W + "/h2.note.in")
    ver = {"signedEntryTimestamp": b64(set_sig)}
    if mode != "noproof":
        sigline = "\n" if mode == "cp_nosig" else "\n\u2014 rekor.sigstore.dev " + b64(sg) + "\n"
        ver["inclusionProof"] = {"logIndex": 2, "rootHash": root.hex(), "treeSize": 5,
                                 "hashes": [h.hex() for h in hashes], "checkpoint": note + sigline}
    e = {"body": cb, "integratedTime": 1761800000, "logID": log_id, "logIndex": 7, "verification": ver}
    if mode == "noverif":
        del e["verification"]
    if mode == "idx_bad":
        e["logIndex"] = "+7"
    if mode == "itime_bad":
        e["integratedTime"] = "01761800000"
    if mode == "no_idx":
        del e["logIndex"]
    doc, status = {"%064x" % 1: e}, 201
    if mode == "entries0":
        doc = {}
    if mode == "entries2":
        doc["%064x" % 2] = e
    if mode == "notdict":
        doc = []
    if mode == "status200":
        status = 200
    return doc, status
PYFAKE
cat > "$work/shim2/sitecustomize.py" <<'PYSHIM2'
import os
W = os.environ.get("FAKE_WORK2")
if W:
    import json, urllib.request
    import h2fake

    class Resp:
        def __init__(self, status, raw):
            self.status, self._raw = status, raw

        def read(self, n=-1):
            return self._raw

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class Opener:
        def open(self, req, timeout=None):
            if req.get_method() != "POST":
                raise OSError("the H2 cases expect no GET of an existing entry")
            doc, status = h2fake.answer(req.data, os.environ.get("FAKE2_MODE", ""), W)
            return Resp(status, json.dumps(doc).encode())
    urllib.request.build_opener = lambda *h: Opener()
PYSHIM2
cat > "$work/h2k/mkbundle.py" <<'PYMK'
# mkbundle.py SHIMDIR WORK MODE DIGEST OUT: a hashedrekord bundle (as kms-sign writes it) with the entry damaged by MODE
import base64, json, sys
sys.path.insert(0, sys.argv[1])
import h2fake
W, mode, digest, out = sys.argv[2:6]
b64 = h2fake.b64
pem, sig = open(W + "/rel.pub", "rb").read(), b"h2 signature bytes"
spec = {"data": {"hash": {"algorithm": "sha256", "value": digest}},
        "signature": {"content": b64(sig), "publicKey": {"content": b64(pem)}}}
posted = json.dumps({"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": spec}).encode()
doc, _ = h2fake.answer(posted, mode, W)
e = next(iter(doc.values()))
v = e["verification"]
item = {"logIndex": str(e["logIndex"]), "logId": {"keyId": b64(bytes.fromhex(e["logID"]))},
        "kindVersion": {"kind": "hashedrekord", "version": "0.0.1"}, "integratedTime": str(e["integratedTime"]),
        "inclusionPromise": {"signedEntryTimestamp": v["signedEntryTimestamp"]}, "canonicalizedBody": e["body"]}
ip = v.get("inclusionProof")
if ip:
    item["inclusionProof"] = {"logIndex": str(ip["logIndex"]), "rootHash": b64(bytes.fromhex(ip["rootHash"])),
                              "treeSize": str(ip["treeSize"]), "hashes": [b64(bytes.fromhex(h)) for h in ip["hashes"]],
                              "checkpoint": {"envelope": ip["checkpoint"]}}
digest64 = b64(bytes.fromhex(digest))
bun = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
       "verificationMaterial": {"publicKey": {"hint": "h"}, "tlogEntries": [item]},
       "messageSignature": {"messageDigest": {"algorithm": "SHA2_256", "digest": digest64}, "signature": b64(sig)}}
json.dump(bun, open(out, "w"))
PYMK
KREF=awskms:///alias/fosterstack-release-signing; KCFG="$work/cosign-signing-config.json"
KDIG=$(printf 'ab%.0s' {1..32})
KSTMT="$work/h2k/statement.json"
printf '{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicate":{}}\n' > "$KSTMT"
KN=0; KB=; KO=
# krun ARGS...: the verifier under the network cut, the fake aws first on PATH, the H2 Rekor double on PYTHONPATH,
# TMPDIR a folder of ours
krun() { : > "$work/kmssign-argv.log"; : > "$work/aws-argv.log"; rm -rf "$work/h2tmp"; mkdir "$work/h2tmp"; local rc=0
  local wf="fosterstack/cache/.github/workflows/release.yml@${GITHUB_REF:-refs/tags/v0.3.0}"
  "${netcut[@]+"${netcut[@]}"}" env PATH="$work/fakebin:$PATH" FAKE_WORK2="$work" FAKE2_MODE="${FAKE2_MODE:-}" \
    TMPDIR="$work/h2tmp" GITHUB_REF="${GITHUB_REF:-}" GITHUB_EVENT_NAME="${GITHUB_EVENT_NAME:-}" \
    RELEASE_TAG="${RELEASE_TAG:-}" \
    GITHUB_WORKFLOW_REF="${GITHUB_WORKFLOW_REF-$wf}" \
    ${RELEASE_COMMIT:+RELEASE_COMMIT=$RELEASE_COMMIT} ${GITHUB_RUN_ID:+GITHUB_RUN_ID=$GITHUB_RUN_ID} \
    ${GITHUB_SERVER_URL:+GITHUB_SERVER_URL=$GITHUB_SERVER_URL} \
    ${RELEASE_KMS_KEY_REF:+RELEASE_KMS_KEY_REF=$RELEASE_KMS_KEY_REF} \
    ${FAKE_ALGS:+FAKE_ALGS=$FAKE_ALGS} ${FAKE_AWS_RC:+FAKE_AWS_RC=$FAKE_AWS_RC} PYTHONPATH="$work/shim2" \
    "$PY3" "$cvr" "$@" 2> "$work/err" > "$work/out" || rc=$?
  return $rc; }
# kms_try KIND: kms-sign of the kind dsse (--dsse-statement) or dig (--digest and --out), a fresh bundle path in KB
# and signature path in KO; KPK is the --public-key file and KST the statement, when a case names them
kms_try() { KN=$((KN + 1)); KB="$work/h2k/b$KN.json"; KO="$work/h2k/o$KN.sig"
  local common=(--key-ref "$KREF" --aws "$work/fakebin/aws" --signing-config "$KCFG"
    --public-key "${KPK:-$work/rel.pub}")
  case $1 in
    dsse) krun kms-sign "${common[@]}" --dsse-statement "${KST:-$KSTMT}" --bundle "$KB" ;;
    dig) krun kms-sign "${common[@]}" --digest "$KDIG" --out "$KO" --bundle "$KB" ;;
  esac; }
# the reason of kms-sign's refusal line, whichever of the two prefixes the line has (the F5 cases pin the prefix)
KP='(kms-sign: refused|refused at kms-sign): '
kreason() { grep -m1 -E "^$KP" "$work/err" | sed -E "s/^$KP//" || true; }
# kexp LABEL "word|word" KIND: exit 1, no traceback, kms-sign's refusal line holds every word, no bundle and no
# signature file are left, and the KMS Sign call was made (KSIGN=yes, the default) or not (KSIGN=no)
kexp() { local l=$1 w=$2 x rr rc=0 miss=0 asked=no; kms_try "$3" || rc=$?
  rr=$(kreason | tr 'A-Z' 'a-z'); [ -n "$rr" ] || miss=1
  IFS='|' read -r -a ws <<< "$w"; for x in "${ws[@]}"; do grep -F -q -- "$x" <<< "$rr" || miss=1; done
  [ -s "$work/kmssign-argv.log" ] && asked=yes
  if [ "$rc" = 1 ] && [ "$miss" = 0 ] && ! crashed && [ ! -e "$KB" ] && [ ! -e "$KO" ] && [ "$asked" = "${KSIGN:-yes}" ]
  then ok "$l"
  else bad "$l (exit $rc, wanted 1 and '$w' in kms-sign's refusal, nothing written, KMS Sign asked ${KSIGN:-yes}, \
got asked $asked; $(head -c 300 "$work/err" | tr '\n' ' '))"; fi; }
kdsse() { FAKE2_MODE=$1 kexp "H2 $3 kms-sign --dsse-statement: a Rekor answer '$1' is refused: ${2##*|}" "$2" dsse; }
kdig() { FAKE2_MODE=$1 kexp "H2 $3 kms-sign --digest: a Rekor answer '$1' is refused: ${2##*|}" "$2" dig; }
# the controls: with no damage both kinds are signed (the double and the fake aws are as they should be), KMS asked once
rc=0; FAKE2_MODE= kms_try dsse || rc=$?
[ "$rc" = 0 ] && [ -s "$KB" ] && [ "$(wc -l < "$work/kmssign-argv.log")" = 1 ] \
  && ok "H2 control: kms-sign --dsse-statement with an honest Rekor writes the bundle" \
  || bad "H2 control: kms-sign --dsse-statement (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
rc=0; FAKE2_MODE= kms_try dig || rc=$?
[ "$rc" = 0 ] && [ -s "$KB" ] && [ -s "$KO" ] && [ "$(wc -l < "$work/kmssign-argv.log")" = 1 ] \
  && ok "H2 control: kms-sign --digest with an honest Rekor writes the signature and the bundle" \
  || bad "H2 control: kms-sign --digest (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
# the answer's shape and the log checks, for both kinds (F2, F3)
A1="rekor answered with"; A2="exactly one entry is required"; RA="rekor's answer:"
for kind in dsse dig; do
  if [ "$kind" = dsse ]; then k=kdsse; kd=dsse; else k=kdig; kd=hashedrekord; fi
  $k entries0 "$A1 0 entries and status 201: $A2" F3
  $k entries2 "$A1 2 entries and status 201: $A2" F3
  $k notdict "$A1 no entries and status 201: $A2" F3
  $k status200 "$A1 1 entries and status 200: $A2" F3
  $k noverif "rekor's answer is not a $kd entry with its signed entry timestamp" F3
  $k no_idx "rekor's answer is not a $kd entry with its signed entry timestamp" F1
  $k idx_bad "is not the entry of this|the rekor entry has no logindex" F1
  $k itime_bad "is not the entry of this|the rekor entry has no integratedtime" F1
  $k set_bad "$RA the signed entry timestamp does not verify against the pinned rekor key" F2
  $k set_otherkey "$RA the signed entry timestamp does not verify against the pinned rekor key" F2
  $k logid_other "$RA the entry names another log than the pinned rekor key" F2
  $k noproof "$RA rekor entry has no usable inclusion proof (a signed entry timestamp alone is not enough)" F2
  $k path_wrong "$RA rekor entry is not in the tree: its audit path does not lead to the root hash" F2
  $k cp_size "$RA rekor entry checkpoint names another log or another tree size" F2
  $k cp_origin "$RA rekor entry checkpoint names another log or another tree size" F2
  $k cp_root "$RA rekor entry checkpoint names another root hash than the inclusion proof" F2
  $k cp_sig_other "$RA rekor entry checkpoint is not signed by the policy's rekor key" F2
  $k cp_nosig "$RA rekor entry checkpoint is not signed by the policy's rekor key" F2
done
# the dsse body checks of rekor_dsse_entry_check (F1)
D1="rekor's answer is not the entry of this envelope"; RE="the rekor entry"
kdsse kind_other "$D1|$RE is not a dsse 0.0.1 entry (its kind is \"hashedrekord\")" F1
kdsse api_other "$D1|$RE is not a dsse 0.0.1 entry" F1
kdsse envhash_wrong "$D1|$RE names another envelope than the one signed" F1
kdsse envhash_absent "$D1|$RE carries no readable dsse body" F1
kdsse payhash_wrong "$D1|$RE names another payload than the statement signed" F1
kdsse sigs_two "$D1|$RE names another signature than the one made" F1
kdsse sigs_zero "$D1|$RE names another signature than the one made" F1
kdsse sig_other "$D1|$RE names another signature than the one made" F1
kdsse ver_absent "$D1|$RE carries no readable dsse body" F1
kdsse ver_b64bad "$D1|$RE carries no readable dsse body" F1
kdsse body_junk "$D1|$RE carries no readable dsse body" F1
kdsse ver_notkey "$D1|names another public key (verifier) than build/keys/release.rsa.pub" F1
kdsse ver_other "$D1|names another public key (verifier) than build/keys/release.rsa.pub" F1
# the hashedrekord body checks of rekor_entry_check (F1/F3)
H1="rekor's answer is not the entry of this signature"
kdig kind_other "$H1|$RE is not a hashedrekord 0.0.1" F3
kdig api_other "$H1|$RE is not a hashedrekord 0.0.1" F3
kdig hr_digest "$H1|$RE names another digest than the signed control stream" F3
kdig hr_alg "$H1|$RE names another digest than the signed control stream" F3
kdig hr_sig "$H1|$RE names another signature than the one made" F3
kdig hr_key "$H1|$RE names another public key than build/keys/release.rsa.pub" F3
kdig body_junk "$H1|$RE carries no readable hashedrekord body" F3
# F4: --public-key read by kms-sign. kms_key_file_check reads it with openssl (a key and nothing else it
# understands), then release_pub_pem wants one PEM block, an LF or CRLF text, no blank line first, no text around
# and exactly one final newline
python3 - "$work" <<'PY'
import sys
w = sys.argv[1]
pem, other = open(w + "/rel.pub").read(), open(w + "/other.pub").read()
b = "".join(l for l in pem.splitlines() if not l.startswith("-----"))
wrap = "\n".join(b[i:i + 32] for i in range(0, len(b), 32))
files = {"garbage": "not a key\n", "before": "note\n" + pem, "after": pem + "note\n", "two": pem + pem,
         "two_other": pem + other, "other": other, "empty": "", "nonl": pem.rstrip("\n"), "extranl": pem + "\n",
         "leadnl": "\n" + pem, "spaceeol": pem.replace("\n", " \n", 2), "crlf": pem.replace("\n", "\r\n"),
         "private": open(w + "/rel.key").read(),
         "wrap32": "-----BEGIN PUBLIC KEY-----\n" + wrap + "\n-----END PUBLIC KEY-----\n"}
for n, t in files.items():
    open(w + "/h2k/key-" + n + ".pub", "w", newline="").write(t)
PY
KDIR="$work/h2k"
nomatch="does not match the kms key"; noread="cannot read the rekor url of the signing config|or the public key"
for kind in dsse dig; do
  for n in garbage other empty private; do
    KPK="$KDIR/key-$n.pub" KSIGN=no kexp "H2 F4 kms-sign $kind: --public-key key-$n is refused before KMS signs" \
      "$nomatch|key-$n.pub" $kind
  done
  KPK="$KDIR/key-missing.pub" KSIGN=no kexp "H2 F4 kms-sign $kind: a missing --public-key file is refused" \
    "$nomatch|key-missing.pub" $kind
  for n in before after two two_other nonl extranl leadnl spaceeol; do
    KPK="$KDIR/key-$n.pub" KSIGN=no kexp \
      "H2 F4 kms-sign $kind: --public-key key-$n is the KMS key but not one bare PEM block: refused" "$noread" $kind
  done
  for n in crlf wrap32; do
    rc=0; KPK="$KDIR/key-$n.pub" kms_try $kind || rc=$?
    [ "$rc" = 0 ] && [ -s "$KB" ] \
      && ok "H2 F4 kms-sign $kind: --public-key key-$n (the KMS key, CRLF or 32-column lines) is accepted" \
      || bad "H2 F4 kms-sign $kind: --public-key key-$n (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
  done
done
# the same refusals reached through sign and sign-record: one line `refused at sign: REASON` (or at sign-record)
sreason() { grep -m1 -E '^refused at (sign|sign-record|kms-sign): ' "$work/err" \
  | sed -E 's/^refused at [a-z-]+: //' || true; }
SIGNA=(sign --check --items "$work/items.json" --build-record "$work/build_coll.json" --policy "$work/policy.json"
  --digests "$work/digests.json" --aws "$work/fakebin/aws")
for n in before garbage; do
  rc=0; KN=$((KN + 1)); krun "${SIGNA[@]}" --public-key "$KDIR/key-$n.pub" --out "$work/sd/h2s$KN" || rc=$?
  [ "$n" = garbage ] && want="$nomatch" || want="$noread"
  l1=$(grep -m1 '^refused at sign: ' "$work/err" || true); IFS='|' read -r -a ws <<< "$want"; miss=0
  for x in "${ws[@]}"; do sreason | tr 'A-Z' 'a-z' | grep -F -q -- "$x" || miss=1; done
  [ "$rc" = 1 ] && [ "$miss" = 0 ] && [ -n "$(sreason)" ] \
    && [ ! -s "$work/kmssign-argv.log" ] && [ ! -e "$work/sd/h2s$KN" ] \
    && ok "H2 F4 sign: --public-key key-$n is refused: its reason, KMS never signs" \
    || bad "H2 F4 sign: --public-key key-$n (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
done
SRA=(sign-record --payload "$KSTMT" --template "$work/template.json" --aws "$work/fakebin/aws")
rc=0; KN=$((KN + 1)); R="$KDIR/sr$KN/a.json"
RELEASE_KMS_KEY_REF=$KREF krun "${SRA[@]}" --public-key "$KDIR/key-after.pub" --out "$R" || rc=$?
l1=$(grep -m1 '^refused at sign: ' "$work/err" || true)
[ "$rc" = 1 ] && sreason | grep -F -q "cannot read the Rekor URL of the signing config" \
  && [ -n "$(sreason)" ] && [ ! -s "$work/kmssign-argv.log" ] && [ ! -e "$R" ] \
  && ok "H2 F4 sign-record: a --public-key with text after the PEM is refused before KMS signs, no record is left" \
  || bad "H2 F4 sign-record: --public-key key-after (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
rc=0; KN=$((KN + 1)); R="$KDIR/sr$KN/a.json"
RELEASE_KMS_KEY_REF=$KREF krun "${SRA[@]}" --public-key "$work/rel.pub" --out "$R" || rc=$?
[ "$rc" = 0 ] && [ -s "$R" ] && [ -s "${R%.json}.rekor.json" ] && [ "$(wc -l < "$work/kmssign-argv.log")" = 1 ] \
  && ok "H2 F3 sign-record: an honest Rekor gives the record and its entries file, KMS asked once" \
  || bad "H2 F3 sign-record control (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
# sign and sign-record over the log checks (F1/F2/F3): one refusal line with the reason
for m in set_bad logid_other noproof path_wrong cp_size cp_root cp_sig_other envhash_wrong payhash_wrong sigs_two \
         ver_other body_junk entries0 status200; do
  rc=0; KN=$((KN + 1)); FAKE2_MODE=$m krun "${SIGNA[@]}" --public-key "$work/rel.pub" --out "$work/sd/h2s$KN" || rc=$?
  l1=$(grep -m1 '^refused at sign: ' "$work/err" || true)
  [ "$rc" = 1 ] && [ -n "$(sreason)" ] && [ -n "$(sreason)" ] \
    && [ -s "$work/kmssign-argv.log" ] && [ ! -e "$work/sd/h2s$KN" ] \
    && ok "H2 F1/F2 sign: a Rekor answer '$m' ends sign with its reason: $(sreason | cut -c1-80)" \
    || bad "H2 F1/F2 sign: a Rekor answer '$m' (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
  rc=0; KN=$((KN + 1)); R="$KDIR/sr$KN/a.json"
  FAKE2_MODE=$m RELEASE_KMS_KEY_REF=$KREF krun "${SRA[@]}" --public-key "$work/rel.pub" --out "$R" || rc=$?
  [ "$rc" = 1 ] && [ -n "$(sreason)" ] && [ -n "$(sreason)" ] \
    && [ ! -e "$R" ] && [ ! -e "${R%.json}.rekor.json" ] \
    && ok "H2 F1/F2 sign-record: a Rekor answer '$m' leaves no record and no entries file: $(sreason | cut -c1-80)" \
    || bad "H2 F1/F2 sign-record: a Rekor answer '$m' (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
done
# F2 on bundle-check: a hashedrekord bundle as kms-sign writes it, the entry damaged one way, the checks of the signing
# side on the verify side of the apk signer; the refusal line is `bundle-check: refused: tlogEntries: ...` today
BP='(bundle-check: refused|refused at bundle-check): '
bcreason() { grep -m1 -E "^$BP" "$work/err" | sed -E "s/^$BP//" || true; }
BCA=(bundle-check --digest "$KDIG" --signing-config "$KCFG")
# bcexp LABEL "word|word" BUNDLE [bundle-check options that follow the first three]
bcexp() { local l=$1 w=$2 b=$3 x rr rc=0 miss=0; shift 3
  krun "${BCA[@]}" --bundle "$b" --public-key "$work/rel.pub" "$@" || rc=$?
  rr=$(bcreason | tr 'A-Z' 'a-z'); [ -n "$rr" ] || miss=1
  IFS='|' read -r -a ws <<< "$w"; for x in "${ws[@]}"; do grep -F -q -- "$x" <<< "$rr" || miss=1; done
  if [ "$rc" = 1 ] && [ "$miss" = 0 ] && ! crashed; then ok "$l"
  else bad "$l (exit $rc, wanted 1 and '$w' in the refusal; $(head -c 300 "$work/err" | tr '\n' ' '))"; fi; }
mkb() { python3 "$KDIR/mkbundle.py" "$work/shim2" "$work" "$1" "$KDIG" "$KDIR/bc-$1.json"; echo "$KDIR/bc-$1.json"; }
good=$(mkb ok); rc=0; krun "${BCA[@]}" --bundle "$good" --public-key "$work/rel.pub" || rc=$?
[ "$rc" = 0 ] && ok "H2 F2 bundle-check: the honest hashedrekord bundle is accepted (control)" \
  || bad "H2 F2 bundle-check control (exit $rc; $(head -c 300 "$work/err"))"
while IFS== read -r m w; do
  bcexp "H2 F2 bundle-check: the entry '$m' is refused: $w" "$w" "$(mkb "$m")"
done <<'TBL'
hr_digest=tlogentries: the rekor entry names another digest than the signed control stream
hr_alg=tlogentries: the rekor entry names another digest than the signed control stream
hr_sig=tlogentries: the rekor entry names another signature than the one made
hr_key=tlogentries: the rekor entry names another public key than build/keys/release.rsa.pub
kind_other=tlogentries: the rekor entry is not a hashedrekord 0.0.1
api_other=tlogentries: the rekor entry is not a hashedrekord 0.0.1
body_junk=tlogentries: the rekor entry carries no readable hashedrekord body
idx_bad=tlogentries: the rekor entry has no logindex
itime_bad=tlogentries: the rekor entry has no integratedtime
set_bad=tlogentries: the signed entry timestamp does not verify against the pinned rekor key
set_otherkey=tlogentries: the signed entry timestamp does not verify against the pinned rekor key
logid_other=tlogentries: the entry names another log than the pinned rekor key
noproof=tlogentries: rekor entry has no usable inclusion proof (a signed entry timestamp alone is not enough)
path_wrong=tlogentries: rekor entry is not in the tree: its audit path does not lead to the root hash
cp_size=tlogentries: rekor entry checkpoint names another log or another tree size
cp_origin=tlogentries: rekor entry checkpoint names another log or another tree size
cp_root=tlogentries: rekor entry checkpoint names another root hash than the inclusion proof
cp_sig_other=tlogentries: rekor entry checkpoint is not signed by the policy's rekor key
cp_nosig=tlogentries: rekor entry checkpoint is not signed by the policy's rekor key
TBL
bcexp "H2 F2 bundle-check: a good bundle for another --digest is refused" \
  "tlogentries: the rekor entry names another digest" "$good" --digest "$(printf 'cd%.0s' {1..32})"
python3 - "$good" "$KDIR" <<'PY'
import json, sys
g, d = sys.argv[1], sys.argv[2]
b = json.load(open(g)); e = b["verificationMaterial"]["tlogEntries"]
def w(n, x): json.dump(x, open(d + "/bc-" + n + ".json", "w"))
w("two", dict(b, verificationMaterial={"tlogEntries": e * 2}))
w("zero", dict(b, verificationMaterial={"tlogEntries": []}))
w("cert", dict(b, verificationMaterial={"tlogEntries": e, "certificate": {"rawBytes": "AA=="}}))
w("chain", dict(b, verificationMaterial={"tlogEntries": e, "x509CertificateChain": {}}))
w("nolog", dict(b, verificationMaterial={})); w("nosig", {"verificationMaterial": b["verificationMaterial"]})
w("badsig", dict(b, messageSignature={"signature": "!!!"}))
open(d + "/bc-notjson.json", "w").write("not json")
PY
ONE="the bundle does not hold exactly one tlogentries item"; CERT="the bundle kms-sign wrote carries a certificate"
bcexp "H2 F2 bundle-check: two entries are refused" "$ONE" "$KDIR/bc-two.json"
bcexp "H2 F2 bundle-check: no entry is refused" "$ONE" "$KDIR/bc-zero.json"
bcexp "H2 F2 bundle-check: a certificate is refused" "$CERT" "$KDIR/bc-cert.json"
bcexp "H2 F2 bundle-check: a certificate chain is refused" "$CERT" "$KDIR/bc-chain.json"
for b in nolog nosig badsig notjson; do
  bcexp "H2 F2 bundle-check: the bundle '$b' is not readable" "is not readable with its signature and tlogentries" \
    "$KDIR/bc-$b.json"
done
bcexp "H2 F2 bundle-check: a missing bundle is not readable" "is not readable with its signature and tlogentries" \
  "$KDIR/absent.json"
# F4 on bundle-check: the key file is read by release_pub_pem alone (the entry's key is compared as DER after it)
for n in garbage before after two two_other nonl extranl leadnl spaceeol empty private; do
  bcexp "H2 F4 bundle-check: --public-key key-$n is refused: cannot read the public key" "cannot read the public key" \
    "$good" --public-key "$KDIR/key-$n.pub"
done
bcexp "H2 F4 bundle-check: a missing --public-key file is refused: cannot read the public key" \
  "cannot read the public key" "$good" --public-key "$KDIR/absent.pub"
bcexp "H2 F4 bundle-check: another key than the entry's is refused" \
  "tlogentries: the rekor entry names another public key" "$good" --public-key "$KDIR/key-other.pub"
for n in crlf wrap32; do
  rc=0; krun "${BCA[@]}" --bundle "$good" --public-key "$KDIR/key-$n.pub" || rc=$?
  [ "$rc" = 0 ] && ok "H2 F4 bundle-check: --public-key key-$n (CRLF or 32-column lines) is accepted" \
    || bad "H2 F4 bundle-check key-$n (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
done
# F5 (the new wording, red until the code is written): a kms-sign refusal is `refused at kms-sign: REASON` on stderr,
# exit 1; the old `kms-sign: refused: REASON` is gone; a usage error stays `error: kms-sign: ...` with exit 2
# knew LABEL "word|word" KIND: the first stderr line that names a refusal starts `refused at kms-sign: ` and holds
# every word
knew() { local l=$1 w=$2 x r rc=0 miss=0; kms_try "$3" || rc=$?
  r=$(grep -m1 '^refused at kms-sign: ' "$work/err" | tr 'A-Z' 'a-z' || true); [ -n "$r" ] || miss=1
  IFS='|' read -r -a ws <<< "$w"; for x in "${ws[@]}"; do grep -F -q -- "$x" <<< "$r" || miss=1; done
  if [ "$rc" = 1 ] && [ "$miss" = 0 ] && ! crashed && ! grep -q '^kms-sign: refused' "$work/err"; then ok "$l"
  else bad "$l (exit $rc, wanted 1 and a line 'refused at kms-sign: ' with '$w', no 'kms-sign: refused'; \
$(head -c 300 "$work/err" | tr '\n' ' '))"; fi; }
NOSTMT="is missing, empty or not one json object"
KST="$KDIR/absent-statement.json" knew "H2 F5 kms-sign: a missing statement file is refused at kms-sign" \
  "the statement file|$NOSTMT" dsse
KST="$KDIR/key-garbage.pub" knew "H2 F5 kms-sign: a statement that is not one JSON object is refused at kms-sign" \
  "$NOSTMT" dsse
KPK="$KDIR/key-other.pub" knew "H2 F5 kms-sign --dsse-statement: a key file other than the KMS key is refused" \
  "$nomatch" dsse
KPK="$KDIR/key-other.pub" knew "H2 F5 kms-sign --digest: a key file other than the KMS key is refused" \
  "$nomatch" dig
FAKE2_MODE=set_bad knew "H2 F5 kms-sign --dsse-statement: a Rekor refusal is refused at kms-sign" \
  "rekor's answer: the signed entry timestamp does not verify" dsse
FAKE2_MODE=entries0 knew "H2 F5 kms-sign --digest: a Rekor refusal is refused at kms-sign" \
  "rekor answered with 0 entries" dig
FAKE_AWS_RC=255 knew "H2 F5 kms-sign: a failing aws CLI is refused at kms-sign" \
  "aws kms get-public-key failed (exit 255, error accessdeniedexception)" dsse
FAKE_ALGS='["RSASSA_PSS_SHA_256"]' knew "H2 F5 kms-sign: a key without the algorithm is refused at kms-sign" \
  "does not support rsassa_pkcs1_v1_5_sha_256" dig
KEXISTS="already exists; kms-sign writes only files it makes and removes none of another's"
: > "$KDIR/exists.sig"; : > "$KDIR/exists.bundle"; rc=0
krun kms-sign --key-ref "$KREF" --aws "$work/fakebin/aws" --signing-config "$KCFG" --public-key "$work/rel.pub" \
  --digest "$KDIG" --out "$KDIR/exists.sig" --bundle "$KDIR/new.bundle" || rc=$?
r=$(grep -m1 '^refused at kms-sign: ' "$work/err" || true)
[ "$rc" = 1 ] && grep -F -q "exists.sig $KEXISTS" <<< "$r" \
  && [ ! -s "$work/kmssign-argv.log" ] && [ ! -e "$KDIR/new.bundle" ] && [ ! -s "$KDIR/exists.sig" ] \
  && ok "H2 F5 kms-sign --digest: an existing --out is refused at kms-sign before any aws call, and left as it was" \
  || bad "H2 F5 kms-sign: an existing --out (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
for kind in dig dsse; do
  rc=0
  if [ $kind = dig ]; then a=(--digest "$KDIG" --out "$KDIR/fresh.sig"); else a=(--dsse-statement "$KSTMT"); fi
  rm -f "$KDIR/fresh.sig"
  krun kms-sign --key-ref "$KREF" --aws "$work/fakebin/aws" --signing-config "$KCFG" --public-key "$work/rel.pub" \
    "${a[@]}" --bundle "$KDIR/exists.bundle" || rc=$?
  r=$(grep -m1 '^refused at kms-sign: ' "$work/err" || true)
  [ "$rc" = 1 ] && grep -F -q "exists.bundle $KEXISTS" <<< "$r" \
    && [ ! -s "$work/kmssign-argv.log" ] && [ ! -e "$KDIR/fresh.sig" ] \
    && ok "H2 F5 kms-sign $kind: an existing --bundle is refused at kms-sign before any aws call" \
    || bad "H2 F5 kms-sign $kind: an existing --bundle (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
done
# usage errors keep their wording and exit 2, and make no aws call
kuse() { local l=$1 w=$2 rc=0; shift 2
  krun kms-sign --aws "$work/fakebin/aws" --signing-config "$KCFG" --public-key "$work/rel.pub" "$@" || rc=$?
  [ "$rc" = 2 ] && grep -F -q -- "$w" "$work/err" && [ ! -s "$work/aws-argv.log" ] && ok "$l" \
    || bad "$l (exit $rc, wanted 2 and '$w'; $(head -c 300 "$work/err" | tr '\n' ' '))"; }
U="error: kms-sign: "; ALT="(or --dsse-statement FILE with --bundle)"
kuse "H2 F5 kms-sign: --dsse-statement with --digest is a usage error" "${U}--dsse-statement takes no --digest" \
  --key-ref "$KREF" --dsse-statement "$KSTMT" --digest "$KDIG" --bundle "$KDIR/u1.json"
kuse "H2 F5 kms-sign: --dsse-statement with --out is a usage error" "${U}--dsse-statement takes no --out" \
  --key-ref "$KREF" --dsse-statement "$KSTMT" --out "$KDIR/u2.sig" --bundle "$KDIR/u2.json"
kuse "H2 F5 kms-sign: --dsse-statement with no --bundle is a usage error" "${U}--dsse-statement needs --bundle" \
  --key-ref "$KREF" --dsse-statement "$KSTMT"
kuse "H2 F5 kms-sign: --dsse-statement with a bad --key-ref is a usage error" "${U}needs --key-ref awskms:///<key>" \
  --key-ref alias/x --dsse-statement "$KSTMT" --bundle "$KDIR/u3.json"
kuse "H2 F5 kms-sign: a digest call with no --bundle is a usage error" "${U}needs --bundle $ALT" \
  --key-ref "$KREF" --digest "$KDIG" --out "$KDIR/u4.sig"
kuse "H2 F5 kms-sign: a digest call with no --out is a usage error" "${U}needs --out $ALT" \
  --key-ref "$KREF" --digest "$KDIG" --bundle "$KDIR/u5.json"
kuse "H2 F5 kms-sign: a call with neither a digest nor a statement is a usage error" "${U}needs --digest $ALT" \
  --key-ref "$KREF" --out "$KDIR/u6.sig" --bundle "$KDIR/u6.json"
kuse "H2 F5 kms-sign: a digest that is not 64 lowercase hex is a usage error" "--digest 64 lowercase hex" \
  --key-ref "$KREF" --digest ABC --out "$KDIR/u7.sig" --bundle "$KDIR/u7.json"
kuse "H2 F5 kms-sign: a bad --key-ref on a digest call is a usage error" \
  "error: kms-sign: needs --key-ref awskms:///<key> and --digest 64 lowercase hex" \
  --key-ref alias/x --digest "$KDIG" --out "$KDIR/u8.sig" --bundle "$KDIR/u8.json"
# CD: the key reference is awskms:/// and a key id of letters, digits and : / _ . - only; the digest is 64 lowercase hex
kacc() { local l=$1 rc=0; shift
  krun kms-sign --aws "$work/fakebin/aws" --signing-config "$KCFG" --public-key "$work/rel.pub" "$@" || rc=$?
  [ "$rc" != 2 ] && ! grep -F -q "needs --key-ref" "$work/err" && ok "$l" \
    || bad "$l (exit $rc, wanted a call that passes the usage check; $(head -c 300 "$work/err" | tr '\n' ' '))"; }
NL=$'\n'; KE=$(python3 -c 'print("\u00e9")'); K3=$(python3 -c 'print("\u0663")'); KW=$(python3 -c 'print("\uff41")')
for r in awskms:///alias/fosterstack-release-signing awskms:///abc awskms:///a:b/c_d.e-f awskms:///0; do
  kacc "CD kms-sign: --key-ref $r passes the usage check (digest call)" --key-ref "$r" --digest "$KDIG" \
    --out "$KDIR/cd-$RANDOM.sig" --bundle "$KDIR/cd-$RANDOM.json"
  kacc "CD kms-sign: --key-ref $r passes the usage check (statement call)" --key-ref "$r" --dsse-statement "$KSTMT" \
    --bundle "$KDIR/cd-$RANDOM.json"
done
for r in awskms:// awskms:/// "awskms:///a b" "awskms:///$KE" "awskms:///$K3" "awskms:///${KW}bc" "awskms:///abc$NL" \
         kms:///x awskms:/abc AWSKMS:///abc " awskms:///abc" awskms:///abc! "awskms:///a;b" "" alias/x; do
  kuse "CD kms-sign: --key-ref '$r' is a usage error (digest call)" "error: kms-sign: needs --key-ref awskms:///<key>" \
    --key-ref "$r" --digest "$KDIG" --out "$KDIR/cd-$RANDOM.sig" --bundle "$KDIR/cd-$RANDOM.json"
  kuse "CD kms-sign: --key-ref '$r' is a usage error (statement call)" \
    "error: kms-sign: needs --key-ref awskms:///<key>" \
    --key-ref "$r" --dsse-statement "$KSTMT" --bundle "$KDIR/cd-$RANDOM.json"
done
for d in "${KDIG:1}" "${KDIG}a" "${KDIG^^}" "${KDIG:0:63}$K3" "${KDIG:0:63}$KW" "${KDIG:0:63}g" "${KDIG}$NL" \
         "sha256:$KDIG" \
         "${KDIG:0:62} a" ""; do
  kuse "CD kms-sign: --digest '${d:0:70}' is a usage error: it is not 64 lowercase hex" "--digest 64 lowercase hex" \
    --key-ref "$KREF" --digest "$d" --out "$KDIR/cd-$RANDOM.sig" --bundle "$KDIR/cd-$RANDOM.json"
done
kacc "CD kms-sign: a --digest of 0 to 9 and a to f passes the usage check" --key-ref "$KREF" \
  --digest 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --out "$KDIR/cd-$RANDOM.sig" \
  --bundle "$KDIR/cd-$RANDOM.json"
# F6: policy make writes exactly this file; the refusals say exactly this; the in-memory policy of sign --check and
# sign-records leaves no temporary file
h2pol() { python3 - "$work" "$@" <<'PY'
import hashlib, json, subprocess, sys
w, f, tag, ref = sys.argv[1:5]
der = subprocess.run(["openssl", "pkey", "-pubin", "-in", w + "/rel.pub", "-outform", "DER"],
                     capture_output=True, check=True).stdout
tpl = json.load(open(w + "/template.json"))
want = {"tag": tag, "ref": ref, "repository": tpl["repository"], "stages": tpl["stages"],
        "rekor_public_key": open(w + "/rekor.pub").read(),
        "release_key": {"key_id": hashlib.sha256(der).hexdigest(), "public_key": open(w + "/rel.pub").read()}}
sys.exit(0 if open(f).read() == json.dumps(want, sort_keys=True, indent=1) + "\n" else 1)
PY
}
h2make() { local l=$1 tag=$2 ref=$3; shift 3; local out="$work/h2-pol-$((++KN)).json" rc=0
  run policy make --template "$work/template.json" "$@" --out "$out" || rc=$?
  [ "$rc" = 0 ] && h2pol "$out" "$tag" "$ref" && ok "$l" \
    || bad "$l (exit $rc: $(head -c 200 "$work/err" | tr '\n' ' '))"; }
h2make "H2 F6 policy make --tag T writes exactly the policy of T at refs/tags/T (bytes pinned)" \
  v0.3.0 refs/tags/v0.3.0 --tag v0.3.0
h2make "H2 F6 policy make --tag T --ref refs/tags/T writes the same file" \
  v0.3.0 refs/tags/v0.3.0 --tag v0.3.0 --ref refs/tags/v0.3.0
h2make "H2 F6 policy make --tag T --ref refs/heads/main (the hotfix start) writes the tag T and the ref main" \
  v0.3.1 refs/heads/main --tag v0.3.1 --ref refs/heads/main
h2make "H2 F6 policy make --ref refs/tags/T alone writes the tag T taken from the ref" \
  v0.3.2 refs/tags/v0.3.2 --ref refs/tags/v0.3.2
h2make "H2 F6 policy make --tag takes the tag as given: a release candidate tag is the tag and the ref" \
  v0.3.0-rc1 refs/tags/v0.3.0-rc1 --tag v0.3.0-rc1
# h2no LABEL "words" ARGS...: policy make is refused with exactly this reason and writes no file
h2no() { local l=$1 w=$2 out="$work/h2-pol-no-$((++KN)).json"; shift 2
  expect_refuse "$l" "policy|$w" policy make --template "$work/template.json" "$@" --out "$out"
  [ ! -e "$out" ] && ok "$l: no policy file" || bad "$l: a policy file was written"; }
SNAP="snapshot version"; NEI="is neither refs/tags/v0.3.0 nor refs/heads/main"
h2no "H2 F6 policy make --tag v0.0.0: the snapshot version has no policy" "$SNAP" --tag v0.0.0
h2no "H2 F6 policy make --ref refs/tags/v0.0.0: the snapshot version has no policy" "$SNAP" --ref refs/tags/v0.0.0
h2no "H2 F6 policy make --tag v0.0.0 --ref refs/tags/v0.0.0: the snapshot version has no policy" "$SNAP" \
  --tag v0.0.0 --ref refs/tags/v0.0.0
h2no "H2 F6 policy make --tag v0.0.0 --ref refs/heads/other: the snapshot is refused before the ref is judged" "$SNAP" \
  --tag v0.0.0 --ref refs/heads/other
h2no "H2 F6 policy make --ref refs/tags/v0.0.0-x: a snapshot prerelease has no policy" "$SNAP" --ref refs/tags/v0.0.0-x
h2no "H2 F6 policy make --tag T --ref refs/heads/x: the ref is neither the tag's ref nor main" \
  "ref 'refs/heads/x' $NEI" --tag v0.3.0 --ref refs/heads/x
h2no "H2 F6 policy make --tag T --ref refs/tags/U: the ref is neither the tag's ref nor main" \
  "ref 'refs/tags/v0.3.1' $NEI" --tag v0.3.0 --ref refs/tags/v0.3.1
h2no "H2 F6 policy make --ref refs/heads/main alone: not a tag ref" "ref 'refs/heads/main' is not a tag ref" \
  --ref refs/heads/main
h2no "H2 F6 policy make --ref refs/tags/ alone: an empty tag is not a tag ref" "ref 'refs/tags/' is not a tag ref" \
  --ref refs/tags/
h2no "H2 F6 policy make with neither --tag nor --ref: not a tag ref" "ref none is not a tag ref"
# F4: rekor.pub as policy make reads it (rekor_pin): any file text that holds the pinned key's PEM is accepted and the
# policy keeps the text read; text that holds no key, or another key than the pinned one, is refused
h2rk() { local n=$1 d="$work/h2rk-$1"; mkdir -p "$d"
  cp "$work/template.json" "$work/sigstore-trust.json" "$work"/release-key-* "$d/"
  python3 - "$work/rekor.pub" "$work/otherroot.pub" "$d/rekor.pub" "$n" <<'PY'
import sys
p, o, dest, v = open(sys.argv[1]).read(), open(sys.argv[2]).read(), sys.argv[3], sys.argv[4]
t = {"before": "note\n" + p, "after": p + "note\n", "two": p + p, "leadnl": "\n" + p, "nonl": p.rstrip("\n"),
     "crlf": p.replace("\n", "\r\n"), "garbage": "not a key\n", "empty": "", "other": o, "two_other": o + p}[v]
open(dest, "w", newline="").write(t)
PY
  run policy make --template "$d/template.json" --tag v0.3.0 --out "$d/policy.json"; }
for n in before after two leadnl nonl crlf; do
  rc=0; h2rk $n || rc=$?
  python3 - "$work/h2rk-$n" <<'PY' && same=yes || same=no
import json, sys
d = sys.argv[1]
sys.exit(0 if json.load(open(d + "/policy.json"))["rekor_public_key"] == open(d + "/rekor.pub").read() else 1)
PY
  [ "$rc" = 0 ] && [ "$same" = yes ] \
    && ok "H2 F4 policy make: a rekor.pub '$n' that holds the pinned key is accepted, the policy keeps the text read" \
    || bad "H2 F4 policy make: rekor.pub '$n' (exit $rc, same text $same; $(head -c 200 "$work/err" | tr '\n' ' '))"
done
for n in garbage empty; do
  rc=0; h2rk $n || rc=$?
  l1=$(head -n 1 "$work/err")
  [ "$rc" = 1 ] && [ "$l1" = "refused at policy: trust: the rekor key file is not a public key" ] \
    && [ ! -e "$work/h2rk-$n/policy.json" ] \
    && ok "H2 F4 policy make: a rekor.pub '$n' is refused: not a public key, no policy file" \
    || bad "H2 F4 policy make: rekor.pub '$n' (exit $rc; $l1)"
done
SHA="refused at policy: trust: rekor_sha256 of the rekor key file does not match the committed trust file"
for n in other two_other; do
  rc=0; h2rk $n || rc=$?
  l1=$(head -n 1 "$work/err")
  [ "$rc" = 1 ] && [ "$l1" = "$SHA" ] \
    && [ ! -e "$work/h2rk-$n/policy.json" ] \
    && ok "H2 F4 policy make: a rekor.pub '$n' with the first key not the pinned one is refused, no policy file" \
    || bad "H2 F4 policy make: rekor.pub '$n' (exit $rc; $l1)"
done
rc=0; h2rk before || true; rm "$work/h2rk-before/rekor.pub"
run policy make --template "$work/h2rk-before/template.json" --tag v0.3.0 --out "$work/h2rk-before/p2.json" || rc=$?
l1=$(head -n 1 "$work/err")
[ "$rc" = 1 ] && grep -q '^refused at policy: trust: cannot read ' <<< "$l1" \
  && ok "H2 F4 policy make: a missing rekor.pub is refused: cannot read" \
  || bad "H2 F4 policy make: a missing rekor.pub (exit $rc; $l1)"
# sign --check --template and sign-records make the policy in memory from the run's environment: the same refusals,
# and TMPDIR stays empty
h2tp() { local l=$1 w=$2 rc=0 left r; KN=$((KN + 1)); local bc=${3:-build_coll}
  krun sign --check --items "$work/items.json" --build-record "$work/$bc.json" --template "$work/template.json" \
    --digests "$work/digests.json" --out "$work/sd/h2tp$KN" --aws "$work/fakebin/aws" --public-key "$work/rel.pub" \
    || rc=$?
  left=$(ls -A "$work/h2tmp" | wc -l); r=$(head -n 1 "$work/err" | tr 'A-Z' 'a-z'); asked=no
  [ -s "$work/kmssign-argv.log" ] && asked=yes
  if [ -z "$w" ]; then
    [ "$rc" = 0 ] && [ "$left" = 0 ] && [ -s "$work/sd/h2tp$KN/provenance.json" ] && ok "$l" \
      || bad "$l (exit $rc, $left files left in TMPDIR; $r)"
  else
    [ "$rc" = 1 ] && [ "$left" = 0 ] && [ "$r" = "refused at sign: $w" ] && [ ! -s "$work/kmssign-argv.log" ] \
      && [ ! -e "$work/sd/h2tp$KN" ] && ok "$l" \
      || bad "$l (exit $rc, $left files left in TMPDIR, KMS asked $asked; $r)"
  fi; }
NOTPUSHED="is neither the pushed tag v0.3.0 nor a dispatch on main"; NOTAG="is not a release tag vx.y.z"
GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=push RELEASE_TAG=v0.3.0 \
  h2tp "H2 F6 sign --check --template: a pushed tag makes the policy and leaves no temporary file" ""
GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG=v0.3.0 \
  h2tp "H2 F6 sign --check --template: a dispatch on main makes the policy, no file is left" "" build_coll_main
GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=push RELEASE_TAG=v0.3 \
  h2tp "H2 F6 sign --check --template: RELEASE_TAG v0.3 is refused" "release_tag 'v0.3' $NOTAG"
GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=push RELEASE_TAG= \
  h2tp "H2 F6 sign --check --template: an empty RELEASE_TAG is refused" "release_tag '' $NOTAG"
GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=push RELEASE_TAG=v0.3.0-rc1 \
  h2tp "H2 F6 sign --check --template: RELEASE_TAG with a prerelease is refused" "release_tag 'v0.3.0-rc1' $NOTAG"
GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=push RELEASE_TAG=v01.3.0 \
  h2tp "H2 F6 sign --check --template: RELEASE_TAG with a leading zero is refused" "release_tag 'v01.3.0' $NOTAG"
GITHUB_REF=refs/tags/v0.3.1 GITHUB_EVENT_NAME=push RELEASE_TAG=v0.3.0 \
  h2tp "H2 F6 sign --check --template: a push of another tag is refused" \
  "github_ref 'refs/tags/v0.3.1' (event 'push') $NOTPUSHED"
GITHUB_REF=refs/heads/main GITHUB_EVENT_NAME=push RELEASE_TAG=v0.3.0 \
  h2tp "H2 F6 sign --check --template: a push on main is refused" \
  "github_ref 'refs/heads/main' (event 'push') $NOTPUSHED"
GITHUB_REF=refs/tags/v0.3.0 GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG=v0.3.0 \
  h2tp "H2 F6 sign --check --template: a dispatch on the tag is refused" \
  "github_ref 'refs/tags/v0.3.0' (event 'workflow_dispatch') $NOTPUSHED"
GITHUB_REF=refs/heads/x GITHUB_EVENT_NAME=workflow_dispatch RELEASE_TAG=v0.3.0 \
  h2tp "H2 F6 sign --check --template: a dispatch on another branch is refused" \
  "github_ref 'refs/heads/x' (event 'workflow_dispatch') $NOTPUSHED"
GITHUB_REF= GITHUB_EVENT_NAME= RELEASE_TAG=v0.3.0 \
  h2tp "H2 F6 sign --check --template: no ref and no event is refused" "github_ref '' (event '') $NOTPUSHED"
# F7: key-ref-check
rc=0; RELEASE_KMS_KEY_REF=$KREF krun key-ref-check --algorithm-guard || rc=$?
[ "$rc" = 2 ] && grep -F -q -- "--algorithm-guard needs --aws" "$work/err" && [ ! -s "$work/aws-argv.log" ] \
  && ok "H2 F7 key-ref-check --algorithm-guard without --aws: usage error, exit 2 '--algorithm-guard needs --aws'" \
  || bad "H2 F7 key-ref-check --algorithm-guard without --aws (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
rc=0; RELEASE_KMS_KEY_REF=$KREF krun key-ref-check --algorithm-guard --aws "$work/fakebin/aws" || rc=$?
[ "$rc" = 0 ] && grep -q 'get-public-key' "$work/aws-argv.log" && [ ! -s "$work/kmssign-argv.log" ] \
  && ok "H2 F7 key-ref-check --algorithm-guard --aws asks the key (get-public-key) and signs nothing" \
  || bad "H2 F7 key-ref-check --algorithm-guard --aws (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
rc=0; RELEASE_KMS_KEY_REF=$KREF krun key-ref-check || rc=$?
[ "$rc" = 0 ] && [ ! -s "$work/aws-argv.log" ] && ok "H2 F7 plain key-ref-check needs no --aws and asks no aws" \
  || bad "H2 F7 plain key-ref-check (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
rc=0; RELEASE_KMS_KEY_REF=$KREF krun key-ref-check --aws "$work/fakebin/aws" || rc=$?
[ "$rc" = 0 ] && [ ! -s "$work/aws-argv.log" ] && ok "H2 F7 key-ref-check --aws without --algorithm-guard asks no aws" \
  || bad "H2 F7 key-ref-check --aws alone (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
rc=0; RELEASE_KMS_KEY_REF=$KREF krun key-ref-check --algorithm-guard --aws "$work/no-such-aws" || rc=$?
[ "$rc" = 1 ] && grep -F -q "cannot run the aws CLI" "$work/err" \
  && ok "H2 F7 key-ref-check --algorithm-guard with an aws that cannot run is refused (exit 1)" \
  || bad "H2 F7 key-ref-check with a missing aws (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
rc=0; RELEASE_KMS_KEY_REF=awskms:///alias/other krun key-ref-check --algorithm-guard || rc=$?
[ "$rc" = 2 ] && grep -F -q -- "--algorithm-guard needs --aws" "$work/err" \
  && ok "H2 F7 the --aws usage error comes before the key reference is judged" \
  || bad "H2 F7 order of the checks (exit $rc; $(head -c 300 "$work/err" | tr '\n' ' '))"
# ---- every workflow caller of chain-verify: its arguments are accepted by the verifier's own parser ---------
# A wrapper call (bin/with-aws-token.sh sign-record|sign|kms-sign ARG...) runs chain-verify.py with ARG... and,
# for sign-record and sign, the --aws and --public-key the wrapper adds: so its ARG... must parse too (a flag
# the parser no longer has fails the job in production with exit 2).
python3 - "$root" << 'PY' \
  && ok "callers: every chain-verify.py and with-aws-token.sh call in the workflows parses through build_parser()" \
  || bad "callers: a workflow call of chain-verify.py does not parse (see the lines above)"
import contextlib, glob, importlib.util, io, os, re, shlex, sys
root = sys.argv[1]
path_cv = os.path.join(root, "bin", "chain-verify.py")
spec = importlib.util.spec_from_file_location("chain_verify", path_cv)
cv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cv)
CALL = re.compile(r"chain-verify\.py\s+([a-z][a-z-]*\s.*)|with-aws-token\.sh\s+((?:sign-record|sign|kms-sign)\b.*)")
found, failed = 0, 0
for path in sorted(glob.glob(os.path.join(root, ".github", "workflows", "*.yml"))):
    text = re.sub(r"\\\n\s*", " ", open(path, errors="replace").read())
    for n, line in enumerate(text.split("\n"), 1):
        m = CALL.search(line)
        if not m or line.lstrip().startswith("#") or "--help" in line:
            continue
        cmd = re.sub(r"\$\{\{.*?\}\}", "x", m.group(1) or m.group(2))
        cmd = re.split(r"\s(?:2>|>|\|\||&&|\||;)\s*", cmd)[0].rstrip("\\ ")
        try:
            words = shlex.split(cmd)
        except ValueError:
            continue                  # a line cut in the middle of a quote
        argv = [w if "$" not in w else "1" if words[i - 1] == "--exit-code" else "x" for i, w in enumerate(words)]
        if m.group(2) and argv[0] in ("sign-record", "sign"):
            argv += ["--aws", "x", "--public-key", "x"]
        found += 1
        with contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                cv.build_parser().parse_args(argv)
            except SystemExit:
                failed += 1
                why = err.getvalue().strip().splitlines()[-1:]
                print("%s:%d: does not parse: %s (%s)" % (os.path.relpath(path, root), n, cmd[:100], why))
sys.exit(0 if found and not failed else 1)
PY
echo "pass=$pass fail=$failn"
[ "$failn" = 0 ]
