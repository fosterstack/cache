#!/usr/bin/env python3
"""The plain verifier of the v0.3.0 release chain.

Subcommands: policy make, verify, stage-start, bind-items, bind-check, sign, sign-record, sign-records, and the
items commands of chain_items.
The CLI contract is the header of the verify test.

Every refusal exits 1 and prints, as its FIRST stderr line, `refused at <stage>: <reason>`. Anything else
(bad usage) is `error: ...` and exits 2 (or 1 where the test says so).
Signing is cosign's (bin/cosign-sign.sh), with the release key in KMS. Verification uses files only and no network:
cosign checks a record's signature and Rekor entry, openssl the key manifest. Tokens in the environment are never read,
printed or stored here.
"""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import unicodedata
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TRUSTED_ROOT = os.path.join(HERE, "..", ".github", "policy", "rekor-trusted-root.json")
sys.path.insert(0, HERE)
import chain_items                      # noqa: E402
from chain_common import (ENV_ATTESTOR, OPENSSL, PRODUCT_PREFIX, Refuse, b64d, is_hex,  # noqa: E402
                          is_sha256_digest, load_json, refuse, sha256_file, strict_json,
                          walk_without_links)

PROV = "https://slsa.dev/provenance/v1"
COLL = "https://witness.testifysec.com/attestation-collection/v0.1"
DSSE_STMT = "application/vnd.in-toto+json"
# the workflow that signs and its ref: Publish runs on main, whatever ref Release ran on
PUBLISH_WORKFLOW = ".github/workflows/publish.yml"
BUILD_WORKFLOW = ".github/workflows/release.yml"
PUBLISH_REF = "refs/heads/main"
STMT_TYPES = ("https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1")
PRODUCT = PRODUCT_PREFIX + "digests.json"
STAGES = ("build", "sign", "release")
WITNESS_STAGES = ("build", "release")


MANIFEST_FILES = ("release-key-root.pub", "release-key-manifest.json", "release-key-manifest.sig")
MANIFEST_FIELDS = ("public_key", "key_id", "valid_from", "valid_to", "revoked_at")
# accepts: one PEM public key block, with white space around it; refuses: text around the block, two blocks
ONE_PUBLIC_KEY_PEM = re.compile(r"\s*-----BEGIN PUBLIC KEY-----[A-Za-z0-9+/=\s]*-----END PUBLIC KEY-----\s*")
# accepts: 2026-12-09T09:30:00Z; refuses: 2026-12-09, 2026-12-09 09:30:00Z
MANIFEST_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


def read_manifest_file(path, what):
    """The bytes of a regular file that is not a link, else a refusal: a manifest file must not be missing, a directory
    or a link."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            refuse("manifest", "%s is not a regular file (a link or a directory): %s" % (what, os.path.basename(path)))
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        refuse("manifest", "%s is missing or unreadable: %s" % (what, os.path.basename(path)))


def manifest_date(m, field, required):
    if field not in m:
        if required:
            refuse("manifest", "%s is missing" % field)
        return None
    v = m[field]
    try:
        if not (isinstance(v, str) and MANIFEST_DATE.fullmatch(v)):
            raise ValueError(v)
        return dt.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        refuse("manifest", "%s is not a date written YYYY-mm-ddTHH:MM:SSZ" % field)


def check_manifest(keys_dir):
    """The release key manifest, checked before anything else is read: the offline root key's signature over the exact
    bytes of the manifest file, then the closed field list, the key (RSA-4096) and its key_id, and the window against
    the clock of this run. No time inside a record is trusted, so a revoked_at at or before now refuses the manifest.
    Returns {key_id, public_key}."""
    root_p, man_p, sig_p = (os.path.join(keys_dir, n) for n in MANIFEST_FILES)
    root_raw = read_manifest_file(root_p, "root key file")
    body = read_manifest_file(man_p, "manifest file")
    sig_raw = read_manifest_file(sig_p, "signature file")
    try:
        sig = b64d(sig_raw.decode("ascii").rstrip("\n"))
    except ValueError:
        refuse("manifest", "the signature file is not canonical base64")
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in (("root.pub", root_raw), ("manifest.json", body), ("manifest.sig", sig)):
            with open(os.path.join(tmp, name), "wb") as f:
                f.write(data)
        root_der = subprocess.run([OPENSSL, "pkey", "-pubin", "-in", os.path.join(tmp, "root.pub"), "-outform", "DER"],
                                  capture_output=True)
        if root_der.returncode != 0 or not root_der.stdout:
            refuse("manifest", "the root key file is not a public key")
        if not is_p256(os.path.join(tmp, "root.pub")):
            refuse("manifest", "the root key file is not an ECDSA P-256 key")
        verified = subprocess.run([OPENSSL, "dgst", "-sha256", "-verify", os.path.join(tmp, "root.pub"),
                       "-signature", os.path.join(tmp, "manifest.sig"), os.path.join(tmp, "manifest.json")],
                      capture_output=True)
        if not sig or verified.returncode != 0:
            refuse("manifest", "the signature of the manifest does not verify with the root key")
        m = parse_manifest_body(body)
        key = manifest_key(m)
    now = dt.datetime.now(dt.timezone.utc)
    start = manifest_date(m, "valid_from", True)
    end, revoked = manifest_date(m, "valid_to", False), manifest_date(m, "revoked_at", False)
    if now < start:
        refuse("manifest", "the key is not yet valid (valid_from %s)" % m["valid_from"])
    if end is not None and now >= end:
        refuse("manifest", "the key has expired (valid_to %s)" % m["valid_to"])
    if revoked is not None and now >= revoked:
        refuse("manifest", "the key was revoked (revoked_at %s)" % m["revoked_at"])
    return key


def parse_manifest_body(body):
    try:
        m = strict_json(body)
    except ValueError as ex:
        refuse("manifest", "the manifest is not JSON (%s)" % ex)
    if not isinstance(m, dict):
        refuse("manifest", "the manifest is not a JSON object")
    for k in m:
        if k not in MANIFEST_FIELDS:
            refuse("manifest", "unknown field %r" % k)
    for k in ("public_key", "key_id"):
        if k not in m:
            refuse("manifest", "%s is missing" % k)
    return m


def key_text(path):
    """What openssl says a public key file holds: its type, its size and, for RSA, its exponent."""
    r = subprocess.run([OPENSSL, "pkey", "-pubin", "-in", path, "-noout", "-text_pub"], capture_output=True, text=True)
    return r.stdout.splitlines() if r.returncode == 0 else []


def is_p256(path):
    return "ASN1 OID: prime256v1" in key_text(path)


def is_rsa4096(pem):
    """True for an RSA-4096 public key with exponent 65537 (the release key in KMS). An RSA-PSS key is not one."""
    with tempfile.NamedTemporaryFile("w") as f:
        f.write(pem)
        f.flush()
        text = key_text(f.name)
    return (text[:2] == ["Public-Key: (4096 bit)", "Modulus:"] and "Exponent: 65537 (0x10001)" in text
            and not any("PSS" in line for line in text))


def manifest_key(m):
    """The manifest's key: one PEM public key block, RSA-4096 (the KMS key's type), and key_id = the lower-case
    sha256 of its DER."""
    pem = m["public_key"]
    if not (isinstance(pem, str) and ONE_PUBLIC_KEY_PEM.fullmatch(pem)):
        refuse("manifest", "public_key is not exactly one PEM public key block")
    der = public_key_der(pem)
    if der is None:
        refuse("manifest", "public_key is not a public key")
    if not is_rsa4096(pem):
        refuse("manifest", "public_key is not an RSA-4096 key")
    if m["key_id"] != hashlib.sha256(der).hexdigest():
        refuse("manifest", "key_id is not the lower-case sha256 of the public key")
    return {"key_id": m["key_id"], "public_key": pem}


def rekor_pin(trust_path, rekor_path):
    """The Rekor log's public key (PEM text), taken from rekor.pub only when sigstore-trust.json pins it: the sha256 of
    the key's DER must be the file's rekor_sha256. This is only a drift check, not an authorization: a hash edited in
    the same pull request authorizes nothing, the boundary is review of these files. rekor_sha256 records the refresh
    from Sigstore's TUF root. It is the only Sigstore material the key-signed chain trusts."""
    trust = load_json(trust_path, "trust file")
    try:
        with open(rekor_path) as f:
            text = f.read()
    except OSError as ex:
        raise Refuse("policy", "trust: cannot read %s" % ex)
    der = public_key_der(text)
    if der is None:
        refuse("policy", "trust: the rekor key file is not a public key")
    if trust.get("rekor_sha256") != hashlib.sha256(der).hexdigest():
        refuse("policy", "trust: rekor_sha256 of the rekor key file does not match the committed trust file")
    return text


def policy_make(template, tag, ref):
    """The policy of one tag, made from a template; the key files sit beside the template: there is no flag that
    points elsewhere."""
    pol_dir = os.path.dirname(os.path.abspath(template))
    key = check_manifest(pol_dir)
    tpl = load_json(template, "template")
    rekor_text = rekor_pin(os.path.join(pol_dir, "sigstore-trust.json"), os.path.join(pol_dir, "rekor.pub"))
    if tag == "v0.0.0" or tag.startswith("v0.0.0-"):
        refuse("policy", "snapshot version")
    if not tag or ref != "refs/tags/" + tag:
        refuse("policy", "ref %r is not refs/tags/%s" % (ref, tag))
    pol = {"tag": tag, "ref": ref, "repository": tpl["repository"], "release_key": key,
           "rekor_public_key": rekor_text, "stages": tpl["stages"]}
    return pol


def cmd_policy_make(a):
    pol = policy_make(a.template, a.tag, a.ref)
    with open(a.out, "w") as f:
        json.dump(pol, f, sort_keys=True, indent=1)
        f.write("\n")


def envelope_shape(dsse):
    """Every envelope field has its JSON type: payloadType and payload strings, signatures a list of objects that hold a
    string sig and an optional string keyid and nothing else (a certificate, intermediates or timestamps field is an
    old-form record). Returns the first wrong field or None."""
    if not isinstance(dsse, dict):
        return "the envelope is not an object"
    for k in ("payloadType", "payload"):
        if not isinstance(dsse.get(k), str):
            return "%s is not a string" % k
    sigs = dsse.get("signatures")
    if not isinstance(sigs, list) or not all(isinstance(x, dict) for x in sigs):
        return "signatures is not a list of objects"
    for x in sigs:
        extra = sorted(set(x) - {"keyid", "sig"})
        if extra:
            return "signature field %s is not part of the form (a signature is {keyid, sig})" % extra[0]
        if not isinstance(x.get("sig"), str):
            return "signature field sig is not a string"
        if "keyid" in x and not isinstance(x["keyid"], str):
            return "signature field keyid is not a string"
    return None


def local_records(stage, rec_path):
    """A *.local.json is the building job's untrusted local record: it is never read as a record, and a directory
    handed to a verifier must not hold one."""
    d = os.path.dirname(os.path.abspath(rec_path))
    try:
        names = sorted(os.listdir(d))
    except OSError:
        names = []
    bad = [n for n in names if n.endswith(".local.json")] + ([os.path.basename(rec_path)]
        if rec_path.endswith(".local.json") and os.path.basename(rec_path) not in names else [])
    if bad:
        refuse(stage, "record: %s holds %s: an unsigned local record (*.local.json) is never trusted and must not "
                      "sit beside a trusted one" % (os.path.basename(d) or d, " ".join(bad)))


def read_record(stage, path):
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        refuse(stage, "record missing or unreadable: %s" % os.path.basename(path))
    try:
        dsse = strict_json(raw)
        why = envelope_shape(dsse)
        payload = b64d(dsse["payload"]) if not why else None
    except Exception as ex:
        refuse(stage, "record is not a DSSE envelope (%s)" % (ex if isinstance(ex, ValueError)
            and "duplicate" in str(ex) else type(ex).__name__))
    if why:
        refuse(stage, "record is not a DSSE envelope (%s)" % why)
    ptype = dsse["payloadType"]
    if len(dsse["signatures"]) != 1:
        refuse(stage, "record must carry exactly one signature, it has %d" % len(dsse["signatures"]))
    # a snapshot record or version, a name that is not the stage's: refused before the signature
    chain_items.check_record_names(stage, payload)
    return dsse, payload, ptype


def release_key_pem(stage, pol):
    """The policy's one release key (the manifest key `policy make` put there); a policy without one verifies
    nothing."""
    k = pol.get("release_key")
    if not (isinstance(k, dict) and isinstance(k.get("public_key"), str)):
        refuse(stage, "the policy has no release key (release_key)")
    return k["public_key"]


def check_signature(stage, pol, dsse, predicate_type, rekor_path, tmp):
    """cosign verifies the record's one signature under the release key, with its Rekor entry: the record and the
    entries of `rekor_path` are handed to it as one bundle, offline, under the pinned Rekor key."""
    bundle = {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
              "verificationMaterial": {"publicKey": {}, "tlogEntries": read_rekor_entries(stage, rekor_path)},
              "dsseEnvelope": {"payloadType": dsse["payloadType"], "payload": dsse["payload"],
                               "signatures": [{"sig": dsse["signatures"][0]["sig"]}]}}
    key_path, bundle_path = os.path.join(tmp, "release.pub"), os.path.join(tmp, "record.bundle.json")
    with open(key_path, "w") as f:
        f.write(release_key_pem(stage, pol))
    with open(bundle_path, "w") as f:
        json.dump(bundle, f)
    r = subprocess.run(["cosign", "verify-blob-attestation", "--key", key_path, "--bundle", bundle_path,
                        "--trusted-root", TRUSTED_ROOT, "--type", predicate_type, "--check-claims=false"],
                       capture_output=True)
    if r.returncode != 0:
        said = " / ".join((r.stdout + r.stderr).decode(errors="replace").strip().splitlines())[:200] or "no output"
        refuse(stage, "signature does not verify over the payload: the record is not signed by the manifest key, or "
                      "its Rekor entry is not that signature's (cosign exit %d: %s)" % (r.returncode, said))


# accepts: https://in-toto.io/Statement/v1; refuses: in-toto, a name with no scheme and colon
TYPE_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:\S+")


def _type_uri(v):
    """A SLSA v1 TypeURI: a string with a scheme, a colon and a non-empty remainder, and no whitespace, control, format,
    separator or other invisible character anywhere (Unicode categories Z* and C*: NBSP, U+200B and the rest)."""
    return (isinstance(v, str) and TYPE_URI.fullmatch(v) is not None
            and not any(unicodedata.category(c)[0] in "ZC" for c in v))


HEX_LEN = {"sha1": 40, "sha256": 64, "sha384": 96, "sha512": 128}
def check_subjects(stage, stmt):
    """REQ-CHAIN-001-AC4: every signed in-toto statement, provenance or Witness collection, has a subject list that is a
    non-empty list of objects, each with a non-empty string name and a non-empty digest object whose algorithm names are
    non-empty lowercase strings and whose values are strings; a sha1/sha256/sha384/sha512 value is lowercase hex of its
    length. Checked when the record type is judged, before anything reads a subject."""
    subs = stmt.get("subject")
    if not isinstance(subs, list) or not subs:
        refuse(stage, "the record's subjects are malformed (the subject list is missing, empty or not a list)")
    for sub in subs:
        shown = json.dumps(sub)[:120]
        if not isinstance(sub, dict) or not isinstance(sub.get("name"), str) or not sub["name"].strip():
            refuse(stage, "the record's subjects are malformed (a subject has no non-empty string name): %s" % shown)
        dg = sub.get("digest")
        if not isinstance(dg, dict) or not dg:
            refuse(stage,
                "the record's subjects are malformed (a subject's digest is not a non-empty object): %s" % shown)
        for alg, val in dg.items():
            if not isinstance(alg, str) or not alg or alg != alg.lower() or not isinstance(val, str) or not val:
                refuse(stage, "the record's subjects are malformed (a digest entry is not a lowercase algorithm "
                              "with a string value): %s" % shown)
            if alg in HEX_LEN and not is_hex(val, HEX_LEN[alg]):
                refuse(stage, "the record's subjects are malformed (a %s digest is not %d lowercase hex "
                              "characters): %s" % (alg, HEX_LEN[alg], shown))


def check_slsa_v1(stage, predicate):
    """REQ-CHAIN-001-AC4: the provenance is a standard SLSA v1 record (https://slsa.dev/spec/v1.0/provenance) and every
    field of it has its type. Required: buildDefinition {buildType: TypeURI, externalParameters: object} and runDetails
    {builder {id: TypeURI}}. When present: internalParameters an object; resolvedDependencies and byproducts lists of
    objects (a dependency's uri a string, its digest an object of string values); builder.version an object of strings;
    metadata an object whose invocationId, startedOn and finishedOn are strings."""
    def bad(what):
        refuse(stage, "predicate: the provenance %s (not a SLSA v1 record)" % what)
    if not isinstance(predicate, dict):
        bad("predicate is not an object")
    bd, rd = predicate.get("buildDefinition"), predicate.get("runDetails")
    if not isinstance(bd, dict):
        bad("has no buildDefinition object")
    if "buildType" not in bd:
        bad("buildDefinition has no buildType")
    if not _type_uri(bd["buildType"]):
        bad("buildDefinition.buildType is not a URI string")
    if "externalParameters" not in bd:
        bad("buildDefinition has no externalParameters")
    if not isinstance(bd["externalParameters"], dict):
        bad("buildDefinition.externalParameters is not an object")
    if "internalParameters" in bd and not isinstance(bd["internalParameters"], dict):
        bad("buildDefinition.internalParameters is not an object")
    if "resolvedDependencies" in bd:
        deps = bd["resolvedDependencies"]
        if not isinstance(deps, list) or not all(isinstance(x, dict) for x in deps):
            bad("buildDefinition.resolvedDependencies is not a list of objects")
        for x in deps:
            if "uri" in x and not isinstance(x["uri"], str):
                bad("resolvedDependencies uri is not a string")
            if "digest" in x and (not isinstance(x["digest"], dict) or not all(isinstance(v, str)
                for v in x["digest"].values())):
                bad("resolvedDependencies digest is not an object of strings")
    if not isinstance(rd, dict):
        bad("has no runDetails object")
    builder = rd.get("builder")
    if not isinstance(builder, dict):
        bad("runDetails.builder is not an object")
    if not _type_uri(builder.get("id")):
        bad("runDetails.builder.id is not a URI string")
    if "version" in builder and (not isinstance(builder["version"], dict) or not all(isinstance(v, str)
        for v in builder["version"].values())):
        bad("runDetails.builder.version is not an object of strings")
    if "metadata" in rd:
        md = rd["metadata"]
        if not isinstance(md, dict):
            bad("runDetails.metadata is not an object")
        for k in ("invocationId", "startedOn", "finishedOn"):
            if k in md and not isinstance(md[k], str):
                bad("runDetails.metadata.%s is not a string" % k)
    if "byproducts" in rd and (not isinstance(rd["byproducts"], list) or not all(isinstance(x, dict)
        for x in rd["byproducts"])):
        bad("runDetails.byproducts is not a list of objects")


def check_record_type(stage, pol, ptype, payload):
    """Bind the record type to the stage. Returns the statement."""
    if ptype != DSSE_STMT:
        refuse(stage, "predicate: payloadType %s is not allowed" % ptype)
    try:
        stmt = strict_json(payload)
        st_type, pt = stmt["_type"], stmt["predicateType"]
    except Exception:
        refuse(stage, "predicate: the payload is not an in-toto statement")
    if st_type not in STMT_TYPES:
        refuse(stage, "predicate: statement type %s is not allowed" % st_type)
    if not isinstance(pt, str):
        refuse(stage, "predicate: the predicateType is not a string")
    check_subjects(stage, stmt)
    if pt == PROV:
        if stage != "sign":
            refuse(stage, "predicate type provenance is the sign stage's record type, not %s's" % stage)
        predicate = stmt.get("predicate")
        check_slsa_v1(stage, predicate)
        params = predicate["buildDefinition"]["externalParameters"]
        found = params.get("ref")
        if found != PUBLISH_REF:
            refuse(stage, "ref: the ref inside the provenance (%s) is not %s"
                   % (json.dumps(found), PUBLISH_REF))
        # the provenance names the ref twice (the run's ref and the calling workflow's `file@ref`); a run of another
        # branch must not pass as Publish by either one
        workflow = params.get("workflow")
        want = "https://github.com/%s/%s@%s" % (pol.get("repository"), PUBLISH_WORKFLOW, PUBLISH_REF)
        if workflow != want:
            refuse(stage, "ref: the calling workflow inside the provenance (%s) is not %s"
                   % (json.dumps(workflow), want))
        # every release is signed by the same workflow on main, so the tag is bound here, by the source named
        source = "git+https://github.com/%s@refs/tags/%s" % (pol.get("repository"), pol.get("tag"))
        uris = [d.get("uri") for d in predicate["buildDefinition"].get("resolvedDependencies", [])]
        if source not in uris:
            refuse(stage, "ref: the provenance's source (%s) does not name %s" % (json.dumps(uris), source))
        return stmt
    if pt == COLL:
        if stage not in WITNESS_STAGES:
            refuse(stage, "predicate type %s (a witness collection) is not the %s stage's record type" % (pt, stage))
        collection_ref(stage, pol, stmt)
        return stmt
    refuse(stage, "predicate type %s is not allowed for stage %s" % (pt, stage))


def environment_ref(att):
    """GITHUB_REF out of a Witness environment attestation, or None when the attestation is not an object or its
    variables are not an object (a list or a string must be a refusal for the caller, never a traceback)."""
    variables = att.get("variables") if isinstance(att, dict) else None
    return variables.get("GITHUB_REF") if isinstance(variables, dict) else None


def collection_ref(stage, pol, stmt):
    """Tag binding of a Witness collection: the environment attestor (the building job runs it under Witness) records
    GITHUB_REF, and it must be the policy's ref, so a collection made at another tag, an rc tag or a branch (same
    digests) is refused. Exactly one environment attestor."""
    atts = (stmt.get("predicate") or {}).get("attestations") if isinstance(stmt, dict) else None
    envs = [a for a in atts if isinstance(a, dict) and a.get("type") == ENV_ATTESTOR] if isinstance(atts, list) else []
    if len(envs) != 1:
        refuse(stage, "ref: the collection holds %d environment attestations, not exactly one" % len(envs))
    att = envs[0].get("attestation")
    found = environment_ref(att)
    if not isinstance(found, str) or found != pol.get("ref"):
        refuse(stage, "ref: the ref inside the collection (%s) is not the policy's ref %s"
               % (json.dumps(found), pol.get("ref")))


def verify_record(pol, stage, rec_path, tmp, rekor_path=None):
    """Verify one stage's DSSE record against the policy: the envelope, the record type bound to the stage, and the
    release key's signature with its Rekor entry (every signature by the release key has one, and Release refuses a
    signature without it). The entries file is `rekor_path`, else the file beside the record (see rekor_entries_path).
    No time inside a record is trusted. Returns (statement, payload, envelope)."""
    if stage not in STAGES or stage not in pol.get("stages", {}):
        refuse(stage, "stage %r is not in the policy" % stage)
    local_records(stage, rec_path)
    dsse, payload, ptype = read_record(stage, rec_path)
    stmt = check_record_type(stage, pol, ptype, payload)
    check_signature(stage, pol, dsse, stmt["predicateType"], rekor_path or rekor_entries_path(rec_path, None), tmp)
    if stmt["predicateType"] == COLL:
        chain_items.check_record_env(stage, dsse, payload)
    return stmt, payload, dsse


def public_key_der(pem):
    """The DER of one PEM public key, or None when it is not one. Keys are compared as DER, never as PEM text."""
    with tempfile.TemporaryDirectory() as d:
        kp = os.path.join(d, "key.pem")
        with open(kp, "w") as f:
            f.write(pem)
        r = subprocess.run([OPENSSL, "pkey", "-pubin", "-in", kp, "-outform", "DER"], capture_output=True)
    return r.stdout if r.returncode == 0 and r.stdout else None


def read_rekor_entries(stage, rekor_path):
    """The `entries` list of a Rekor entries file. Anything but a list of objects is a refusal, never a traceback."""
    try:
        with open(rekor_path, "rb") as f:
            entries = strict_json(f.read())["entries"]
    except (OSError, ValueError, KeyError, TypeError):
        refuse(stage, "rekor entries file is missing or not JSON")
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        refuse(stage, "rekor entries file: entries is not a list of entry objects")
    return entries


def product_digest(subs):
    """The sha256 of the one product subject file:digests.json, or None when there is not exactly one."""
    hits = [s for s in subs if s["name"] == PRODUCT]
    return hits[0]["digest"].get("sha256") if len(hits) == 1 else None


def check_product(stage, stmt, name, have, missing_text, differs_text):
    """The statement holds exactly one subject `name` and its sha256 is `have`; `missing_text` takes the count."""
    hits = [x for x in stmt["subject"] if x["name"] == name]
    if len(hits) != 1:
        refuse(stage, missing_text % len(hits))
    if hits[0]["digest"].get("sha256") != have:
        refuse(stage, differs_text)


def digest_compare(stage_prev, stmt, d_bytes, d_obj):
    """Compare the given digest list with the record's subjects (provenance) or its product subject (collection)."""
    subs = stmt["subject"]
    if stmt.get("predicateType") == PROV:
        got = {s["name"]: "sha256:" + str(s["digest"].get("sha256")) for s in subs}
        if len(got) != len(subs) or got != d_obj:
            refuse(stage_prev, "digest list differs from the subjects of the record")
        return
    if product_digest(subs) != hashlib.sha256(d_bytes).hexdigest():
        refuse(stage_prev, "digest of the digest file differs from the digests file the record attests")


def parse_digest_bytes(raw, stage="sign"):
    """The digest list from the bytes that were read ONCE, or raise Refuse(stage, 'format ...'): the hash Build attested
    and the subjects of the provenance are then made from the same bytes, never from two reads of a file that could
    change in between. Sign and stage-start use this one check (REQ-CHAIN-001-AC2, 003-AC1)."""
    try:
        obj = strict_json(raw)
    except ValueError as ex:
        refuse(stage, "digest file format: not UTF-8 JSON or has a duplicate key (%s)" % ex)
    if not isinstance(obj, dict) or not obj:
        refuse(stage, "digest file format: must be a non-empty JSON object")
    for k, v in obj.items():
        # accepts: image-production, apk-fips-amd64; refuses: Image, a_b, an empty name
        if not re.fullmatch(r"[a-z0-9-]+", k):
            refuse(stage, "digest file format: name %r is not [a-z0-9-]+" % k)
        if not isinstance(v, str) or not is_sha256_digest(v):
            refuse(stage, "digest file format: value of %r is not sha256:<64 lower-case hex>" % k)
    return obj


def rekor_entries_path(record, given):
    """The Rekor entries file of a record: the one named, else <record>.rekor.json beside it (Release lays them out so:
    provenance.json and provenance.rekor.json). Whether this record needs one is verify_record's decision; a file that
    is not there is a refusal there."""
    if given:
        return given
    base = record[:-len(".json")] if record.endswith(".json") else record
    return base + ".rekor.json"


def cmd_verify(a):
    pol = load_json(a.policy, "policy")
    with tempfile.TemporaryDirectory() as tmp:
        verify_record(pol, a.stage, a.record, tmp, rekor_path=rekor_entries_path(a.record, a.rekor_entries))
    print("ok")


# the stage that may start from each earlier stage's record
STARTS_FROM = {"sign": ("build",), "release": ("build", "sign")}


def cmd_stage_start(a):
    pol = load_json(a.policy, "policy")
    if a.stage not in pol.get("stages", {}):
        refuse(a.previous, "stage %s is not a stage of the policy (policy)" % a.stage)
    if a.previous not in STARTS_FROM.get(a.stage, ()):
        refuse(a.previous, "stage %s does not start from the %s stage's record (stage)" % (a.stage, a.previous))
    try:
        with open(a.digests, "rb") as f:
            d_bytes = f.read()
    except OSError:
        refuse(a.previous, "digest file is missing or unreadable")
    chain_items.check_digest_bytes(a.previous, d_bytes)
    with tempfile.TemporaryDirectory() as tmp:
        stmt, _payload, dsse = verify_record(pol, a.previous, a.record, tmp,
                                             rekor_path=rekor_entries_path(a.record, a.rekor_entries))
    d_obj = parse_digest_bytes(d_bytes, a.previous)     # the format check Sign applies, before any comparison
    digest_compare(a.previous, stmt, d_bytes, d_obj)
    print("ok")


ITEMS_PRODUCT = PRODUCT_PREFIX + "items.json"


def hash_of(path, stage, what):
    try:
        return sha256_file(path)
    except OSError:
        refuse(stage, "%s is missing or unreadable" % what)


def cmd_bind_items(a):
    """items.json is a product of Build's VERIFIED record with the same sha256: its children, locks and SBOMs are
    then not a side channel."""
    pol = load_json(a.policy, "policy")
    have = hash_of(a.items, "build", "items.json")
    with tempfile.TemporaryDirectory() as tmp:
        stmt, _payload, dsse = verify_record(pol, "build", a.record, tmp)
    check_product("build", stmt, ITEMS_PRODUCT, have,
                  "items.json: Build's record holds %d product subjects named file:items.json, exactly one is required",
                  "digest: items.json is not the file Build's record holds")
    print("ok")


BIND_CHECK_PRODUCT = re.compile(r"check-results/[A-Za-z0-9][A-Za-z0-9._-]*")


def cmd_bind_check(a):
    """govulncheck.json (the dated scan of the dependency evidence) is a PRODUCT of the signed scanners record with the
    same sha256: the record is verified as a record of the build stage, is the record of the step scanners, and holds
    exactly one product of that name. A missing, duplicated or different product, or a record of another step, is
    refused."""
    pol = load_json(a.policy, "policy")
    # accepts: check-results/govulncheck.json; refuses: check-results/a/b.json, govulncheck.json
    if not BIND_CHECK_PRODUCT.fullmatch(a.product):
        refuse("build", "product: %r is not a plain file of check-results/" % a.product)
    have = hash_of(a.file, "build", a.product)
    with tempfile.TemporaryDirectory() as tmp:
        stmt, _payload, dsse = verify_record(pol, "build", a.record, tmp)
    step = (stmt.get("predicate") or {}).get("name") if isinstance(stmt.get("predicate"), dict) else None
    if step != "scanners":
        refuse("build", "the record is the record of step %r, not scanners (a product is bound only to the record of "
                        "the step that made it)" % step)
    check_product("build", stmt, PRODUCT_PREFIX + a.product, have,
                  "%s: the scanners record holds %%d product subjects named file:%s, exactly one is required"
                  % (a.product, a.product), "digest: %s is not the file the scanners record holds" % a.product)
    print("ok")


def is_canonical_decimal(v):
    """accepts: 0, 7, 10; refuses: 07, +7, ' 7', '', ٣"""
    return v == "0" or (v.isascii() and v.isdigit() and v[0] != "0")


def is_release_tag(tag):
    """accepts: v0.4.1, v12.0.30; refuses: 0.4.1, v0.4, v01.2.3, v0.4.1-rc1"""
    parts = tag[1:].split(".")
    return tag.startswith("v") and len(parts) == 3 and all(is_canonical_decimal(x) for x in parts)


def make_policy_from_template(tpl_path):
    """The policy of the release Publish signs: the tag (RELEASE_TAG) and the ref of the Release run that built it
    (RELEASE_REF), which is the pushed release tag: a signed release tag, or a hotfix's patch tag."""
    tag = os.environ.get("RELEASE_TAG", "")
    if not is_release_tag(tag):
        refuse("sign", "RELEASE_TAG %r is not a release tag vX.Y.Z" % tag)
    return policy_make(tpl_path, tag, os.environ.get("RELEASE_REF", ""))


def check_build_record(a):
    """What Sign must establish before it signs anything: Build's record is genuine, the digest list is the one Build
    attested, and the list has the right format. Returns (policy, digest-object, the verified statement of Build's
    record). Signs nothing and calls no tool."""
    # two clearly named inputs: --template makes the per-tag policy here (the production Sign job), --policy is a
    # finished one; exactly one is given
    pol = make_policy_from_template(a.template) if a.template else load_json(a.policy, "policy")
    if "release_key" not in pol:
        refuse("sign", "--policy must be a finished policy; a template goes to --template")
    try:
        with open(a.digests, "rb") as f:
            d_bytes = f.read()
    except OSError:
        refuse("sign", "digest file is missing or unreadable (format)")
    # a snapshot version in the list: refused before any signature check, from the bytes read once
    chain_items.check_digest_bytes("build", d_bytes)
    # Build's record first, as stage build, under the policy's build identity
    with tempfile.TemporaryDirectory() as tmp:
        stmt, payload, dsse = verify_record(pol, "build", a.build_record, tmp)
    digests = parse_digest_bytes(d_bytes)     # the format before the attestation: a hand-made list is refused as one
    if product_digest(stmt["subject"]) != hashlib.sha256(d_bytes).hexdigest():
        refuse("sign", "digest list differs from the digests Build attested (its digest does not match the "
                       "record's product subject)")
    return pol, digests, stmt


# The SBOMs the signed provenance names: their sha256 come from the file --items names, which Sign binds to Build's
# verified record exactly as Release binds items.json (ITEMS_PRODUCT). A missing, unbound or malformed one is a refusal,
# never a provenance without them.
SBOM_ITEMS = ("modules-sbom-fips", "modules-sbom-standard", "sbom-fips-amd64", "sbom-fips-arm64",
              "sbom-production-amd64", "sbom-production-arm64")   # the byproducts' order


def sbom_byproducts(stmt, items_path):
    try:
        with open(items_path, "rb") as f:
            raw = f.read()
    except OSError:
        refuse("sign", "the --items file is missing or unreadable: the provenance names the SBOMs listed there")
    check_product("sign", stmt, ITEMS_PRODUCT, hashlib.sha256(raw).hexdigest(),
                  "--items: Build's record holds %d product subjects named file:items.json, exactly one is required",
                  "the --items file is not the file Build's record holds (its sha256 differs from the record's "
                  "product subject)")
    try:
        items = strict_json(raw)
    except ValueError as ex:
        refuse("sign", "--items: not UTF-8 JSON or has a duplicate key (%s)" % ex)
    if not isinstance(items, dict):
        refuse("sign", "--items: must be a JSON object")
    out = []
    for name in SBOM_ITEMS:
        v = items.get(name)
        if not isinstance(v, str) or not is_sha256_digest(v):
            refuse("sign", "--items: %s is missing or is not sha256:<64 lower-case hex>" % name)
        out.append({"name": name, "digest": {"sha256": v.split(":", 1)[1]}})
    return out


def provenance_statement(pol, obj, byproducts):
    """The SLSA v1 provenance Sign signs: what was built (the digests), from which commit, and the Release run and
    workflow that built it (Publish only signs)."""
    repo = pol["repository"]
    site = "https://github.com/" + repo
    build_run = os.environ.get("RELEASE_RUN", "")
    if not (build_run.isascii() and build_run.isdigit()):
        refuse("sign", "RELEASE_RUN %s is not the id of the Release run that built the images" % json.dumps(build_run))
    run_url = "%s/%s/actions/runs/%s" % (os.environ.get("GITHUB_SERVER_URL", "https://github.com"), repo, build_run)
    builder = "%s/%s@%s" % (site, BUILD_WORKFLOW, os.environ.get("RELEASE_REF", ""))
    commit = os.environ.get("RELEASE_COMMIT", "")
    # the calling workflow is the one GitHub names for this run, and it must be publish.yml on main: another workflow
    # (or publish.yml of another ref) cannot produce a provenance that passes
    caller = os.environ.get("GITHUB_WORKFLOW_REF", "")
    if caller != "%s/%s@%s" % (repo, PUBLISH_WORKFLOW, PUBLISH_REF):
        refuse("sign", "workflow: GITHUB_WORKFLOW_REF (%s) is not %s/%s@%s"
                       % (json.dumps(caller), repo, PUBLISH_WORKFLOW, PUBLISH_REF))
    statement = {
        "_type": "https://in-toto.io/Statement/v1", "predicateType": PROV,
        "subject": [{"name": k, "digest": {"sha256": v.split(":", 1)[1]}} for k, v in sorted(obj.items())],
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/%s/release-chain/v0.3.0" % repo,
                "externalParameters": {"ref": PUBLISH_REF, "workflow": "https://github.com/" + caller},
                "internalParameters": {},
                "resolvedDependencies": [{"uri": "git+https://github.com/%s@refs/tags/%s" % (repo, pol["tag"]),
                    "digest": {"gitCommit": commit}}],
            },
            "runDetails": {"builder": {"id": builder},
                           "metadata": {"invocationId": run_url}, "byproducts": byproducts},
        },
    }
    return statement


def sign_record(statement_path, out_record, bundle_path):
    """Sign the statement's bytes with the release key (cosign attest-blob), keep the bundle at `bundle_path`, and cut
    from it `out_record` (a DSSE envelope with exactly one signature) and the entries file beside it."""
    entries = rekor_entries_path(out_record, None)
    # both paths are checked before anything is signed: lexists counts a symlink or a directory as taken
    for path, what in ((out_record, "record"), (entries, "entries file")):
        if os.path.lexists(path):
            refuse("sign", "the %s %s exists: it is never overwritten" % (what, os.path.basename(path)))
    r = subprocess.run(["bash", os.path.join(HERE, "cosign-sign.sh"), "attest-blob", "--statement", statement_path,
                        "--bundle", bundle_path])
    if r.returncode != 0:
        refuse("sign", "cosign did not sign %s (exit %d)" % (os.path.basename(statement_path), r.returncode))
    bundle = load_json(bundle_path, "bundle")
    signature = {"keyid": "", "sig": bundle["dsseEnvelope"]["signatures"][0]["sig"]}
    envelope = dict(bundle["dsseEnvelope"], signatures=[signature])
    # the entries file first, the record last: the record is the commit point, so a failure leaves no record;
    # each file is created exclusively, never through a link; what this call made is removed on a later failure
    made = []
    try:
        os.makedirs(os.path.dirname(os.path.abspath(out_record)), exist_ok=True)
        for path, data in ((entries, {"entries": bundle["verificationMaterial"]["tlogEntries"]}),
                           (out_record, envelope)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            made.append(path)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f)
    except OSError as ex:
        for path in made:
            os.unlink(path)
        refuse("sign", "cannot write the record and its entries file (%s): nothing is left behind" % type(ex).__name__)


def cmd_sign_record(a):
    """Sign one staged Witness payload, write the record and its entries."""
    with tempfile.TemporaryDirectory() as tmp:
        sign_record(a.payload, a.out, os.path.join(tmp, "record.bundle.json"))


# the files Sign writes into its output folder: on a refusal exactly these, and the folder Sign made, are removed
OWN_FILES = ("provenance.bundle.json", "provenance.json", "provenance.rekor.json")


def require_fresh_out(out):
    """--out must not exist yet, as a file, a folder or a symlink (REQ-CHAIN-001-AC2): Sign creates it and removes only
    what it created, so a refusal can never delete `.`, an existing folder, or a symlink's target. A usage error, before
    anything runs."""
    if os.path.lexists(out):
        print("error: --out %s already exists; sign writes into a folder it creates itself" % out, file=sys.stderr)
        sys.exit(2)


def make_out(out):
    try:
        os.mkdir(out)
    except OSError as ex:
        refuse("sign", "cannot create the output folder %s (%s)" % (out, type(ex).__name__))


def remove_own_out(out):
    """Remove the files Sign wrote and the folder it made; anything else found there (and the folder holding it) is
    left alone."""
    for name in OWN_FILES:
        try:
            os.unlink(os.path.join(out, name))
        except FileNotFoundError:
            pass
    try:
        os.rmdir(out)
    except OSError:
        pass


def cmd_sign(a):
    require_fresh_out(a.out)
    pol, obj, build_stmt = check_build_record(a)
    # RELEASE_COMMIT is written into the signed provenance, so Sign refuses (before KMS is asked and before an output
    # folder is made) a commit that is not 40 lowercase hex, rather than signing the default ""; provenance_statement
    # refuses a RELEASE_RUN that is not a number the same way
    if not is_hex(os.environ.get("RELEASE_COMMIT", ""), 40):
        refuse("sign", "provenance: RELEASE_COMMIT is not a 40-hex commit")
    byproducts = sbom_byproducts(build_stmt, a.items)       # before KMS is asked and before an output folder is made
    with tempfile.TemporaryDirectory() as tmpd:
        sp = os.path.join(tmpd, "statement.json")
        statement = provenance_statement(pol, obj, byproducts)
        with open(sp, "w") as f:
            json.dump(statement, f, sort_keys=True)
        make_out(a.out)
        bundle = os.path.join(os.path.abspath(a.out), "provenance.bundle.json")
        try:
            sign_record(sp, os.path.join(os.path.abspath(a.out), "provenance.json"), bundle)
            verify_own_output(a.out, pol, sp, tmpd)
        except Refuse as bad:
            remove_own_out(a.out)   # a failed sign leaves no provenance behind (001-AC2)
            refuse("sign", bad.reason)
        except Exception as ex:
            # anything else in the self-check is a refusal too, never a traceback
            remove_own_out(a.out)
            refuse("sign", "the check of the provenance Sign wrote could not run: %s" % str(ex)[:200])
    print("ok")


# ---- sign-records: Sign's check-and-stage step for the building jobs' local records
# The building jobs record under Witness with a throwaway key inside their jobs, so those records are untrusted. This
# step checks them before Sign re-signs the payloads with the release key: it signs nothing, calls no tool and reads no
# token. A shell step of the Sign job signs each staged payload and `verify` checks the result.
SR_DATA = ("digests.json", "items.json")
SR_REQUIRED = {"build": ("digests.json", "items.json"), "scanners": ("check-results/govulncheck.json",)}
# the two OCI layouts never reach Sign: they are bound by digest, when compare pushes them to the registry and reads
# the digest back
SR_NOT_RECEIVED = ("out/production/", "out/fips/")
# the five attestors Witness writes and no other; command-run holds what ran, its stdout and stderr and its exit code
SR_ATTESTORS = ("environment", "git", "material", "command-run", "product")
GIT_COMMIT_PREFIX = "https://witness.dev/attestations/git/v0.1/commithash:"
# accepts: https://witness.dev/attestations/git/v0.1; refuses: another host, v0.2, an upper-case name
ATTESTOR_URI = re.compile(r"https://witness\.dev/attestations/([a-z-]+)/v0\.1")


def sr_record_name(rec_dir):
    return rec_dir.rstrip("/").split("/")[-1]


def sr_received(stage, rec_dir, art_dir, name):
    """{relative name: sha256} of the files Sign RECEIVES for one record: the data files of the record directory and
    every file under art_dir/name."""
    got = {}
    for n in sorted(os.listdir(rec_dir)):
        path = os.path.join(rec_dir, n)
        if os.path.islink(path) or not os.path.isfile(path):
            refuse(stage, "record: %s/%s is not a regular file (a link or a folder in a record directory)" % (name, n))
        if n.endswith(".local.json"):
            continue
        if n not in SR_DATA:
            refuse(stage, "record: %s holds %s, which is neither the record (<step>-collection.local.json) nor a "
                          "data file (%s)" % (name, n, " ".join(SR_DATA)))
        got[n] = hash_of(path, stage, n)
    if art_dir:
        base = os.path.join(art_dir, name)
        if os.path.lexists(base):
            def walk_failed(ex):
                refuse(stage, "unreadable: %s (%s)" % (ex.filename, type(ex).__name__))
            found, links = walk_without_links(base, walk_failed)
            if links:
                refuse(stage, "symlink: %s" % " ".join(links))
            for rel, path in found.items():
                have = hash_of(path, stage, rel)
                if got.setdefault(rel, have) != have:
                    refuse(stage, "digest: %s differs between the record directory and the artifacts" % rel)
    return got


def _sr_layout(stage, rec_dir, name):
    """The record folder's files: exactly one record, of a step of the stage, and only data files beside it."""
    names = sorted(os.listdir(rec_dir))
    locals_ = [n for n in names if n.endswith(".local.json")]
    if len(locals_) != 1:
        refuse(stage, "record: %s must hold exactly one *.local.json record, it holds %d" % (name, len(locals_)))
    fname = locals_[0]
    if fname.startswith("snapshot-"):
        refuse(stage, "snapshot record: %s/%s is a snapshot step's file name" % (name, fname))
    if fname not in {s + "-collection.local.json" for s in chain_items.RELEASE_NAMES["build"]}:
        refuse(stage, "step: %s/%s is not a record of the %s stage (%s-collection.local.json)" % (name, fname, stage,
            " or ".join(chain_items.RELEASE_NAMES["build"])))
    step = fname[:-len("-collection.local.json")]
    for n in names:
        if n != fname and n not in SR_DATA:
            refuse(stage, "record: %s holds %s, which is neither the record (%s) nor a data file (%s)" % (name, n,
                fname, " ".join(SR_DATA)))
    return names, fname, step


def _sr_statement(stage, rec_dir, name, fname, step, ref):
    """The record's DSSE envelope, its statement and its attestors; returns (payload bytes, statement)."""
    try:
        with open(os.path.join(rec_dir, fname), "rb") as f:
            dsse = strict_json(f.read())
        payload = b64d(dsse["payload"])
        ptype = dsse["payloadType"]
        stmt = strict_json(payload)
        pred = stmt["predicate"]
        cname, atts = pred["name"], pred["attestations"]
    except Exception as ex:
        refuse(stage, "record: %s/%s is not a DSSE envelope of a Witness collection (%s)" % (name, fname,
            type(ex).__name__))
    if not isinstance(dsse, dict) or ptype != DSSE_STMT:
        refuse(stage, "payloadType: %r is not %s" % (ptype, DSSE_STMT))
    if stmt.get("predicateType") != COLL or stmt.get("_type") not in STMT_TYPES:
        refuse(stage, "record: %s/%s is not an in-toto statement with the Witness collection predicate" % (name, fname))
    # a snapshot name or version; a collection name that is not a release name of the stage
    chain_items.check_record_names(stage, payload)
    if cname != step:
        refuse(stage, "step: the record's collection name %r is not its file's step %r" % (cname, step))
    chain_items.check_record_env(stage, dsse, payload)         # no token variable or value (REQ-CHAIN-004-AC8)
    kinds = []
    for att in atts if isinstance(atts, list) else []:
        t = att.get("type") if isinstance(att, dict) else None
        mm = ATTESTOR_URI.fullmatch(t) if isinstance(t, str) else None
        kinds.append(mm.group(1) if mm else repr(t))
    extra, missing = sorted(set(kinds) - set(SR_ATTESTORS)), sorted(set(SR_ATTESTORS) - set(kinds))
    if extra or missing or len(kinds) != len(set(kinds)):
        refuse(stage, "attestors: exactly %s are allowed (beyond: %s; missing: %s; a repeated attestor is refused "
                      "too)" % (", ".join(SR_ATTESTORS), " ".join(extra) or "none", " ".join(missing) or "none"))
    # the KMS key never signs a collection of another ref: the environment attestor's GITHUB_REF is the Release run's
    for att in atts:
        if ATTESTOR_URI.fullmatch(att["type"]).group(1) == "environment":
            ev = att.get("attestation")
            found = environment_ref(ev)
            if not isinstance(found, str) or found != ref:
                refuse(stage, "ref: the ref inside %s/%s (%s) is not the Release run's ref %s"
                              % (name, fname, json.dumps(found), ref))
    return payload, stmt


def sr_check_record(stage, rec_dir, name, art_dir, commit, ref):
    """Checks one record directory; returns (step, payload bytes, [data file names])."""
    names, fname, step = _sr_layout(stage, rec_dir, name)
    payload, stmt = _sr_statement(stage, rec_dir, name, fname, step, ref)
    check_subjects(stage, stmt)
    subs = stmt["subject"]
    commits = [x["name"][len(GIT_COMMIT_PREFIX):] for x in subs if x["name"].startswith(GIT_COMMIT_PREFIX)]
    if commits != [commit]:
        refuse(stage, "commit: the record's git commit %s is not the run's commit %s" % (", ".join(commits)
            or "(none)", commit))
    products = {}
    for x in subs:
        if x["name"].startswith(PRODUCT_PREFIX):
            products.setdefault(x["name"][len(PRODUCT_PREFIX):], []).append(x["digest"].get("sha256"))
    received = sr_received(stage, rec_dir, art_dir, name)
    wrong = sorted(n for n, h in received.items() if products.get(n) != [h])
    if wrong:
        refuse(stage, "digest: a received file is not a product of the record with the same sha256, or the record "
                      "names it twice: %s" % " ".join(wrong))
    if step in SR_REQUIRED:
        lacking = sorted(n for n in SR_REQUIRED[step] if n not in received or n not in products)
        if lacking:
            refuse(stage, "missing: %s must be a product of the %s record and be received: %s" % (step, step,
                " ".join(lacking)))
    unreceived = sorted(n for n in products if n.startswith(("out/", "dist/")) and not n.startswith(SR_NOT_RECEIVED)
                        and n not in received)
    if unreceived:
        refuse(stage,
            "missing: the record names build products under out/ or dist/ that Sign did not receive: %s"
                   % " ".join(unreceived))
    return step, payload, [n for n in names if n != fname]




def cmd_sign_records(a):
    stage = "build"
    require_fresh_out(a.out)
    make_policy_from_template(a.template)                       # the same policy gate as `sign`
    commit = os.environ.get("RELEASE_COMMIT", "")
    if not is_hex(commit, 40):
        refuse(stage, "commit: RELEASE_COMMIT is not a 40-hex commit")
    seen, plan = set(), []
    for rec_dir in a.record_dir:
        name = sr_record_name(rec_dir)
        # accepts: witness-build, witness-apk-ubuntu-24.04-arm; refuses: .hidden, a/b, an empty name
        if (name in seen or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name) or not os.path.isdir(rec_dir)
                or os.path.islink(rec_dir)):
            refuse(stage, "record: %r is not a distinct plain record directory" % rec_dir)
        seen.add(name)
        step, payload, data = sr_check_record(stage, rec_dir, name, a.artifacts_dir, commit,
                                              os.environ.get("RELEASE_REF", ""))
        plan.append((rec_dir, name, step, payload, data))
    make_out(a.out)
    try:
        lines = []
        for rec_dir, name, step, payload, data in plan:
            os.makedirs(os.path.join(a.out, name))
            payload_path = os.path.join(a.out, name, step + "-collection.payload")
            with open(payload_path, "wb") as f:
                f.write(payload)
            for n in data:
                with open(os.path.join(rec_dir, n), "rb") as src, open(os.path.join(a.out, name, n), "wb") as dst:
                    dst.write(src.read())
            lines.append("%s\t%s" % (payload_path, os.path.join("signed", name, step + "-collection.json")))
        # the list the signing step reads: it signs exactly these payloads and refuses any other
        with open(os.path.join(a.out, "plan.txt"), "w") as f:
            f.write("\n".join(lines) + "\n")
    except OSError as ex:
        shutil.rmtree(a.out, ignore_errors=True)
        refuse(stage, "staging: cannot write %s (%s)" % (a.out, type(ex).__name__))
    print("\n".join(lines))


def verify_own_output(out_dir, pol, statement_path, tmpd):
    """Verify what the one signing function wrote as stage sign exactly as Release will, and require that the payload
    was signed IS the statement Sign built, before Sign says ok (REQ-CHAIN-001-AC2, 002-AC1, 002-AC3): Sign never
    reports success for provenance Release would refuse, nor for a statement it did not make."""
    vdir = os.path.join(tmpd, "verify-own-output")
    os.makedirs(vdir)
    _signed, payload, _dsse = verify_record(pol, "sign", os.path.join(out_dir, "provenance.json"), vdir,
                                            rekor_path=os.path.join(out_dir, "provenance.rekor.json"))
    with open(statement_path, "rb") as f:
        if payload != f.read():
            refuse("sign", "the statement signed is not the statement Sign built (subjects or predicate differ)")


def build_parser():
    p = argparse.ArgumentParser(prog="chain-verify.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    pm = sub.add_parser("policy")
    ps = pm.add_subparsers(dest="sub", required=True)
    m = ps.add_parser("make")
    m.add_argument("--template", required=True)
    m.add_argument("--tag", required=True)
    m.add_argument("--ref", required=True)
    m.add_argument("--out", required=True)
    m.set_defaults(func=cmd_policy_make)
    v = sub.add_parser("verify")
    v.add_argument("--policy", required=True)
    v.add_argument("--stage", required=True)
    v.add_argument("--record", required=True)
    v.add_argument("--rekor-entries", dest="rekor_entries")
    v.set_defaults(func=cmd_verify)
    s = sub.add_parser("sign")
    s.add_argument("--out", required=True)
    s.add_argument("--items", required=True)    # the items.json Build's record holds (the SBOM byproducts)
    s.add_argument("--digests", required=True)
    s.add_argument("--build-record", required=True)
    which = s.add_mutually_exclusive_group(required=True)
    which.add_argument("--template")
    which.add_argument("--policy")     # a finished policy
    s.set_defaults(func=cmd_sign)
    sg = sub.add_parser("sign-record")
    sg.add_argument("--payload", required=True)      # the staged statement, signed byte for byte
    sg.add_argument("--out", required=True)          # the record to write; its Rekor entries file is written beside it
    sg.set_defaults(func=cmd_sign_record)
    sr = sub.add_parser("sign-records")
    sr.add_argument("--template", required=True)
    sr.add_argument("--out", required=True)
    sr.add_argument("--record-dir", action="append", required=True)
    sr.add_argument("--artifacts-dir")
    sr.set_defaults(func=cmd_sign_records)
    st = sub.add_parser("stage-start")
    st.add_argument("--stage", required=True)
    st.add_argument("--previous", required=True)
    st.add_argument("--record", required=True)
    # the previous stage's Rekor entries file, when its record is a provenance
    st.add_argument("--rekor-entries", dest="rekor_entries")
    st.add_argument("--digests", required=True)
    st.add_argument("--policy", required=True)
    st.set_defaults(func=cmd_stage_start)
    bi = sub.add_parser("bind-items")
    bi.add_argument("--policy", required=True)
    bi.add_argument("--record", required=True)
    bi.add_argument("--items", required=True)
    bi.set_defaults(func=cmd_bind_items)
    bc = sub.add_parser("bind-check")
    bc.add_argument("--policy", required=True)
    bc.add_argument("--record", required=True)
    bc.add_argument("--file", required=True)
    bc.add_argument("--product", required=True)
    bc.set_defaults(func=cmd_bind_check)
    chain_items.add_parsers(sub)
    return p


def main(argv):
    a = build_parser().parse_args(argv)
    try:
        command = getattr(a, "func", None) or chain_items.COMMANDS[a.cmd]
        command(a)
    except Refuse as r:
        print("refused at %s: %s" % (r.stage, r.reason), file=sys.stderr)
        sys.exit(1)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
