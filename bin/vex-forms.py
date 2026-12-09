#!/usr/bin/env python3
"""Our VEX as two customer files, made at release time from the one OpenVEX file
(.vex/fosterstack-cache.openvex.json) and a digest file naming the release's images (REQ-SCAN-010-AC5): exactly the
variants production and fips, each an index digest and its linux/amd64 and linux/arm64 children. No registry read, no
network, no cloud call, no clock; the same inputs give the same bytes (AC7).
  - an Amazon Inspector suppression-rule file {"filters": [...]}: one `create-filter --cli-input-json` document per
    scope of a not_affected or fixed statement that names a package, by CVE, image digests and package (and version
    where the statement gives one). A statement that names no package has no rule, so the same CVE in another package
    is never hidden.
  - a CSAF 2.0 VEX file (csaf_vex) in the shape `gcloud artifacts vulnerabilities load-vex` reads, with every other
    statement, each with its own scope.
Both files leave out a Go standard library version the build does not ship (build/melange.yaml; named on stderr); the
OpenVEX file keeps it. Our own pipeline filters against the OpenVEX file itself; these files are for customers.

The digest file's shape and key set are checked here, and nothing else: that the digests are the ones Build verified is
the release workflow's check. Anything else is refused, naming the key path or the value, before a file is written.
"""
import argparse, importlib.util, json, os, re, sys, urllib.parse

# the gate's superseded(): the one reading of which statement a later one replaces
_spec = importlib.util.spec_from_file_location(
    "inspector_gate", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "bin/inspector-gate.py"))
_gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gate)

REPO = "ghcr.io/fosterstack/cache"
VARIANTS = ("production", "fips")
PLATFORMS = ("linux/amd64", "linux/arm64")
# "sha256:" + 64 x "a" matches; "sha256:ABC" does not (fullmatch only: no trailing newline slips through)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
CSAF_STATUS = {"not_affected": "known_not_affected", "fixed": "fixed", "affected": "known_affected",
               "under_investigation": "under_investigation"}
SUPPRESSIBLE = ("not_affected", "fixed")
class _Obj(dict):
    """A JSON object that remembers the keys its file repeated (json.load keeps the last of two and says nothing)."""
    repeated = ()


def _pairs(pairs):
    d, rep = _Obj(), []
    for k, v in pairs:
        if k in d:
            rep.append(k)
        d[k] = v
    d.repeated = tuple(rep)
    return d


def _refuse_repeats(obj, path=()):
    if isinstance(obj, dict):
        for k in getattr(obj, "repeated", ()):
            raise ValueError("digest file: key %s is repeated" % ".".join(path + (k,)))
        for k, v in obj.items():
            _refuse_repeats(v, path + (k,))


def _exact_keys(obj, keys, path):
    """obj is an object with exactly these keys; otherwise refused, naming the first key path at fault."""
    where = ".".join(path) if path else "the digest file"
    if not isinstance(obj, dict):
        raise ValueError("%s must be a JSON object with exactly the keys %s" % (where, ", ".join(keys)))
    pre = ".".join(path) + "." if path else ""
    for k in keys:
        if k not in obj:
            raise ValueError("digest file: key %s%s is missing" % (pre, k))
    for k in sorted(set(obj) - set(keys)):
        raise ValueError("digest file: key %s%s is not allowed (only %s)" % (pre, k, ", ".join(keys)))


def check_images(images):
    """Raises ValueError naming the key path or the value at fault in the digest file's shape and key set."""
    _refuse_repeats(images)
    _exact_keys(images, VARIANTS, ())
    seen = {}
    for v in VARIANTS:
        _exact_keys(images[v], ("index", "children"), (v,))
        _exact_keys(images[v]["children"], PLATFORMS, (v, "children"))
        named = [((v, "index"), images[v]["index"])]
        named += [((v, "children", p), images[v]["children"][p]) for p in PLATFORMS]
        for path, d in named:
            where = ".".join(path)
            if not isinstance(d, str) or not DIGEST.fullmatch(d):
                raise ValueError("digest file: %s is %s, not sha256: followed by 64 lower-case hexadecimal characters"
                                 % (where, json.dumps(d)))
            if d in seen:
                raise ValueError("digest file: %s is named twice (%s and %s)" % (d, seen[d], where))
            seen[d] = where


def read_images(path):
    """The digest file, parsed with every repeated key kept visible, then shape-checked."""
    try:
        with open(path, encoding="utf-8") as fh:
            images = json.load(fh, object_pairs_hook=_pairs)
    except (OSError, ValueError) as e:                 # ValueError: invalid JSON or invalid UTF-8
        raise ValueError("digest file %s is not readable JSON: %s" % (path, e))
    check_images(images)
    return images


def _digests(images):
    """[(variant, platform|None, digest)] of a shape-checked digest file: each index, then its two children."""
    out = []
    for v in VARIANTS:
        out.append((v, None, images[v]["index"]))
        for plat in PLATFORMS:
            out.append((v, plat, images[v]["children"][plat]))
    return out


def _cve(statement):
    return statement["vulnerability"]["name"]


def _status(statement):
    s = statement.get("status")
    if s not in CSAF_STATUS:
        raise ValueError("unknown OpenVEX status %r for %s" % (s, _cve(statement)))
    return s


def _purl_of(component, cve):
    """The one purl a product or subcomponent names: its @id or identifiers.purl, equal when both are given. A
    statement this check cannot place must stop generation rather than drop out of scope."""
    ids = component.get("identifiers") or {}
    if not isinstance(ids, dict) or set(ids) - {"purl"}:
        raise ValueError("%s: %r carries an identifier these forms cannot read" % (cve, component))
    at = component.get("@id")      # null is absent, as in the gate, the panel and the rescan
    if at is not None and not isinstance(at, str):
        raise ValueError("%s: %r has an @id that is not a string" % (cve, component))
    at = at or ""
    purls = {x for x in (at if at.startswith("pkg:") else None, ids.get("purl")) if x}
    if len(purls) != 1 or (at and not at.startswith("pkg:")):
        raise ValueError("%s: %r does not name exactly one purl" % (cve, component))
    return purls.pop()


# Our image as the gate, panel and rescan recognise it: repository_url first and unencoded, an optional @digest.
# "pkg:oci/cache@sha256:ab?repository_url=ghcr.io/fosterstack/cache" matches;
# "pkg:oci/cache?arch=amd64&repository_url=ghcr.io/fosterstack/cache" does not
RAW_OURS = re.compile(r"pkg:oci/cache(?:@[^?#]*)?\?repository_url=" + re.escape(REPO) + r"(?:&|$|#)")


def _qualifiers(pid, qs, cve):
    """(variant|None, arch|None) of a product's query, read RAW (no percent-decoding) with the grammar of the gate's
    scope_of: key=value parts with a non-blank value, only repository_url, variant and arch, each once, variant
    production or fips, arch amd64 or arm64. Anything else is ValueError: a form that could be read wider must not be.
    """
    seen = {}
    for part in qs.split("&") if qs else []:
        k, eq, v = part.partition("=")
        if not eq or not v or k not in ("repository_url", "variant", "arch") or k in seen:
            raise ValueError("%s: product %s has a part these forms cannot represent" % (cve, pid))
        seen[k] = v
    if seen.get("variant") not in (None,) + VARIANTS or seen.get("arch") not in (None, "amd64", "arm64"):
        raise ValueError("%s: product %s names an unknown variant or architecture" % (cve, pid))
    return seen.get("variant"), seen.get("arch")


# "https://go.dev/dl/go1.27.2.linux-amd64.tar.gz" matches, group 1 being the version;
# "https://go.dev/dl/go1.27.linux-amd64.tar.gz" does not
# (g[o] keeps the bare word out of a text search)
GO_URI = r"https://go\.dev/dl/g[o](\d+\.\d+\.\d+)\.linux-\w+\.tar\.gz"
# Inspector's filter has no ecosystem, so only these purls are read (a namespace on a generic one would widen to
# every package of that name):
# "pkg:generic/busybox@1.37.0" matches; "pkg:generic/acme/busybox" does not
GENERIC = r"pkg:generic/([^/@?#]+)(?:@([^?#]+))?"
# a Go module by its full path, which Inspector and the SBOMs name it by: "pkg:golang/github.com/a/b@v1.0.0" matches;
# "pkg:golang/b@v1.0.0" does not
GO_MODULE = r"pkg:golang/([^/@?#]+(?:/[^/@?#]+)+)(?:@([^?#]+))?"
# the Go standard library, a plain version: "pkg:golang/stdlib@1.27.2" matches; "pkg:golang/stdlib@go1.27.2" does not
GO_STDLIB = r"pkg:golang/(stdlib)@(?!go|v)([^/@?#%]+)"
_go_version = []                                         # the build's Go, read once per run
_left_out = set()                                        # (CVE, product, subcomponent) named on stderr: once per run


def _build_go_version():
    """The one Go version build/melange.yaml fetches from go.dev."""
    if _go_version:
        return _go_version[0]
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "melange.yaml")
    found = set()
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            key, _, uri = line.strip().partition(": ")
            uri = uri.partition(" #")[0].strip()         # a YAML trailing comment
            if len(uri) > 1 and uri[0] == uri[-1] and uri[0] in "'\"":
                uri = uri[1:-1]
            m = key == "uri" and re.fullmatch(GO_URI, uri)
            if m:
                found.add(m.group(1))
    if len(found) != 1:
        raise ValueError("build/melange.yaml names %d Go versions, not one" % len(found))
    _go_version.append(found.pop())
    return _go_version[0]


def _product_digests(prod, statement, digests, meta):
    """(purl, digests) a product of the statement covers, or None when it is not an image of this repository."""
    cve = _cve(statement)
    pid = _purl_of(prod, cve)
    if not pid.startswith("pkg:oci/"):
        return None
    # read in the purl spec's order (#subpath, ?qualifiers, @version) so an encoding never decides whether it is ours
    rest, _, subpath = pid[len("pkg:oci/"):].partition("#")
    rest, _, qs = rest.partition("?")
    name, at, version = rest.partition("@")
    repos = urllib.parse.parse_qs(qs, keep_blank_values=True).get("repository_url", [])
    repos = [urllib.parse.unquote(x) for x in repos]
    if urllib.parse.unquote(name) != "cache" or repos != [REPO]:
        return None
    # an empty fragment is a subpath too: the other readers refuse it
    if subpath or "#" in pid or (at and not version) or "@" in version:
        raise ValueError("%s: product %s has a part these forms cannot represent" % (cve, pid))
    if not RAW_OURS.match(pid):                          # the other readers would ignore it, so these forms must too
        raise ValueError("%s: product %s names our image in a form the other readers do not recognise "
                         "(repository_url first, unencoded)" % (cve, pid))
    variant, arch = _qualifiers(pid, qs, cve)
    want = urllib.parse.unquote(version) if at else None
    if (variant or arch) and meta is None:
        raise ValueError("%s: product %s is scoped by variant or architecture, which needs the digest file to place"
                         % (cve, pid))
    ds = [d for d in digests if (want is None or d == want)
          and (variant is None or meta[d][0] == variant) and (arch is None or meta[d][1] == "linux/" + arch)]
    if (variant or arch) and want in digests and not ds:
        raise ValueError("%s: product %s pins a digest that its own variant/arch qualifier excludes" % (cve, pid))
    return pid, ds


def _go_module(sid):
    pm = re.fullmatch(GO_MODULE, sid)
    if pm and "." not in urllib.parse.unquote(pm.group(1)).split("/")[0]:
        return None                                      # a module path starts with a domain (github.com/...)
    return pm


def _subcomponent(sub, cve, pid):
    """(name, version) of one subcomponent, or None for a Go standard library version the build does not ship."""
    sid = _purl_of(sub, cve)
    pm = re.fullmatch(GENERIC, sid) or _go_module(sid)
    stdlib = not pm
    pm = pm or re.fullmatch(GO_STDLIB, sid)
    if not pm:
        raise ValueError("%s: subcomponent %r cannot be represented" % (cve, sub.get("@id")))
    name, ver = urllib.parse.unquote(pm.group(1)), urllib.parse.unquote(pm.group(2) or "")
    # a delimiter only percent-encoded (busybox%401.37.0, github.com%2Fjwt%2Fx) would name another package decoded
    if name.count("/") != pm.group(1).count("/") or any(c in name for c in "@?#") or any(c in ver for c in "/?#"):
        raise ValueError("%s: subcomponent %r hides a purl delimiter in a percent escape" % (cve, sub.get("@id")))
    if not stdlib:
        return name, ver
    if ver != _build_go_version():                       # the images ship one Go
        if (cve, pid, sid) not in _left_out:
            _left_out.add((cve, pid, sid))
            sys.stderr.write("vex-forms: left out %s: %s of %s is not the Go the build ships (go%s)\n"
                             % (cve, sid, pid, _build_go_version()))
        return None
    return name, "go%s" % ver                            # scanners write go1.27.2 for the stdlib's 1.27.2


def _scopes(statement, digests, meta=None):
    """[(digests, package)] a statement covers: each product that is an image of this repository, with each of its
    subcomponents as a package (name, version), or None for the whole image. `meta` maps each digest to
    (variant, platform|None); a product scoped by variant or arch needs it."""
    out = []
    for prod in statement.get("products") or []:
        found = _product_digests(prod, statement, digests, meta)
        if found is None:
            continue
        pid, ds = found
        subs = prod.get("subcomponents") or []
        if not subs:
            out.append((ds, None))
        for sub in subs:
            pkg = _subcomponent(sub, _cve(statement), pid)
            if pkg:
                out.append((ds, pkg))
    return out


def _whole_purl(sid):
    """The purl as one name of hex digits: the gate keeps only a name's last path segment, lowercased, so two purls
    share a key only when they are the same purl (a Go module path has no case in a purl, its version does)."""
    s = urllib.parse.unquote(sid).split("?", 1)[0].split("#", 1)[0]
    if s.startswith("pkg:golang/"):
        path, at, version = s.partition("@")
        s = path.lower() + at + version
    return "pkg:" + s.encode("utf-8", "surrogatepass").hex()


def _gate_subcomponent(c):
    """A subcomponent known only by identifiers.purl is the package that purl names; its id is its whole purl."""
    if not isinstance(c, dict):
        return c
    sid = c.get("@id")
    if sid is None and isinstance((c.get("identifiers") or {}).get("purl"), str):
        sid = c["identifiers"]["purl"]
    if not isinstance(sid, str):
        return c
    return dict(c, **{"@id": _whole_purl(sid)})


def _gate_statement(st):
    """The statement as the gate's superseded() compares it: every subcomponent under its whole purl."""
    if not isinstance(st, dict):
        return st
    products = []
    for p in st.get("products") or []:
        if isinstance(p, dict):
            p = dict(p, subcomponents=[_gate_subcomponent(c) for c in p.get("subcomponents") or []])
        products.append(p)
    return dict(st, products=products)


def _live(vex):
    """The statements without the products a later statement replaces (the gate's superseded()): a replaced one neither
    contradicts nor makes a rule. A later statement replaces an earlier one only for the same package: the whole purl
    must match, not only its last path segment."""
    statements = vex["statements"]
    dead = _gate.superseded([_gate_statement(st) for st in statements])
    live = []
    for si, st in enumerate(statements):
        prods = [p for pi, p in enumerate(st.get("products") or []) if (si, pi) not in dead]
        if prods:
            live.append(dict(st, products=prods))
    return dict(vex, statements=live)


def _check_conflicts(vex, digests, meta=None):
    """A suppressible and a non-suppressible statement of one CVE that cover the same image and package contradict
    each other: generation stops, so an affected product is never suppressed."""
    by = {}
    for st in vex["statements"]:
        for ds, pkg in _scopes(st, digests, meta):
            for d in ds:
                by.setdefault((_cve(st), d), []).append((_status(st) in SUPPRESSIBLE, pkg))

    def overlap(p, q):                                    # no version = every version of that package
        return p is None or q is None or (p[0] == q[0] and (not p[1] or not q[1] or p[1] == q[1]))
    for (cve, d), xs in by.items():
        for sup, pkg in xs:
            for sup2, pkg2 in xs:
                if sup and not sup2 and overlap(pkg, pkg2):
                    raise ValueError("%s: statements contradict each other for %s" % (cve, d))


POINTER = ". The full statement, with its scope, is in the CSAF file."


def inspector(vex, digests, meta, version):
    filters = []
    for st in vex["statements"]:
        if _status(st) not in SUPPRESSIBLE:
            continue
        cve = _cve(st)
        for ds, pkg in _scopes(st, digests, meta):
            if not ds or pkg is None:                    # Inspector cannot narrow a rule to an unnamed package
                continue
            crit = {"vulnerabilityId": [{"comparison": "EQUALS", "value": cve}],
                    "ecrImageHash": [{"comparison": "EQUALS", "value": d} for d in ds]}
            p = {"name": {"comparison": "EQUALS", "value": pkg[0]}}
            if pkg[1]:
                p["version"] = {"comparison": "EQUALS", "value": pkg[1]}
            crit["vulnerablePackages"] = [p]
            k = sum(1 for f in filters if f["filterCriteria"]["vulnerabilityId"][0]["value"] == cve)
            filters.append({
                "name": ("fosterstack-cache-%s-%s%s" % (version, cve, "" if k == 0 else "-%d" % (k + 1)))[:128],
                "action": "SUPPRESS",
                "description": ("FosterStack Cache %s VEX: %s is %s in %s" % (
                    version, cve, st["status"], " ".join(x for x in pkg if x)))[:512 - len(POINTER)] + POINTER,
                "reason": "FosterStack Cache published VEX statement",
                "filterCriteria": crit,
            })
    return {"filters": filters}


def _csaf_header(vex, version):
    date = vex.get("timestamp", "1970-01-01T00:00:00Z")
    number = str(vex.get("version", 1))
    return {
        "category": "csaf_vex", "csaf_version": "2.0",
        "title": "FosterStack Cache %s VEX" % version,
        "publisher": {"category": "vendor", "name": "FosterStack LLC", "namespace": "https://fosterstack.com"},
        "tracking": {"id": "fosterstack-cache-%s-vex" % version, "status": "final", "version": number,
                     "initial_release_date": date, "current_release_date": date,
                     "revision_history": [{"number": number, "date": date,
                                           "summary": "generated from %s" % vex.get("@id", "the OpenVEX file")}]},
    }


def _csaf_ids(st, digests, meta, pid, components, relationships):
    """The product ids a statement names: an image product for a whole-image statement, else a "package inside the
    image" relationship. Google's loader reads branch products only, so it never applies a package-scoped statement
    (the safe direction)."""
    out = []
    for ds, pkg in _scopes(st, digests, meta):
        for d in ds:
            if pkg is None:
                out.append(pid[d])
                continue
            cid = "component-%s@%s" % tuple(urllib.parse.quote(x, safe="") for x in pkg)
            components.setdefault(cid, {"name": " ".join(x for x in pkg if x), "product_id": cid})
            rid = "%s-in-%s" % (cid, pid[d])
            relationships.setdefault(rid, {"category": "default_component_of", "product_reference": cid,
                                           "relates_to_product_reference": pid[d],
                                           "full_product_name": {"name": "%s %s in %s" % (pkg + (pid[d],)),
                                                                 "product_id": rid}})
            out.append(rid)
    return list(dict.fromkeys(out))


def _csaf_vulnerability(st, these):
    v = {"cve": _cve(st), "product_status": {CSAF_STATUS[_status(st)]: these}}
    if st["status"] == "not_affected" and st.get("justification"):
        v["flags"] = [{"label": st["justification"], "product_ids": list(these)}]
    note = st.get("impact_statement") or st.get("action_statement")
    if note:                                           # Google's loader reads the title too
        v["notes"] = [{"category": "description", "title": "%s: %s" % (_cve(st), st["status"]), "text": note}]
    if st["status"] == "affected" and st.get("action_statement"):
        v["remediations"] = [{"category": "vendor_fix", "details": st["action_statement"], "product_ids": list(these)}]
    return v


def csaf(vex, found, digests, meta, version):
    """CSAF 2.0 VEX in the shape Google's loader reads (gcloud vex_util: product_tree.branches, one per image, named by
    the image path)."""
    branches, pid = [], {}
    for v, plat, d in found:
        pid[d] = "fosterstack-cache-%s-%s%s" % (version, v, "" if plat is None else "-" + plat.replace("/", "-"))
        branches.append({"category": "product_version", "name": REPO, "product": {
            "name": "%s@%s (%s%s)" % (REPO, d, v, "" if plat is None else ", " + plat), "product_id": pid[d],
            "product_identification_helper": {"purl": "pkg:oci/cache@%s?repository_url=%s" % (d, REPO)}}})
    components, relationships, vulns = {}, {}, []
    for st in vex["statements"]:
        these = _csaf_ids(st, digests, meta, pid, components, relationships)
        if these:                                      # else not about an image of this release
            vulns.append(_csaf_vulnerability(st, these))
    tree = {"branches": branches}
    if components:
        tree["full_product_names"] = list(components.values())
        tree["relationships"] = list(relationships.values())
    return {"document": _csaf_header(vex, version), "product_tree": tree, "vulnerabilities": vulns}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="vex-forms")
    ap.add_argument("--openvex", required=True)
    ap.add_argument("--images", required=True, metavar="DIGEST_FILE",
                    help='path of a JSON file: {"production": {"index": D, "children": {"linux/amd64": D, '
                         '"linux/arm64": D}}, "fips": {the same}}, D = sha256:<64 lower-case hex>; shape and key set '
                         "are checked here; that the digests are Build's verified ones is the release workflow's check")
    ap.add_argument("--version", required=True)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args(argv)
    base = os.path.join(a.out_dir, "fosterstack-cache-%s" % a.version)
    try:                                               # both forms are built in memory first: a refusal writes nothing
        images = read_images(a.images)
        with open(a.openvex, encoding="utf-8") as fh:
            vex = json.load(fh)
        found = _digests(images)
        digests = [d for _, _, d in found]
        meta = {d: (v, plat) for v, plat, d in found}
        vex = _live(vex)
        _check_conflicts(vex, digests, meta)
        forms = [(base + ".inspector-filters.json", json.dumps(inspector(vex, digests, meta, a.version), indent=1)),
                 (base + ".csaf.json", json.dumps(csaf(vex, found, digests, meta, a.version), indent=1))]
    except (OSError, ValueError) as e:
        print("vex-forms: refused, nothing written: %s" % e, file=sys.stderr)
        return 1
    for path, text in forms:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    for path, _ in forms:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
