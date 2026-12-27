#!/usr/bin/env python3
# Usage: inspector-gate.py <label> <grype.json> <cyclonedx.json> <openvex.json> <grype-exit-status>
#   the verdict of bin/grype-scan.sh on one target.
# Exit: grype's own status; 0 when every match has a VEX partner; 1 when a finding survives the VEX or something other
#   than the VEX hid one; 2 when the scan did not run or an output cannot be read.
import datetime
import json
import os
import re
import sys
import urllib.parse

# matches "pkg:golang/github.com/fosterstack/cache@v1"; refuses "pkg:golang/github.com/fosterstack/cachex"
OUR_PRODUCTS = re.compile(
    r"^pkg:(oci/cache\?repository_url=ghcr\.io/fosterstack/cache"
    r"|oci/cache-candidates\?repository_url=ghcr\.io/fosterstack/cache-candidates"
    r"|golang/github\.com/fosterstack/cache)(@|$|&|\?)")
SUPPRESSING = {"not_affected", "fixed"}
PARTNERS = SUPPRESSING | {"affected"}   # affected is a partner only while no fix is reported


def is_package_url(purl):
    """pkg:deb/debian/glibc@2.36 is one; "not-a-purl", "pkg:" and "pkg:/" are not: a type, a slash, then a name"""
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return False
    slash = purl.find("/", 4)
    return 4 < slash < len(purl) - 1


def name_version(purl_or_id):
    """pkg:<type>/<ns>/<name>@<ver>?q → (name, ver); '' when absent."""
    s = (purl_or_id or "").split("?", 1)[0].split("#", 1)[0]
    if s.startswith("pkg:"):
        s = s[4:].split("/", 1)[-1]
    name, _, ver = s.rpartition("@") if "@" in s else (s, "", "")
    return name.lower(), ver


def package_type(purl, name):
    """The purl type. With no purl: golang for the stdlib, else None (no type)."""
    if purl.startswith("pkg:"):
        return purl[4:].split("/", 1)[0]
    return "golang" if name == "stdlib" else None


def stdlib_version(typ, name, ver):
    """Scanners write go1.27.2 for the golang stdlib's 1.27.2: that one package loses the prefix."""
    if typ == "golang" and name == "stdlib" and ver.startswith("go") and ver[2:3].isdigit():
        return ver[2:]
    return ver


def types_cover(ftyp, styps):
    """Go names collide across ecosystems (a bare stdlib), other names do not: when either side is golang the types must
    be equal; generic, apk and deb stay interchangeable. No finding type: any."""
    return ftyp is None or any(t == ftyp or (t != "golang" and ftyp != "golang") for t in styps)


def is_module_path(name):
    """a Go module path: its first segment is a host name"""
    host, slash, _ = name.partition("/")
    return bool(slash) and "." in host


def same_pkg(a, b):
    """Names match exactly, or — when one side carries no namespace (busybox
    vs the busybox of another namespace) — by last path segment. Versions must be equal, except that a
    subcomponent (b) naming no version stands for every version of the package."""
    (an, av), (bn, bv) = a, b
    if bv and av != bv:                 # as the generated Inspector rule reads it
        return False
    if an == bn:
        return True
    if is_module_path(an) or is_module_path(bn):
        return False
    if "/" in an and "/" in bn:
        return False
    return an.rsplit("/", 1)[-1] == bn.rsplit("/", 1)[-1]


VARIANTS = ("production", "fips")
ARCHES = ("amd64", "arm64")
# the tags CI scans every image under: cand-<variant>-<arch>, nothing before or after
IMAGES = {f"cand-{v}-{a}": {"variant": v, "arch": a} for v in VARIANTS for a in ARCHES}


def image_identity(label):
    return IMAGES.get(label, {})


def scope_of(product_id):
    """{'variant': .., 'arch': ..} the product names (only those present), read in the rescan statement's grammar: the
    query is split raw on '&' (no percent-decoding), every part is key=value with a non-blank value, the keys are only
    repository_url, variant and arch, in lower case, each once, variant is production or fips and arch is amd64 or
    arm64. Anything else is None: that product covers nothing (the finding blocks), the rest of the document is
    unaffected. The Go product is unversioned with no qualifier; a trailing newline, which OUR_PRODUCTS's $ lets
    through, is refused here, so the gate only ever blocks more. Only the published repository is the gate's own: it
    scans ghcr.io/fosterstack/cache images, so a statement naming only the candidates repository covers none of them
    (bin/rescan-statement.py::_vex_match and bin/panel.py::_covers agree; REQ-REL-004-AC1)."""
    base, q, query = product_id.partition("?")
    if base.startswith("pkg:golang/"):
        return {} if product_id == "pkg:golang/github.com/fosterstack/cache" else None
    repo = {"pkg:oci/cache": "ghcr.io/fosterstack/cache"}.get(base)
    if repo is None or not q:
        return None
    allowed = {"repository_url": (repo,), "variant": VARIANTS, "arch": ARCHES}
    scope = {}
    for part in query.split("&"):
        key, _, value = part.partition("=")
        if key in scope or value not in allowed.get(key, ()):
            return None
        scope[key] = value
    return scope if scope.pop("repository_url", None) else None


def in_scope(scope, image):
    return scope is not None and all(image.get(k) == v for k, v in scope.items())


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _stamp(value):
    """A statement's timestamp as an aware datetime, or None when it is missing or unreadable (ISO 8601; a trailing Z is
    UTC; no offset is read as UTC)."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        d = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)


def product_id(product):
    """an @id that is present (even "") is the id, as the rescan reads it; only a missing or null one falls back"""
    pid = product.get("@id")
    return pid if pid is not None else (product.get("identifiers") or {}).get("purl") or ""


def _product_key(pid):
    """What the readers match a product on, not how it is spelled: the scope (variant, architecture; the query's order
    decides nothing) of this gate's own image or of the exact Go product; any other string (a product the readers drop
    or refuse) is compared as written."""
    sc = scope_of(pid) if isinstance(pid, str) else None
    if sc is None:
        return ("raw", pid)
    if pid.startswith("pkg:golang/"):
        return ("fosterstack-module",)
    return ("oci", sc.get("variant"), sc.get("arch"))


def _package_key(sid):
    """A subcomponent as the matchers see it, widened on purpose: percent-decoded and case-folded, the purl type
    ignored, a Go module path in full and any other name without its namespace, with its version. Treating two spellings
    as one package only ever retracts MORE (a fail-closed direction)."""
    name, ver = name_version(urllib.parse.unquote(str(sid)))
    if not is_module_path(name):
        name = name.rsplit("/", 1)[-1]
    return (name, stdlib_version("golang", name, ver))


def _vulnerability_ids(statement):
    v = (statement.get("vulnerability") or {}) if isinstance(statement, dict) else {}
    return [x for x in [v.get("name"), *(v.get("aliases") or [])] if isinstance(x, str) and x]


def _alias_classes(statements):
    """one id per statement (None when it names none), standing for its whole alias class: a statement that names a CVE
    and a GHSA id links them for the whole document"""
    parent = {}

    def root(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    named = [_vulnerability_ids(st) for st in statements]
    for ids in named:
        for other in ids[1:]:
            parent[root(other)] = root(ids[0])
    return [root(ids[0]) if ids else None for ids in named]


def _by_target(statements):
    """{(alias class, product, subcomponents): [(statement index, product index, timestamp)]}"""
    groups = {}
    for i, (st, vulnerability) in enumerate(zip(statements, _alias_classes(statements))):
        if vulnerability is None:
            continue
        for pi, p in enumerate(st.get("products") or []):
            if not isinstance(p, dict):
                continue
            subs = frozenset(_package_key(s.get("@id")) for s in p.get("subcomponents") or [] if isinstance(s, dict))
            key = (vulnerability, _product_key(product_id(p)), subs)
            groups.setdefault(key, []).append((i, pi, _stamp(st.get("timestamp"))))
    return groups


def superseded(statements):
    """{(statement index, product index)} that a LATER statement for the same vulnerability, product and subcomponent
    set replaces: the latest statement of such a pair is the current one, whatever its status, so a later `affected`
    retracts an earlier `not_affected`. 'Later' is one total order per pair: by timestamp when EVERY statement of the
    pair carries a readable one (equal times: document order), else by document order for the whole pair."""
    dead = set()
    for entries in _by_target(statements).values():
        latest = entries[-1]
        if all(stamp is not None for _, _, stamp in entries):
            latest = max(entries, key=lambda e: (e[2], e[0], e[1]))
        winner = latest[0]
        dead.update((i, pi) for i, pi, _ in entries if i != winner)
    return dead


def vex_index(doc):
    """vulnerability id → list of (subcomponent (name, ver) set, product scope); an empty set means the statement covers
    every package of our product. `affected` statements are kept apart, under ("affected", id)."""
    idx = {}
    dead = superseded(doc.get("statements") or [])
    for si, st in enumerate(doc.get("statements") or []):
        if not isinstance(st, dict) or st.get("status") not in PARTNERS:
            continue
        v = st.get("vulnerability") or {}
        ids = {v.get("name")} | set(v.get("aliases") or [])
        for pi, p in enumerate(st.get("products") or []):
            if (si, pi) in dead:
                continue
            pid = product_id(p)
            if not isinstance(pid, str) or not OUR_PRODUCTS.match(pid):
                continue
            scope = scope_of(pid)
            if scope is None:   # left out of the index, not only out of scope: covered(.., image=None) trusts the index
                continue
            subs = {}   # (name, version) -> the purl types it was written with
            for s in p.get("subcomponents") or []:
                name, ver = name_version(s.get("@id"))
                typ = package_type(s.get("@id") or "", name)
                subs.setdefault((name, stdlib_version(typ, name, ver)), set()).add(typ)
            for i in ids:
                if i:
                    idx.setdefault(i if st["status"] != "affected" else ("affected", i), []).append((subs, scope))
    return idx


def covered(idx, vid, pkg, image=None, typ=None, fixed=None):
    """image = the scanned image's identity (image_identity(label)); None means the caller has already filtered the
    statements to this image (the panel's tally does, per image), so the scope is not applied a second time.
    typ = the finding's purl type: when it or a subcomponent's is golang, a subcomponent of another type never covers
    it. None: the finding has no type.
    fixed = the fixed version the scanner reports, if any: an `affected` statement does not cover a finding that has a
    fix."""
    if typ is not None:
        pkg = (pkg[0], stdlib_version(typ, *pkg))
    for subs, scope in idx.get(vid, []) + ([] if fixed else idx.get(("affected", vid), [])):
        if image is not None and not in_scope(scope, image):
            continue
        if not subs or any(types_cover(typ, subs[s]) and same_pkg(pkg, s) for s in subs):
            return True
    return False


def all_partnered(matches, label, vex_path):
    """True when there is a match and each has a VEX partner: grype's own --vex leaves the `affected` ones in"""
    try:
        idx = vex_index(load(vex_path))
        image = image_identity(label)
        for m in matches:
            vuln, art = m.get("vulnerability") or {}, m.get("artifact") or {}
            ids = [vuln.get("id")] + [r.get("id") for r in m.get("relatedVulnerabilities") or []]
            pkg = ((art.get("name") or "?").lower(), art.get("version") or "")
            typ = package_type(art.get("purl") or "", pkg[0])
            fixed = (vuln.get("fix") or {}).get("versions")
            if not any(covered(idx, i, pkg, image, typ, fixed) for i in ids if i):
                return False
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False
    return bool(matches)


def inventory(cyclonedx_path):
    """(packages, findings; None when unreadable). Packages are the components that carry a package URL: grype also
    lists every file it catalogued as a component, and a file-only inventory is not a scan that ran (row 53)"""
    try:
        doc = load(cyclonedx_path)
        packages = sum(is_package_url(c.get("purl")) for c in doc.get("components") or [])
    except (OSError, ValueError, TypeError, AttributeError):
        return 0, None
    findings = doc.get("vulnerabilities")
    if findings is None:
        return packages, 0
    return packages, len(findings) if isinstance(findings, list) else None


def hidden_without_vex(ignored):
    """the ignoredMatches entries that something other than a VEX rule hid. Known limit: grype's own distro exclusions
    (for example of some Debian findings) drop matches before results are built, so they are not listed and cannot be
    seen here; the images are assembled from Wolfi packages, where this has no known effect."""
    hidden = []
    for m in ignored:
        if not isinstance(m, dict):
            hidden.append("a malformed entry")
            continue
        rules = m.get("appliedIgnoreRules")
        from_vex = isinstance(rules, list) and rules and all(
            isinstance(r, dict) and r.get("namespace") == "vex" and r.get("vex-status") in ("not_affected", "fixed")
            for r in rules)
        if not from_vex:
            vuln, art = m.get("vulnerability") or {}, m.get("artifact") or {}
            hidden.append(f"{vuln.get('id') or '?'} {art.get('name') or '?'}@{art.get('version') or '?'}")
    return hidden


def verdict(label, grype_path, cyclonedx_path, vex_path, status):
    def refuse(code, why):
        print(f"::error::grype {label}: {why}", file=sys.stderr)
        return code

    unreadable = "nothing is judged behind a result that cannot be read"
    try:
        report = load(grype_path)
    except (OSError, ValueError):
        report = None
    if not isinstance(report, dict):
        return refuse(2, f"its JSON output is not one complete JSON document; {unreadable}")
    matches = report.get("matches")
    partnered = status in (0, 2) and isinstance(matches, list) and all_partnered(matches, label, vex_path)
    if partnered:
        status = 0
    # a tar's image ID is its config digest: the image scanned is then the one we ship, not another tar in its place
    expected = os.environ.get("EXPECT_IMAGE_ID")
    if expected:
        try:
            image_id = report["source"]["target"]["imageID"]
        except (KeyError, TypeError):
            image_id = None
        if image_id != expected:
            return refuse(2, f"image ID '{image_id or 'none'}', expected '{expected}': not the image we ship")
    packages, findings = inventory(cyclonedx_path)
    shown = "?" if findings is None else findings
    print(f"grype {label}: {packages} packages, {shown} finding(s)", flush=True)
    if not packages:
        print(f"::error::grype inventoried 0 packages in {label} — did not run (row 53), not a clean pass",
              file=sys.stderr)
        return 2
    if status:
        return status
    # --fail-on negligible does not fire on UNKNOWN severity, so what survived --vex is judged here
    if findings is None:
        return refuse(2, f"the findings in its CycloneDX output cannot be read; {unreadable}")
    if not isinstance(matches, list):
        return refuse(2, f"its JSON output has no readable matches list; {unreadable}")
    if not partnered and (findings or matches):
        return refuse(1, f"{findings} finding(s) in the CycloneDX output and {len(matches)} in the matches list, "
                         "of any severity, UNKNOWN included, that the VEX document does not except")
    ignored = report.get("ignoredMatches")
    try:
        if ignored is not None and not isinstance(ignored, list):
            raise TypeError
        hidden = hidden_without_vex(ignored or [])
    except (TypeError, AttributeError):
        return refuse(2, f"its JSON output has no readable ignoredMatches list; {unreadable}")
    if hidden:
        return refuse(1, "finding(s) hidden by something other than the published VEX document (not a VEX rule): "
                         + ", ".join(hidden))
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 6:
        print("usage: inspector-gate.py <label> <grype.json> <cyclonedx.json> <openvex.json> <grype-exit-status>",
              file=sys.stderr)
        sys.exit(2)
    sys.exit(verdict(*sys.argv[1:5], int(sys.argv[5])))
