#!/usr/bin/env python3
import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import urllib.parse

# The VEX matcher is the PR gate's (bin/inspector-gate.py): one definition of "this statement covers this finding".
_spec = importlib.util.spec_from_file_location(
    "inspector_gate", os.path.join(os.path.dirname(os.path.abspath(__file__)), "inspector-gate.py"))
_gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gate)

# Each scanner's exit-code contract. `clean` = completed, no findings;
# `finding` = completed WITH findings (the configured finding exit code).
# ANY other nonzero exit is an operational failure, independent of whether
# the tool also managed to emit parseable JSON.
#
#   grype --fail-on negligible : 0 clean, 2 findings, 1 (and other
#     nonzero) = operational error. Grype returns 2 for a
#     vulnerability-match failure and 1 for a runtime error - the
#     opposite of the misleading --help text; confirmed against
#     cmd/grype/cli/cli.go, verified unchanged at the pinned v0.118.0.
CONTRACTS = {
    "grype": {"clean": {0}, "finding": {2}},
    # osv-scanner scan image/source : 0 clean, 1 findings, 127/128 (and any
    #   other nonzero) = operational failure (no packages / general error).
    #   https://google.github.io/osv-scanner/output/#return-codes
    "osv-scanner": {"clean": {0}, "finding": {1}},
}


# The published OpenVEX file is the only exception. A scanner that reads it
# itself (Grype --vex) has already applied it; every other scanner of .github/policy/scanners.json has its findings
# filtered HERE, against the same document. A scanner in neither list cannot be classified, so it cannot bypass the
# VEX by omission: `classify` (and the test over scanners.json) fail for it.
FAMILY_PREFIX = "auditor: "   # the subject prefix of the issue the daily panel opens
NATIVE_VEX = ("grype",)
PIPELINE_FILTERED = ("osv-scanner",)


def vex_class(scanner):
    if scanner in NATIVE_VEX:
        return "native"
    if scanner in PIPELINE_FILTERED:
        return "filtered"
    return None


def cmd_classify(args):
    c = vex_class(args.scanner)
    if c is None:
        err("scanner %r is neither marked as reading the VEX natively (NATIVE_VEX) nor covered by the pipeline filter "
            "(PIPELINE_FILTERED); a scanner must not bypass the VEX by omission" % args.scanner)
        return 2
    print(c)
    return 0


def cmd_find_issue(args):
    """The number of the open issue (a pull request is not one) of this repository that carries the label and has
    exactly this title or the same title with the prefix in front, or nothing. EVERY page is read (`gh api --paginate`,
    100 per page): a single default page of 30 would miss a tracking issue on a later page and open a duplicate every
    day. Any failure to read the list is an error (exit 1), never "no issue"."""
    import subprocess
    repo = args.repo or os.environ.get("GITHUB_REPOSITORY", "")
    if not repo:
        err("find-issue: no repository (--repo or GITHUB_REPOSITORY)")
        return 2
    url = "repos/%s/issues?state=open&labels=%s&per_page=100" % (repo, urllib.parse.quote(args.label))
    r = subprocess.run(["gh", "api", "--paginate", "--slurp", url], capture_output=True, text=True)
    if r.returncode != 0:
        err("find-issue: could not list the open issues (gh api failed: %s); refusing to guess that none exists"
            % r.stderr.strip()[:200])
        return 1
    try:
        pages = json.loads(r.stdout)
    except ValueError:
        err("find-issue: the issue list could not be read (not JSON); refusing to guess that none exists")
        return 1
    if not isinstance(pages, list) or not all(isinstance(page, list) for page in pages):
        err("find-issue: the issue list is not an array of issues; refusing to guess that none exists")
        return 1
    if not pages:
        err("find-issue: gh returned no page at all (an empty reply is not '[]'); refusing to guess that none exists")
        return 1
    titles = (args.title, FAMILY_PREFIX + args.title)
    found = next((it for page in pages for it in page
                  if isinstance(it, dict) and "pull_request" not in it and it.get("title") in titles), None)
    if found is not None:
        found = found.get("number")
        if not isinstance(found, int) or isinstance(found, bool):
            err("find-issue: the matching issue has no integer number; refusing to guess")
            return 1
    if found is not None:
        print(found)
    return 0


OUR_OCI_REPOS = ("ghcr.io/fosterstack/cache", "ghcr.io/fosterstack/cache-candidates")
VEX_VARIANTS = ("production", "fips")   # v0.3.0 ships no :debug image (rc-5a H)
VEX_ARCHS = ("amd64", "arm64")
_PURL_TYPE = re.compile(r"[a-z][a-z0-9.+-]*")
_OCI_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


def _sub_purl(sid):
    """(type, name, version) of a subcomponent package URL pkg:<type>/[<namespace>/...]<name>[@<version>]. Qualifiers
    ('?', even empty) and a subpath ('#') are not supported: a checksum- or subpath-scoped exception cannot be checked
    against a finding, so it makes the VEX unreadable. The type must be lower-case [a-z][a-z0-9.+-]*, every path segment
    non-blank (and free of an encoded '/'), and a version given with '@' non-empty; anything else is ValueError (the VEX
    is unreadable). The name keeps its namespace and its case (percent-decoded: pkg:npm/%40scope/pkg is @scope/pkg); the
    type is compared with the finding's (_vex_match)."""
    if not isinstance(sid, str) or not sid.startswith("pkg:"):
        raise ValueError("a subcomponent that is not a package URL (%r)" % (sid,))
    if "?" in sid or "#" in sid:
        raise ValueError("a subcomponent package URL with qualifiers or a subpath, which cannot be matched against "
                         "a finding (%r)" % sid)
    typ, slash, path = sid[4:].partition("/")
    if not slash or not _PURL_TYPE.fullmatch(typ):
        raise ValueError("a subcomponent package URL without a lower-case type (%r)" % sid)
    head, _, last = path.rpartition("/")
    last, at, ver = last.partition("@")
    segs = [urllib.parse.unquote(x) for x in (head.split("/") if head else []) + [last]]
    if any(not x.strip() or "/" in x for x in segs) or (at and not ver):
        raise ValueError("a subcomponent package URL without a usable package name or version (%r)" % sid)
    return typ, "/".join(segs), urllib.parse.unquote(ver)


def _same_package(name, version, sub_name, sub_version):
    """namespace-preserving: the finding's full package name (namespace included) equals the subcomponent's,
    case-sensitively, and the versions are equal. A subcomponent that names NO version stands for every version of that
    package (the same reading as the generated Inspector rule).
    busybox is not alpine/busybox or evil/busybox, and @scope/pkg is not pkg."""
    return name == sub_name and (not sub_version or version == sub_version)


def _parse_product(pid):
    """None when the product is not ours; ValueError when it LOOKS like ours but is not in the exact form we accept (a
    blank, duplicate, upper-case or unknown qualifier, a version or digest on an OCI product, a repository other than
    the one named by the product, an unknown variant or architecture): a form that could parse as unscoped or as another
    product makes the whole document unreadable. Otherwise ("go",), ("go-versioned",) or ("oci", repository,
    variant|None, arch|None)."""
    if not isinstance(pid, str):
        raise ValueError("a product identifier that is not a string")
    go = "pkg:golang/github.com/fosterstack/cache"
    if pid.startswith(go) and pid[len(go):len(go) + 1] in ("/", "#", "&", "\n"):
        raise ValueError("the Go product %r has a suffix (another module's name or a part these readers cannot "
                         "place): the exact product only" % pid)
    if not _gate.OUR_PRODUCTS.match(pid):
        return None
    base, _, query = pid.partition("?")
    if base.startswith("pkg:golang/"):
        if "?" in pid:
            raise ValueError("a qualifier on the Go product %r" % pid)
        if "@" in base:
            return ("go-versioned",)   # a pinned module cannot be tied to the scanned release: it never applies
        return ("go",)
    names = {"pkg:oci/cache": OUR_OCI_REPOS[0], "pkg:oci/cache-candidates": OUR_OCI_REPOS[1]}
    if base not in names:
        raise ValueError("the OCI product %r has a version or digest, or an unknown name" % pid)
    q = {}
    for part in query.split("&"):
        k, eq, v = part.partition("=")
        if not eq or not k or not v or k not in ("repository_url", "variant", "arch") or k in q:
            raise ValueError("the product %r has a blank, duplicate, upper-case or unknown qualifier" % pid)
        q[k] = v
    if q.get("repository_url") != names[base]:
        raise ValueError("the product %r names another repository than its own" % pid)
    if q.get("variant") not in (None,) + VEX_VARIANTS or q.get("arch") not in (None,) + VEX_ARCHS:
        raise ValueError("the product %r names an unknown variant or architecture" % pid)
    return ("oci", q["repository_url"], q.get("variant"), q.get("arch"))


def _vex_validate(doc):
    """every nested shape the matcher reads, checked up front: anything else is ValueError (the VEX is unreadable), so a
    malformed statement can never be read as 'no restriction'. Returns nothing."""
    if not isinstance(doc, dict) or not isinstance(doc.get("statements"), list):
        raise ValueError("not an OpenVEX document (an object with a list of statements)")
    for st in doc["statements"]:
        if not isinstance(st, dict) or not isinstance(st.get("status"), str):
            raise ValueError("a statement that is not an object with a string status")
        v = st.get("vulnerability")
        if not isinstance(v, dict) or not isinstance(v.get("name"), str) or not v["name"]:
            raise ValueError("a statement without a vulnerability name")
        al = v.get("aliases", [])
        if not isinstance(al, list) or not all(isinstance(a, str) for a in al):
            raise ValueError("vulnerability aliases that are not a list of strings")
        prods = st.get("products")
        if not isinstance(prods, list):
            raise ValueError("statement products that are not a list")
        for p in prods:
            if not isinstance(p, dict):
                raise ValueError("a product that is not an object")
            idf = p.get("identifiers", {})
            if not isinstance(idf, dict) or ("purl" in idf and not isinstance(idf["purl"], str)):
                raise ValueError("product identifiers that are not an object with a string purl")
            if p.get("@id") is not None and "purl" in idf and p["@id"] != idf["purl"]:
                raise ValueError("a product whose @id and identifiers.purl differ")
            pid = p.get("@id") if p.get("@id") is not None else idf.get("purl")
            _parse_product(pid)
            subs = p.get("subcomponents", [])
            if (not isinstance(subs, list)
                    or not all(isinstance(x, dict) and isinstance(x.get("@id"), str) for x in subs)):
                raise ValueError("subcomponents that are not a list of objects with a string @id")
            for x in subs:
                _sub_purl(x["@id"])


def _vex_load(path):
    """the published OpenVEX document, or ValueError/OSError: unreadable, not JSON, or any shape the matcher reads is
    wrong"""
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    _vex_validate(doc)
    return doc


def _image_repo(image_ref):
    """ghcr.io/fosterstack/cache from ghcr.io/fosterstack/cache@sha256:<64 hex> (or :tag); None when it is not one of
    our two repositories or the digest is not a sha256"""
    r, at, dig = str(image_ref or "").partition("@")
    if at and not re.fullmatch(r"sha256:[0-9a-f]{64}", dig):
        return None
    head, sep, tail = r.rpartition(":")
    if sep and "/" not in tail:
        if not _OCI_TAG.fullmatch(tail):
            return None   # an empty or malformed tag identifies no image
        r = head
    return r if r in OUR_OCI_REPOS else None


def _vex_match(doc, finding, variant, image_repo):
    """(index, evidence) of the first statement that removes this finding, or None: status not_affected or fixed (or
    affected while the finding has no fix), the vulnerability name or an alias equal to one of the finding's ids, a
    product that is EXACTLY this image's repository (cache or cache-candidates, never the other) scoped to nothing or to
    this variant and platform, or the repository-wide Go product (only when the image is one of our two repositories),
    and (when the product names subcomponents) the finding's package name@version among them, namespace and case
    preserved (_same_package). The document was validated first."""
    ids = {i for i in (finding.get("ids") or [finding.get("id")]) if i}
    pkg = (finding.get("package") or "", finding.get("version") or "")
    ftype = finding.get("type")   # the finding's purl type; None when the scanner gave none
    fver = _gate.stdlib_version(ftype, pkg[0], pkg[1])
    arch = (finding.get("platform") or "").rpartition("/")[2]
    if not isinstance(finding.get("package") or "", str):
        raise ValueError("a package name that is not a string")
    dead = _gate.superseded(doc["statements"])
    for si, st in enumerate(doc["statements"]):
        if st["status"] not in _gate.PARTNERS or (st["status"] == "affected" and finding.get("fixed_in")):
            continue
        v = st["vulnerability"]
        if not ({v["name"]} | set(v.get("aliases", []))) & ids:
            continue
        for pi, p in enumerate(st["products"]):
            if (si, pi) in dead:   # a later statement of the same vulnerability and packages replaces this one
                continue
            idf = p.get("identifiers", {})
            pp = _parse_product(p.get("@id") if p.get("@id") is not None else idf.get("purl"))
            if pp is None or pp[0] == "go-versioned":
                continue
            if pp[0] == "go" and image_repo is None:
                continue   # the repository-wide Go product covers our two image repositories, never a foreign image
            if pp[0] == "oci" and not (image_repo is not None and pp[1] == image_repo
                                       and pp[2] in (None, variant) and pp[3] in (None, arch)):
                continue
            subs = []
            for x in p.get("subcomponents", []):
                typ, name, ver = _sub_purl(x["@id"])
                subs.append((typ, name, _gate.stdlib_version(typ, name, ver)))
            if subs and not pkg[0]:
                continue   # a finding with no package identity never matches a statement that names packages
            covering = (_gate.types_cover(ftype, (t,)) and _same_package(pkg[0], fver, n, sv) for t, n, sv in subs)
            if not subs or any(covering):
                return si, {"document": doc.get("@id"), "version": doc.get("version"), "statement": v["name"],
                            "status": st["status"], "product": p.get("@id")}
    return None


def err(msg):
    """Emit a GitHub-annotated error to stderr."""
    sys.stderr.write("::error::" + msg + "\n")


# --------------------------------------------------------------------------
# B04d — per-child finding normalization (OS + application).
# --------------------------------------------------------------------------

def _shape_ok(scanner, report):
    if not isinstance(report, dict):
        return False
    if scanner == "grype":
        return isinstance(report.get("matches"), list) \
            and report.get("descriptor") is not None
    if scanner == "osv-scanner":
        return isinstance(report.get("results"), list)
    return False


def _normalize(scanner, report, platform, bad=None):
    """Normalize a single child's report into a flat finding list, keeping the platform and project context on each
    one."""
    out = []
    if scanner == "grype":
        for m in report.get("matches") or []:
            vuln = m.get("vulnerability") or {}
            out.append({
                "id": vuln.get("id"),
                "severity": (vuln.get("severity") or "").lower(),
                "package": (m.get("artifact") or {}).get("name"),
                "fixed_in": (vuln.get("fix") or {}).get("versions") or None,
                "platform": platform,
                "target": None,
            })
    elif scanner == "osv-scanner":
        # OSV.dev JSON: results[] -> source.path, packages[] ->
        # {package:{name,...}, vulnerabilities:[{id, aliases, ...}]}.
        for res in report.get("results") or []:
            if not isinstance(res, dict):
                _bad(bad)
                continue
            src = (res.get("source") or {}).get("path") if isinstance(res.get("source") or {}, dict) else None
            for pkg in res.get("packages") or []:
                if not isinstance(pkg, dict):
                    _bad(bad)
                    continue
                for v in pkg.get("vulnerabilities") or []:
                    _guard(out, bad, lambda: _osv_finding(v, pkg, src, platform))
    return out


def _bad(bad):
    if bad is not None:
        bad.append(1)


def _guard(out, bad, make):
    """one scanner entry: a malformed one is counted (the run becomes an operational error) and skipped; the valid ones
    around it still count"""
    try:
        f = make()
        if not isinstance(f.get("id"), str) and f.get("id") is not None:
            raise ValueError("an identifier that is not a string")
        if not all(isinstance(x, str) for x in f.get("ids", [])):
            raise ValueError("identifiers that are not strings")
        if not isinstance(f.get("package"), (str, type(None))) or not isinstance(f.get("version"), (str, type(None))):
            raise ValueError("a package name or version that is not a string")
        out.append(f)
    except (TypeError, AttributeError, KeyError, ValueError):
        _bad(bad)


def _osv_finding(v, pkg, src, platform):
    vid, aliases = v.get("id"), v.get("aliases") or []
    if not isinstance(vid, str) or not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
        raise ValueError("a vulnerability whose id is not a string or whose aliases are not a list of strings")
    pk = pkg.get("package") or {}
    if not isinstance(pk, dict):
        raise ValueError("a package entry that is not an object")
    cve = next((a for a in aliases if a.startswith("CVE-")), None)
    return {
        "id": cve or vid,
        "ids": [vid] + list(aliases),
        "severity": _osv_severity(v),
        "package": pk.get("name"),
        "version": pk.get("version"),
        "type": _osv_type(pk.get("ecosystem"), pk.get("name")),
        "fixed_in": _fixed_versions(v, pk),
        "platform": platform,
        "target": src,
    }


def _fixed_versions(v, package):
    """The versions the advisory gives as fixes of this package (not commit hashes); None when it gives none."""
    def key(named):
        return named.get("name"), str(named.get("ecosystem")).split(":")[0]
    fixed = [event["fixed"]
             for affected in v.get("affected") or [] if key(affected.get("package") or {}) == key(package)
             for span in affected.get("ranges") or [] if span.get("type") != "GIT"
             for event in span.get("events") or [] if "fixed" in event]
    return fixed or None


def _osv_type(ecosystem, name):
    """the purl type of an OSV ecosystem name: Go is golang, PyPI is pypi"""
    if not isinstance(ecosystem, str):
        return "golang" if name == "stdlib" else None
    return "golang" if ecosystem == "Go" else ecosystem.lower()


def _osv_severity(v):
    """OSV records severity inconsistently; prefer a database_specific label,
    else unknown (a CVSS vector alone gives no label)."""
    ds = v.get("database_specific") or {}
    if isinstance(ds, dict) and isinstance(ds.get("severity"), str) and ds.get("severity").strip():
        return ds["severity"].lower()
    return "unknown"


def _merge_raw(scanner, valid_reports):
    """Merge the valid per-child reports into one scanner-shaped aggregate
    for the retained raw-report evidence: the evidence holds what was read, never {}."""
    key = "matches" if scanner == "grype" else "results"
    merged = []
    for r in valid_reports:
        merged.extend(r.get(key) or [])
    return {key: merged}


# --------------------------------------------------------------------------
# B04d + B04e — statement assembly and classification.
# --------------------------------------------------------------------------

# the scanners whose workflow step records each child's package count (the ones scanners.json lists)
COUNTED = ("grype", "osv-scanner")


def _read_children(path):
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _read_report(path):
    if not path or not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    try:
        with open(path) as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError):
        return None


def _harvest(scanner, children):
    """(findings, the reports read, the platforms scanned, whether the rescan is incomplete) of the children's scans."""
    contract = CONTRACTS[scanner]
    findings, reports, platforms, incomplete = [], [], [], False
    for child in children:
        platform = child.get("platform")
        code = child.get("exit")   # no exit code (absent or null) is not a clean exit: it never completed
        if platform:
            platforms.append(platform)
        report = _read_report(child.get("report"))
        completed = (isinstance(code, int) and not isinstance(code, bool)
                     and (code in contract["clean"] or code in contract["finding"]))
        # no findings are taken from a scan the scanner says it could not finish (B04e)
        if not completed or report is None or not _shape_ok(scanner, report):
            incomplete = True
            continue
        reports.append(report)
        count = child.get("packages")
        if scanner in COUNTED and (isinstance(count, bool) or not isinstance(count, int) or count <= 0):
            # a scanner that inventoried no package looked at nothing: `no findings` would prove nothing
            err("the %s report of %s completed but the scan inventoried no package (packages=%r); "
                "the rescan is incomplete, never clean" % (scanner, platform, count))
            incomplete = True
        bad = []
        got = _normalize(scanner, report, platform, bad)
        if bad:
            err("%d malformed entries in the %s report of %s; the rescan is incomplete (the valid findings still count)"
                % (len(bad), scanner, platform))
            incomplete = True
        if code in contract["finding"] and not got:
            incomplete = True
        findings.extend(got)
    return findings, reports, platforms, incomplete


def _apply_vex(args, findings):
    """(findings kept, findings suppressed, indexes of the statements that suppressed, why the VEX failed or None)."""
    try:
        if not args.vex:
            raise ValueError("no VEX document was given (--vex)")
        doc = _vex_load(args.vex)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RecursionError) as e:
        error = "the VEX document cannot be used (%s); the rescan is incomplete" % e
        err(error)
        return findings, [], set(), error
    kept, suppressed, used, error = [], [], set(), None
    for f in findings:
        try:
            match = _vex_match(doc, f, args.variant, _image_repo(args.image_ref))
        except (TypeError, AttributeError, KeyError, ValueError, RecursionError) as e:
            error = "a finding could not be matched against the VEX (%s); the rescan is incomplete" % e
            err(error)
            match = None
        if match:
            index, evidence = match
            used.add(index)
            suppressed.append(dict(f, vex=evidence))
        else:
            kept.append(f)
    return kept, suppressed, used, error


def _verdict(scanner, children, incomplete, findings, suppressed):
    """An incomplete run is "error" also when it found a real CVE, which is still reported (B04e)."""
    if incomplete:
        return "error"
    if findings:
        return "findings"
    clean = CONTRACTS[scanner]["clean"]
    if suppressed or (children and all(c.get("exit") in clean for c in children)):
        return "clean"
    return "error"


def _vex_evidence(args, filtered, error, used):
    if args.vex and os.path.exists(args.vex) and error is None:
        with open(args.vex, "rb") as fh:
            data = fh.read()
        statements = json.loads(data).get("statements", [])
        return {
            "document": args.vex,
            "sha256": hashlib.sha256(data).hexdigest(),
            "applicable_statements": [statements[i] for i in sorted(used)],
            "document_statement_count": len(statements),
            "filtered_by_pipeline": filtered,
        }
    if filtered:
        return {"document": args.vex or None, "error": error, "filtered_by_pipeline": True}
    return None


def _scanner_meta(path):
    if not path or not os.path.exists(path):
        return {}
    with open(path) as fh:
        return dict(line.rstrip("\n").split("=", 1) for line in fh if "=" in line)


def _scope_limitation(path):
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path) as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError):
        return None


def cmd_statement(args):
    scanner = args.scanner
    if scanner not in CONTRACTS:
        err("unknown scanner %r" % scanner)
        return 2
    children = _read_children(args.children)
    short = len(children) != args.expect_children
    if short:
        # a child's record is written after its scan: a scan that died first leaves the manifest short
        err("the manifest holds %d child record(s) but %d child(ren) were enumerated; the rescan is incomplete, "
            "never clean" % (len(children), args.expect_children))
    findings, reports, platforms, incomplete = _harvest(scanner, children)
    incomplete = incomplete or short or not children

    # an unreadable VEX is an error, never "no suppression": the findings stay counted and the run is red
    filtered = vex_class(scanner) == "filtered"
    suppressed, used, vex_error = [], set(), None
    if filtered:
        findings, suppressed, used, vex_error = _apply_vex(args, findings)
    outcome = _verdict(scanner, children, incomplete or vex_error is not None, findings, suppressed)

    with open(args.raw_out, "w") as fh:
        json.dump(_merge_raw(scanner, reports), fh)
    with open(args.raw_out, "rb") as fh:
        raw_sha256 = hashlib.sha256(fh.read()).hexdigest()
    meta = _scanner_meta(args.meta)
    statement = {
        "schema": "https://fosterstack.com/rescan-statement/v1",
        "scanned_at": args.scanned_at,
        "release": args.release,
        "variant": args.variant,
        "digest": args.digest,
        "image_ref": args.image_ref,
        "scanner": scanner,
        "scanner_version": meta.get("version", "unknown"),
        "scanner_database": meta.get("db", "unknown"),
        "scanned_platforms": platforms,
        "coverage_scope_limitation": _scope_limitation(args.scope_file),
        "policy": "block at any severity; the published VEX document is the only exception",
        "verdict": outcome,
        "findings": findings,
        "vex_suppressed": suppressed,
        "raw_report": {"path": "findings-raw.json", "sha256": raw_sha256},
    }
    evidence = _vex_evidence(args, filtered, vex_error, used)
    if evidence:
        statement["vex"] = evidence
    with open(args.out, "w") as fh:
        json.dump(statement, fh, indent=1)

    has_findings = bool(findings)
    print(json.dumps({"verdict": outcome, "count": len(findings), "has_findings": has_findings,
                      "platforms": platforms}))
    if args.github_output:
        with open(args.github_output, "a") as gh:
            gh.write("outcome=%s\n" % outcome)
            gh.write("has_findings=%s\n" % ("true" if has_findings else "false"))
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("statement", help="merge, classify, write statement")
    ps.add_argument("--scanner", required=True)
    ps.add_argument("--children", required=True)
    ps.add_argument("--meta")
    ps.add_argument("--vex")
    ps.add_argument("--scope-file")
    ps.add_argument("--expect-children", type=int, required=True,
                    help="how many children the workflow enumerated; fewer records than that is an incomplete rescan")
    ps.add_argument("--release", default="")
    ps.add_argument("--variant", default="")
    ps.add_argument("--digest", default="")
    ps.add_argument("--image-ref", default="")
    ps.add_argument("--scanned-at", default="")
    ps.add_argument("--raw-out", required=True)
    ps.add_argument("--out", required=True)
    ps.add_argument("--github-output")
    ps.set_defaults(func=cmd_statement)

    pf = sub.add_parser("find-issue",
                        help="print the number of the open tracking issue with this title (every page), or nothing")
    pf.add_argument("--title", required=True)
    pf.add_argument("--label", default="daily-rescan")
    pf.add_argument("--repo")
    pf.set_defaults(func=cmd_find_issue)

    pc = sub.add_parser("classify", help="print native or filtered; fail for a scanner with no VEX classification")
    pc.add_argument("--scanner", required=True)
    pc.set_defaults(func=cmd_classify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
