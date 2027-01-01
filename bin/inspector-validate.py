#!/usr/bin/env python3
import json
import sys
import urllib.parse

OURS = "github.com/fosterstack/cache"
OURS_PURL = "pkg:golang/" + OURS


def is_ours(purl, name):
    if purl and (purl == OURS_PURL or purl.startswith(tuple(OURS_PURL + c for c in "@?#/"))):
        return True
    return isinstance(name, str) and (name == OURS or name.startswith(OURS + "/"))


def purl_name_version(purl):
    s = purl.split("?", 1)[0].split("#", 1)[0]
    if s.startswith("pkg:"):
        s = s[4:]
    s = s.split("/", 1)[1] if "/" in s else s
    name, _, ver = s.rpartition("@") if "@" in s else (s, "", "")
    name, ver = urllib.parse.unquote(name), urllib.parse.unquote(ver)
    if not name:
        raise ValueError("purl without a name")
    return (name, ver)


def component_pairs(comps):
    if not isinstance(comps, list):
        raise ValueError("no components")
    pairs = []
    for c in comps:
        if not isinstance(c, dict):
            raise ValueError("component is not an object")
        purl, name, ver = c.get("purl"), c.get("name"), c.get("version")
        if purl is not None and not isinstance(purl, str):
            raise ValueError("purl is not a string")
        if is_ours(purl, name):
            continue
        ver = ver if isinstance(ver, str) else ""
        if purl:
            purl_name, purl_ver = purl_name_version(purl)
            pairs.append((purl_name, purl_ver or ver))
        elif isinstance(name, str) and name:
            pairs.append((name, ver))
        else:
            raise ValueError("component without purl or name")
    return pairs


def request_pairs(comps):
    pairs = component_pairs(comps)
    if not pairs:
        raise ValueError("no package identifiers: an empty inventory has no key")
    return pairs


def read_json(path):
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8"))


def inventory_pairs(path):
    doc = read_json(path)
    return request_pairs(doc.get("components") if isinstance(doc, dict) else None)


def _finding_ok(v):
    if not (isinstance(v, dict) and isinstance(v.get("id"), str) and v["id"]):
        return False
    aff = v.get("affects")
    if not (isinstance(aff, list) and aff and all(isinstance(a, dict) and isinstance(a.get("ref"), str) and a["ref"]
                                                  for a in aff)):
        return False
    ratings = v.get("ratings", [])
    return isinstance(ratings, list) and all(
        isinstance(r, dict) and isinstance(r.get("severity", ""), str) for r in ratings)


def check_answer(path, req_pairs):
    doc = read_json(path)
    sbom = doc.get("sbom") if isinstance(doc, dict) else None
    if not (isinstance(sbom, dict) and sbom.get("bomFormat") == "CycloneDX"
            and isinstance(sbom.get("components"), list)):
        raise ValueError("not a ScanSbom envelope")
    if not set(req_pairs) <= set(component_pairs(sbom["components"])):
        raise ValueError("the answer does not cover the requested inventory")
    if "vulnerabilities" in sbom:
        vs = sbom["vulnerabilities"]
        if not isinstance(vs, list) or not all(_finding_ok(v) for v in vs):
            raise ValueError("the findings field is not a list of well-formed findings")
        refs = [c["bom-ref"] for c in sbom["components"] if isinstance(c, dict) and "bom-ref" in c]
        if not all(isinstance(r, str) and r for r in refs) or len(set(refs)) != len(refs):
            raise ValueError("the component references are not non-empty unique strings")
        known = set(refs)
        if not all(a["ref"] in known for v in vs for a in v["affects"]):
            raise ValueError("a finding names a component the answer does not carry")


def cmd_validate(args):
    sbom, src = args
    check_answer(src, inventory_pairs(sbom))


def main(argv):
    args = argv[2:]
    if argv[1:2] == ["validate"] and len(args) == 2:
        try:
            cmd_validate(args)
            return 0
        except Exception as e:
            print("inspector-validate: %s" % e, file=sys.stderr)
            return 1
    print("usage: inspector-validate.py validate SBOM FILE", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
