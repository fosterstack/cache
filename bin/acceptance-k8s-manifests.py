"""bin/acceptance-k8s-manifests.py: the Kubernetes suite's manifests (REQ-DEPLOY-003-AC1). Extracts the documented
manifests of docs/kubernetes.md verbatim into $SCRATCH/fscache-k8s.yaml and the documented runner pod spec into
$SCRATCH/runner-spec.yaml; bin/acceptance-k8s.sh sets their fields with yq."""
import os

doc = open("docs/kubernetes.md").read()
scratch = os.environ["SCRATCH"]


def yaml_block(heading):
    _, found, rest = doc[doc.index(heading):].partition("```yaml\n")
    if not found:
        raise SystemExit(f"no yaml block under {heading!r}")
    return rest.partition("```")[0].rstrip()


# Grab the first fenced yaml block under each documented H2.
manifest = "\n---\n".join(yaml_block(heading) for heading in (
    "## Secret (credentials)", "## PersistentVolumeClaim", "## Deployment", "## Service"))
# each placeholder must occur exactly once, or the suite would test the published image instead of the candidate
if manifest.count("ghcr.io/fosterstack/cache:vX.Y.Z") != 1:
    raise SystemExit("the image placeholder must occur exactly once in the manifests")
open(f"{scratch}/fscache-k8s.yaml", "w").write(manifest + "\n")
open(f"{scratch}/runner-spec.yaml", "w").write(yaml_block("## In-cluster runners") + "\n")
