"""bin/acceptance-k8s-manifests.py: the Kubernetes suite's manifests (REQ-DEPLOY-003-AC1). Extracts the documented
manifests of docs/kubernetes.md verbatim (image substituted) into /tmp/fscache-k8s.yaml. Needs CANDIDATE_LOCAL."""
import os
doc = open("docs/kubernetes.md").read()
# Grab the first fenced yaml block under each documented H2.
want = ["## Secret (credentials)", "## PersistentVolumeClaim",
        "## Deployment", "## Service"]
blocks = []
for heading in want:
    i = doc.index(heading)
    _, found, rest = doc[i:].partition("```yaml\n")
    if not found:
        raise SystemExit(f"no yaml block under {heading!r}")
    blocks.append(rest.partition("```")[0].rstrip())
manifest = "\n---\n".join(blocks)
# Substitute ONLY the image tag with the loaded candidate; keep
# imagePullPolicy Never so kind uses the loaded image.
image = os.environ["CANDIDATE_LOCAL"]
# each placeholder must occur exactly once, or the suite would test the published image instead of the candidate
if manifest.count("ghcr.io/fosterstack/cache:vX.Y.Z") != 1:
    raise SystemExit("the image placeholder must occur exactly once in the manifests")
manifest = manifest.replace("ghcr.io/fosterstack/cache:vX.Y.Z", image)
if manifest.count("image: " + image) != 1:
    raise SystemExit("the image line must occur exactly once in the manifests")
manifest = manifest.replace("image: " + image, "image: " + image + "\n          imagePullPolicy: Never")
open("/tmp/fscache-k8s.yaml", "w").write(manifest)
print(manifest)
