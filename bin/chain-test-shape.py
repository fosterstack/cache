"""Test infrastructure (not product code), shared by bin/chain-build-wiring-test.sh and bin/chain-rebuild-test.sh: the judges for
the shape of the Build and Rebuild jobs of release.yml, the stage scripts, the job graph of release.yml and the environment
record of a Witness collection.
Each judge prints `ok` or the list of faults and exits 1 on any fault; the tests first prove every judge on a
known-good fixture and on mutated copies (a judge that cannot fail proves nothing), then apply it to the real repository (RED until
PR 2 is implemented).

DESIGN RULE (PR 1's ten lost rounds): NO denylists, NO shell analysis, NO subsequence checks. Every judge below is a FINITE EXACT
GRAMMAR over an allowlist: a Build or Rebuild job is exactly the steps in JOBS, a stage script is exactly the lines of expected_lines(KIND),
the job graph is exactly the keys and targets in CHAIN. Anything else is a fault by construction.

  helper FILE                               REQ-CHAIN-004-AC2 (the Witness seam): bin/witnessed.sh is exactly the canonical helper, (no timeout since handoff 0713)
  directwitness FILE...                     REQ-CHAIN-004-AC2: no `witness run` in any stage file or stage script (every call goes through the helper)
  stage FILE build|rebuild [ALLOWED.json]   REQ-CHAIN-004-AC1, AC2 / REQ-CHAIN-005-AC1, AC4: FILE is a workflow file holding the family's jobs (release.yml: build-apk, build-assemble; rebuild-apk, rebuild-assemble)
  script FILE KIND                          REQ-CHAIN-004-AC3, AC6, AC11 / REQ-CHAIN-005-AC2: FILE is exactly expected_lines(KIND)
  lockflow WORKFLOW...                      REQ-CHAIN-004-AC11 / REQ-CHAIN-005-AC6: no workflow names apko beyond the pinned install
  listed CHAIN_SCRIPTS.json ROOT            the stage scripts are rows of .github/policy/chain-scripts.json and exist
  callers FILE                              REQ-CHAIN-004-AC14: a proof workflow calls release.yml with mode: snapshot and nothing else
  graph FILE                                REQ-CHAIN-005-AC5: the fifteen chain jobs of release.yml, each with its exact needs, if, permissions and environment, and the jobs around them
  workflows DIR                             REQ-CHAIN-004-AC1: no workflow file is added beyond persona-uat.yml and full-suite.yml,
                                             and no stage-*.yml file exists
  recordenv FILE                            REQ-CHAIN-004-AC8: no token variable or token in a Witness collection (a DSSE envelope)
  nosource ROOT                             sandboxed-build rule 1: no step of Build or Rebuild runs source code
    outside melange (the closure's shell files, by exact lines)

=== Rule 68 seam (advisor ruling, Oct 9; the Release helper no longer carries the ten-minute bound of the earlier certificate: Witness signs with a throwaway key, the release key signs afterwards) ===========
The wrapping lives in ONE place: the committed helper bin/witnessed.sh `witnessed <step> <script>`, which holds ALL the Witness flags
(the throwaway key, the attestors, the output path) and then calls the one signing function; the building steps' local helper keeps `timeout -k 20 540`. Every stage calls it; no stage file and no listed script
names `witness run`. The seam in this file is exactly three functions: witness_seam (the stage's one run line), helper (the helper's exact lines)
and directwitness (nothing else runs Witness). If harness spike (d) changes the wrapping (witness wraps only short steps; or a second witness run
signs a record of the first), only those three functions and the fixture generators (witness_block, witnessed_text in
bin/chain-build-wiring-test.sh) change; the per-kind script grammar (expected_lines) never names Witness.
READABILITY FOR A HUMAN IS AN EXPLICIT REVIEW ITEM (owner, Oct 9): the judges accept the plain form and reject variants rather than growing clever.
==============================================================================================================================

PROPOSED/UNVERIFIED layout constants (cache's archive layout and the items layout are not fixed by any cache test; each is ONE
constant here, so a cache amendment changes one line): ARCHIVE, GO_ARCHIVE, KEYRING_WOLFI, MELANGE_LOCK, ASSEMBLY_PUB.
"""
import json, os, re, shlex, sys, yaml

ARCHIVE, GO_ARCHIVE = "archive", "archive/go"
KEYRING_WOLFI, MELANGE_LOCK, ASSEMBLY_PUB = "archive/keys/wolfi-signing.rsa.pub", "build/locks/melange.lock", "build/keys/assembly.rsa.pub"
TAG_LINE = "tag=$(bin/release-version.sh)"    # the tag: GITHUB_REF_NAME on a tag push, the next patch of the line on a push of a release/* branch
VER = '"${tag#v}"'          # --version is the tag minus the leading v: 0.3.0, or 0.3.0-rc.1 for a release candidate (PROPOSED, cache-3f)
TAG = '"$tag"'
RUNNERS = [("ubuntu-24.04", "x86_64"), ("ubuntu-24.04-arm", "aarch64")]
H = "set -euo pipefail"
SDE = ['SOURCE_DATE_EPOCH="$(./bin/build-apk.sh --print-source-date-epoch --source-dir .)"', "export SOURCE_DATE_EPOCH"]


# SNAPSHOT MODE (REQ-CHAIN-004-AC12): the proof workflows (scan.yml, main-candidate-rescan.yml) build with no tag, so there is no version to take from
# one; the snapshot scripts pass this fixed release-candidate-shaped version to cache's scripts (PROPOSED/UNVERIFIED: cache confirms that
# build-apk.sh and assemble-image.sh accept it). Nothing built in snapshot mode is ever published, signed by Sign or accepted by a verifier.
SNAPSHOT_VERSION = "0.0.0-rc.1"
SNAPSHOT_TAG = "v" + SNAPSHOT_VERSION
# cache's driver (rule 24) accepts a binary only when its Go build stamp is exactly v<version> and vcs.revision is the source HEAD, so an untagged commit
# (a pseudo-version) is refused. The snapshot apk script therefore makes a LOCAL lightweight tag at HEAD in the job's own checkout and never pushes it.
# ADVISOR RULING (Oct 9): a v* tag that HEAD already carries in snapshot mode (scan.yml also runs on a push of a v* tag) is ACCEPTED: nothing is refused. But
# Go stamps the HIGHEST semver tag at HEAD (probe: with v0.3.0 at HEAD, `git tag --force v0.0.0-rc.1 HEAD` still gives the stamp v0.3.0, and cache's
# driver reads the buildinfo `mod` line and would refuse). So the script first DELETES every other local v* tag that points at HEAD (git tag -d in the
# job's own checkout; nothing is pushed, fetched or restored, and no ref of the remote is touched), then makes v0.0.0-rc.1, then refuses, naming the tag, if HEAD still carries any
# tag other than v0.0.0-rc.1 (a non-v* tag is not ours to delete). The real-Go proof is in bin/chain-snapshot-test.sh.
# GUARD (advisor, Oct 9 night): deleting tags is destructive on a developer's clone (an unpushed local tag would be lost), so outside GitHub Actions the script
# refuses, before any `git tag`, and exits 2 naming the reason. A local run belongs in a throwaway clone, where GITHUB_ACTIONS=true can be set on purpose.
SNAPSHOT_TAG_GUARD = ('[ "${GITHUB_ACTIONS:-}" = true ] || { echo "refusing to delete tags outside GitHub Actions (run in a throwaway clone)" >&2; exit 2; }')
SNAPSHOT_TAG_DELETE = ("for t in $(git tag --list 'v*' --points-at HEAD); do [ \"$t\" = %s ] || git tag -d \"$t\" > /dev/null; done" % SNAPSHOT_TAG)
SNAPSHOT_TAG_LINE = "git tag --force %s HEAD" % SNAPSHOT_TAG
SNAPSHOT_TAG_CHECK = ("if git tag --points-at HEAD | grep -qvx '%s'; then "
                      "echo \"::error::HEAD carries the tag $(git tag --points-at HEAD | grep -vx '%s' | head -1): not a snapshot\" >&2; exit 1; fi"
                      % (SNAPSHOT_TAG, SNAPSHOT_TAG))
SNAPSHOT_TAG_LINES = [SNAPSHOT_TAG_GUARD, SNAPSHOT_TAG_DELETE, SNAPSHOT_TAG_LINE, SNAPSHOT_TAG_CHECK]
# A release branch carries no tag at HEAD yet, so on one (and only there: a tag push has its tag at HEAD) the release apk scripts, Build's and Rebuild's, make
# the tag the same way: the same guard, the other local v* tags at HEAD deleted, then the tag (job-local, never pushed).
RELEASE_TAG_LINES = ['if [ "$tag" != "$GITHUB_REF_NAME" ]; then', "  " + SNAPSHOT_TAG_GUARD,
                     "  for t in $(git tag --list 'v*' --points-at HEAD); do [ \"$t\" = %s ] || git tag -d \"$t\" > /dev/null; done" % TAG,
                     "  git tag --force %s HEAD" % TAG, "fi"]


def apk_cmd(variant, ver=VER):
    return ('./bin/build-apk.sh --variant %s --arch "$(uname -m)" --version %s --source-dir . --repo %s --keyring %s --go-archive %s '
            "--melange-lock %s --out out" % (variant, ver, ARCHIVE, KEYRING_WOLFI, GO_ARCHIVE, MELANGE_LOCK))


def baselayout_cmd(ver=VER):      # 0710: the base-layout apk, built after the two fscache apks into the same out/ (melange writes the index of the directory)
    return ('./bin/build-baselayout-apk.sh --arch "$(uname -m)" --version %s --source-dir . --repo %s --keyring %s '
            "--melange-lock %s --out out" % (ver, ARCHIVE, KEYRING_WOLFI, MELANGE_LOCK))


def image_cmd(variant, ver=VER):
    return ("./bin/assemble-image.sh --variant %s --version %s --archive %s --melange-repo melange-repo --keyring-dir keyring --out out"
            % (variant, ver, ARCHIVE))


VEX_FILE = ".vex/fosterstack-cache.openvex.json"


def vex_attach():
    """REQ-REL-010-AC1: right after the images are assembled and before items-merge writes digests.json, each variant's built index becomes the final index (one
    attestation child per platform carrying the release's OpenVEX), and its digest file follows; the same four lines in every assembly, Build's and Rebuild's, snapshot or not."""
    lines = []
    for variant in ("production", "fips"):
        lines.append("python3 -I bin/vex-index.py layout --layout out/%s --vex %s" % (variant, VEX_FILE))
        lines.append("python3 -I bin/vex-index.py sidecar --layout out/%s --vex %s --digest-file "
            "out/%s.digest" % (variant, VEX_FILE, variant))
    return lines


def version_check(variant):
    return ('python3 -I bin/build-version-check.py --apk-dir "out/$(uname -m)" --variant %s --tag %s '
        '--sha "$GITHUB_SHA"' % (variant, TAG))


def archives(ver=VER):
    return "python3 -I bin/build-archives.py --melange-repo melange-repo --version %s --out dist" % ver


def items_apk():
    return 'python3 -I bin/chain-verify.py items-apk --out-dir "out/$(uname -m)" --result out/items-apk.json'


def expected_lines(kind):
    """The exact lines (shebang, comments and blank lines aside; a trailing-backslash break is joined) of bin/build-stage-KIND.sh."""
    if kind == "apk":
        return ([H, TAG_LINE] + RELEASE_TAG_LINES + SDE + [apk_cmd("standard"),
            apk_cmd("fips"), baselayout_cmd(),
                version_check("standard"), version_check("fips"), items_apk()])
    if kind == "assemble":     # one script for all four kinds: STEP is apk, rapk, snapshot-apk or snapshot-rapk
        return ASSEMBLE_LINES
    if kind == "snapshot-apk":       # no version check, no tag: the version is the fixed snapshot one
        return ([H] + SNAPSHOT_TAG_LINES + SDE
                + [apk_cmd("standard", SNAPSHOT_VERSION), apk_cmd("fips", SNAPSHOT_VERSION),
                   baselayout_cmd(SNAPSHOT_VERSION), items_apk()])
    if kind == "snapshot-rebuild-apk":      # the same local-tag discipline as the snapshot Build; no policy, no stage-start (a snapshot record is refused)
        return ([H] + SNAPSHOT_TAG_LINES + SDE
                + [apk_cmd("standard", SNAPSHOT_VERSION), apk_cmd("fips", SNAPSHOT_VERSION),
                   baselayout_cmd(SNAPSHOT_VERSION), items_apk()])
    if kind == "rebuild-apk":
        return [H, TAG_LINE] + RELEASE_TAG_LINES + SDE + [apk_cmd("standard"), apk_cmd("fips"), baselayout_cmd(), items_apk()]
    raise KeyError(kind)


SCRIPTS = {"witnessed": "bin/witnessed.sh", "apk": "bin/build-stage-apk.sh", "assemble": "bin/build-stage-assemble.sh",
           "rebuild-apk": "bin/build-stage-rebuild-apk.sh", "snapshot-apk": "bin/build-stage-snapshot-apk.sh",
           "snapshot-rebuild-apk": "bin/build-stage-snapshot-rebuild-apk.sh"}


def read_exact(path):
    """The bytes as bash sees them: newline="" keeps a lone CR or a CRLF, which Python's default reading would turn into a plain newline."""
    return open(path, newline="").read()


def control_chars(raw):
    """Only tab and newline are allowed (so a CR is refused too). Python's splitlines() and strip() treat VT, FF, FS, NEL and U+2028 as line breaks
    or space and bash does not; read with split("\\n") and refused if the script holds any other control character."""
    return sorted({"U+%04X" % ord(c) for c in raw if (ord(c) < 32 and c not in "\t\n") or 127 <= ord(c) <= 159 or c in "\u2028\u2029"})


def commands_of(raw):
    """(commands, faults) of a committed script, read the way bash reads it. Blank lines and comment lines are dropped. A command line may end in
    ` \\` (a space and one backslash): bash then joins the next physical line, and so does this. A comment line is never joined, even if it ends in a
    backslash (bash does not continue a comment: the next line is a command and is judged as one). A backslash at the end of any other line is a fault."""
    commands, faults, pending = [], [], None
    lines = raw.split("\n")
    for number, line in enumerate(lines, 1):
        if pending is not None and number == len(lines) and not line:
            break                                   # the file ends right after a continuation: pending is reported below
        if pending is not None:
            line, pending = pending + " " + line.lstrip(" \t"), None
        elif line.lstrip(" \t").startswith("#") or not line.strip(" \t"):
            continue
        if line.endswith(" \\"):
            pending = line[:-2]
        elif line.endswith("\\"):
            faults.append("line %d ends in a backslash that is not preceded by a space (bash joins the next line with no space)" % number)
        else:
            commands.append(line)
    if pending is not None:
        faults.append("the script ends in a line continuation")
    return commands, faults


def compare(got, want, what):
    """Command by command, exactly: the first difference is named, then the counts (no extra command, no missing command)."""
    bad = []
    for i in range(max(len(want), len(got))):
        w, g = (want[i] if i < len(want) else None), (got[i] if i < len(got) else None)
        if w != g:
            bad.append("%s command %d: expected %r, found %r" % (what, i + 1, (w or "<end of file>")[:170], (g or "<end of file>")[:170])); break
    if len(want) != len(got):
        bad.append("%s has %d commands, the grammar has %d" % (what, len(got), len(want)))
    return bad


def script(path, kind):
    raw = read_exact(path)
    commands, faults = commands_of(raw)
    return ["control character %s in the script" % c for c in control_chars(raw)] + faults + compare(commands, expected_lines(kind), "the script")


# ---- the stage files -----------------------------------------------------------------------------------------------------------
PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
CHECKOUT_WITH = {"persist-credentials": "false", "fetch-depth": "0"}      # fetch-depth 0 fetches every tag too (fetch-tags is not a key the final judge allows)
# the four building jobs hold NO identity token (owner Oct 22 2026, ops/docs/ratify/2026-10-22-witness-signed-outside-build.md): their Witness record is made with a throwaway key and
# signed outside the build, by Sign
PERM_PLAIN = {"contents": "read"}
MAT = "${{ matrix.runner }}"
# Build hands the snapshot callers the digests.json text: the workflow output reads the build-assemble job's output, which one pinned step fills from digests.json
STAGE_OUTPUT = "${{ jobs.build-assemble.outputs.digests }}"
JOB_OUTPUT = "${{ steps.digests.outputs.digests }}"
ALWAYS = "always()"
VERDICT_ARTIFACT = "witness-rebuild"
# Both Rebuild jobs also download Build's digests list into witness-build, before their first Witness step: Witness records a file as material only if it is in the tree when the step starts,
# and Sign's `sign-records --stage rebuild` refuses a Rebuild record whose material lacks witness-build/digests.json (v0.3.0 tag run)
# Rebuild reads Build's UNSIGNED record, witness-build, in both modes (ruling 8 of cache#921: it needs build-assemble only, so it never waits for Sign)
WB_DOWN = "witness-build"
MODE_RELEASE_IF = "${{ inputs.mode != 'snapshot' }}"      # a release run: any mode but snapshot (the guard step refuses a third value first); a tag push carries no mode input
MODE_SNAPSHOT_IF = "${{ inputs.mode == 'snapshot' }}"
MODE_GUARD_ENV = {"MODE": "${{ inputs.mode || 'release' }}"}
# Rebuild's apk job installs the same pinned Go toolchain (release review R1, Oct 21: bin/build-apk.sh refuses to run in CI without the pinned Go at /usr/local/bin/fscache-go, REQ-CHAIN-005-AC2: Rebuild uses the same pinned tools as Build)
# Build's apk job installs the Go toolchain the melange build needs (bin/build-apk.sh refuses to run in CI without it)
# the way the chain installs Witness: a
# checksum-pinned `bash bin/install-scanner.sh go` run line, AFTER the Witness install (rule 68: Witness first) and before the downloads and the Witness step
# (advisor, Codex A r3 F4: no setup-go action; the toolchain bytes are pinned by a committed sha256)
INSTALL_GO = "bash bin/install-scanner.sh go"
# REQ-CHAIN-004-AC3 (rule 62, advisor 0393 item 1; advisor Oct 12 item 4): the VM runs melange and apko, each in the job that uses it: an apk job of Build and Rebuild installs
# melange ONLY and an assemble job apko ONLY, from cache's bin/install-build-tools.sh, the pinned and checksummed installer (version and sha256 per tool and architecture, fixed
# destination /usr/local/bin), one step, right after the Witness (and Go) install; no secret, the same way as Witness and Go
INSTALL_MELANGE = "bash bin/install-build-tools.sh melange"
INSTALL_APKO = "bash bin/install-build-tools.sh apko"
# REQ-CHAIN-004-AC16 (advisor ACs 10-13, Oct 15; owner rules 3 and 9): every job builds from archive/, so each installs the checksum-pinned crane (fixed
# destination /usr/local/bin, where bin/archive-pull.sh names it) and pulls the archive by the digest committed in build/archive.json, into archive/, as two
# steps of their own after the build tools and before the downloads and the Witness step; a failed pull fails the job (no if, no continue-on-error, no env)
INSTALL_CRANE = "bash bin/install-scanner.sh crane"
ARCHIVE_PULL = "bash bin/archive-pull.sh --pointer build/archive.json --out archive"
ARCHIVE_SCRIPTS = ("bin/archive-pull.sh", "bin/archive-verify.py", "bin/install-host-bwrap.py")      # the files the pull step and the host-tools step run: rows of chain-scripts.json
# REQ-CHAIN-004-AC17 (advisor reading Oct 20, rules 15 and 38a): melange's bubblewrap runner needs bwrap, which the hosted images do not ship. An apk job (the jobs that run
# melange) unpacks it, and what it needs, from the archive just pulled: one step right after the pull, a name and a run and nothing else, never a package manager or sudo.
INSTALL_HOSTTOOLS = "python3 -I bin/install-host-bwrap.py --archive archive --lock build/locks/host-tools.lock --root host-tools"
PRE_INSTALLS = ("bash bin/install-scanner.sh witness", INSTALL_GO, INSTALL_MELANGE, INSTALL_APKO, INSTALL_CRANE, ARCHIVE_PULL, INSTALL_HOSTTOOLS)
# The guard step has NO `if` and runs a listed script that judges the raw mode string, case-sensitively: GitHub's `==` and `!=` in an expression compare
# case-insensitively ('Release' == 'release' is true), so an `if` could not tell a mixed-case mode from the exact one (Codex A r1 F6). The mode reaches the
# script as a whole "$MODE" argument of a step env (MODE is in env_names of chain-scripts.json).
MODE_GUARD_RUN = 'bash bin/build-stage-refuse-mode.sh "$MODE"'
# the closed list of snapshot step names
SNAPSHOT_STEP = {"apk": "snapshot-apk", "build": "snapshot-build", "rapk": "snapshot-rapk", "rebuild": "snapshot-rebuild"}
SNAPSHOT_VERDICT = "witness-rebuild/snapshot-verdict.json"       # a snapshot Rebuild's verdict: named, so it can never be mistaken for a release verdict
SNAP = "snapshot-"
CASE = 'case "$step" in'
ASSEMBLE_LINES = (
    [H, "step=$1", "dir=${step#%s}" % SNAP, CASE,
     "  %s*) version=%s ;;" % (SNAP, SNAPSHOT_VERSION), "  *) version=$(bin/release-version.sh); version=${version#v} ;;", "esac"]
    + ['python3 -I bin/chain-verify.py bind --local --step "$step" --record "rec-$dir/%s/$step-collection.local.json" '
       '--dir "$dir/%s" --as out' % (r, r) for r, a in RUNNERS]
    + ["mkdir -p melange-repo"]
    + ['cp -R "$dir/%s/%s" melange-repo/%s' % (r, a, a) for r, a in RUNNERS]
    + ["mkdir -p keyring",
      "cp %s keyring/wolfi-signing.rsa.pub" % KEYRING_WOLFI, "cp %s keyring/assembly.rsa.pub" % ASSEMBLY_PUB]
    + SDE + ["FSCACHE_REVISION=$GITHUB_SHA", "export FSCACHE_REVISION"]
    + [image_cmd("production", '"$version"'), image_cmd("fips", '"$version"')] + vex_attach()
    + [archives('"$version"'), "digests=()", CASE, "  apk | snapshot-apk) digests=(--digests digests.json) ;;", "esac",
       'python3 -I bin/chain-verify.py items-merge --fragment "$dir/ubuntu-24.04/items-apk.json" '
       '--fragment "$dir/ubuntu-24.04-arm/items-apk.json" --images out --archives dist --version "$version" '
       '--archive %s "${digests[@]}" --items items.json' % ARCHIVE,
       CASE, "  rapk)", "    cp build-in/digests.json digests.json",
       "    python3 -I bin/chain-verify.py rebuild-compare --build-record witness-build/build-collection.local.json "
       "--expected build-in/items.json --actual items.json --out witness-rebuild/verdict.json ;;",
       "  snapshot-rapk)",
       "    python3 -I bin/chain-verify.py rebuild-compare --snapshot --build-record "
       "witness-build/snapshot-build-collection.local.json --expected build-in/items.json --actual items.json "
       "--out %s ;;" % SNAPSHOT_VERDICT, "esac"])
HOSTILE_RUN = "bash bin/chain-hostile-step.sh"
PROBE_RUN = "bash bin/chain-sandbox-probe.sh"      # the sandbox wall probe, in every build: one step per mode, each naming the record its Witness step wrote
PROBE_RECORD = {"release": "apk-collection.local.json", "snapshot": "snapshot-apk-collection.local.json"}
HOSTILE_UP = {"name": "hostile-attempts", "path": "attempts", "if-no-files-found": "error"}
EXPOSE = 'echo "digests=$(jq -c . digests.json)" >> "$GITHUB_OUTPUT"'
# Rebuild's assemble job exposes the sha256 of every record and of the verdict it made or consumed, for Sign (the Witness move, adversarial pass R2): a job output only that job can write
EXPOSE_RECORDS = 'r=$(bash bin/rebuild-records-digests.sh witness-rebuild rec-rapk/ubuntu-24.04 rec-rapk/ubuntu-24.04-arm) && echo "records=$r" >> "$GITHUB_OUTPUT"'
# the Rebuild apk job (one job, a matrix over both chips) writes the sha256 of its record to a file and uploads it as rebuild-records-<runner>, never as a job output (ruling 8 of cache#921);
# assemble downloads both files and checks what it downloaded of each rapk record against them (adversarial pass round 6, A1)
# the script writes the file itself; the leg's runner comes in as the step env LEG (the judge refuses an env named RUNNER*)
RAPK_RECORDS_FILE = 'bash bin/rebuild-records-digests.sh --rapk "$LEG" witness-rapk rebuild-records.json'
RAPK_RECORDS_ENV = {"LEG": "${{ matrix.runner }}"}
RAPK_CHECK_RUN = ('bash bin/rebuild-records-digests.sh --check rec-digests/ubuntu-24.04/rebuild-records.json '
                  'rec-digests/ubuntu-24.04-arm/rebuild-records.json')
RECORDS_JOB_OUTPUT = "${{ steps.records.outputs.records }}"
JOBS = {  # (family, job id of release.yml) -> spec; every step list is EXACT and in this order. An upload names ONE path (the artifact is rooted at it).
    ("build", "build-apk"): dict(kind="apk", step="apk", perm=PERM_PLAIN, gh=False, matrix=True, ifspec="BUILD_APK_IF",
    down=[], mode=True, setup_go=True, tools=(INSTALL_MELANGE,), hosttools=True, probe=True,
        up=[("apk-" + MAT, "out"), ("witness-apk-" + MAT, "witness-apk")]),
    ("build", "build-assemble"): dict(kind="assemble", step="build", args="apk", snap_args="snapshot-apk", perm=PERM_PLAIN, gh=False, matrix=False, needs="build-apk", tools=(INSTALL_APKO,), expose=True, hostile=True, mode=True,
        down=[("apk-" + r, "apk/" + r) for r, a in RUNNERS] + [("witness-apk-" + r, "rec-apk/" + r) for r, a in RUNNERS],
        up=[("witness-build", "witness-build"), ("digests", "digests.json"), ("items", "items.json"), ("dist", "dist"), ("images", "out")]),
    ("rebuild", "rebuild-apk"): dict(kind="rebuild-apk", step="rapk", perm=PERM_PLAIN, gh=False, matrix=True, needs="build-assemble", ifspec="REBUILD_IF", tools=(INSTALL_MELANGE,), hosttools=True, mode=True, setup_go=True, records_file=True,
        down=[(WB_DOWN, "witness-build"), ("digests", "build-in"), ("digests", WB_DOWN)],
        up=[("rapk-" + MAT, "out"), ("witness-rapk-" + MAT, "witness-rapk"), ("rebuild-records-" + MAT, "rebuild-records.json")]),
    ("rebuild", "rebuild-assemble"): dict(kind="assemble", step="rebuild", args="rapk", snap_args="snapshot-rapk", perm=PERM_PLAIN, gh=False, matrix=False, needs="rebuild-apk", ifspec="REBUILD_IF", tools=(INSTALL_APKO,), mode=True, expose_records=True, check_rapk=True,
        down=[(WB_DOWN, "witness-build"), ("digests", "build-in"), ("digests", WB_DOWN), ("items", "build-in")]
              + [("rapk-" + r, "rapk/" + r) for r, a in RUNNERS] + [("witness-rapk-" + r, "rec-rapk/" + r) for r, a in RUNNERS],
        down_records=[("rebuild-records-" + r, "rec-digests/" + r) for r, a in RUNNERS],
        up=[("witness-rebuild", "witness-rebuild")]),
}
FAMILY_JOBS = {"build": ("build-apk", "build-assemble"), "rebuild": ("rebuild-apk", "rebuild-assemble")}
# build-apk's if (REQ-REL-017-AC2 as amended: it needs nothing and runs in a snapshot call and on a tag)
# and the Rebuild jobs' if (REQ-REL-017-AC11: snapshot mode only; their steps are unchanged). BUILD_APK_IF_TEXT is the one text the fixtures of the tests write.
BUILD_APK_IF_TEXT = "${{ inputs.mode == 'snapshot' || startsWith(github.ref, 'refs/tags/v') }}"


def stage(path, family, allowed_path=None):
    """The jobs of one family in release.yml (Build: build-apk, build-assemble; Rebuild: rebuild-apk, rebuild-assemble), each an exact grammar. The file's triggers, its outputs and its
    other jobs are judged by graph() and the other judges."""
    bad = []
    d = yaml.load(open(path).read(), Loader=yaml.BaseLoader)
    jobs = (d.get("jobs") or {}) if isinstance(d, dict) else {}
    names = FAMILY_JOBS[family]
    for n in names:
        if n not in jobs: bad.append("release.yml has no job %s" % n)
    if bad: return bad
    allowed = None
    if allowed_path:
        try:
            allowed = set(json.load(open(allowed_path)).get("actions", []))
        except (OSError, ValueError):
            bad.append("the allowed-actions list %s is unreadable (fail closed)" % allowed_path)
    for name in names:
        txt = json.dumps(jobs[name])
        if re.search(r"\bwitness\s+run\b", txt): bad.append("%s names `witness run` directly (every stage goes through bin/witnessed-local.sh)" % name)
        bad += ["%s: %s" % (name, m) for m in job(jobs[name], family, name, allowed)]
    return bad


def pinned(uses, prefix, allowed):
    u = (uses or "").split(" ")[0]
    if not u.startswith(prefix + "@") or not PIN.match(u):
        return False
    return allowed is None or u in allowed


def job(j, family, name, allowed):
    spec = JOBS[(family, name)]
    bad = []
    keys = {"runs-on", "permissions", "steps", "timeout-minutes"} | ({"if"} if spec.get("ifspec") else set())
    if spec.get("ifspec"):
        problem = if_problem(name, j, globals()[spec["ifspec"]])
        if problem:
            bad.append(problem)
    if spec["matrix"]:
        keys |= {"strategy"} | ({"needs"} if spec.get("needs") else set())
    else:
        keys |= {"needs"}
    if spec.get("needs") and j.get("needs") not in (spec["needs"], [spec["needs"]]):
        bad.append("%s must need exactly %s, got %s" % (name, spec["needs"], j.get("needs")))
    if spec.get("expose") or spec.get("expose_records"): keys.add("outputs")
    if set(j) - keys:
        bad.append("job keys outside the allowlist: %s" % sorted(set(j) - keys))
    if {"runs-on", "permissions", "steps"} - set(j):
        bad.append("job lacks %s" % sorted({"runs-on", "permissions", "steps"} - set(j)))
    for k in ("container", "services", "env", "defaults", "environment", "outputs", "if", "continue-on-error", "uses", "secrets"):
        if k in j and not (k == "outputs" and (spec.get("expose") or spec.get("expose_records"))) and not (k == "if" and spec.get("ifspec")):
            bad.append("job has %s" % k)
    if spec.get("expose") and j.get("outputs") != {"digests": JOB_OUTPUT}:
        bad.append("the assemble job must expose exactly outputs: digests: %s, got %s" % (JOB_OUTPUT, j.get("outputs")))
    if spec.get("expose_records") and j.get("outputs") != {"records": RECORDS_JOB_OUTPUT}:
        bad.append("the Rebuild assemble job must expose exactly outputs: records: %s, got %s" % (RECORDS_JOB_OUTPUT, j.get("outputs")))
    if spec["matrix"]:
        st = j.get("strategy") or {}
        if j.get("runs-on") != MAT:
            bad.append("the apk job must run on matrix.runner, got %r" % j.get("runs-on"))
        runners = sorted(((st.get("matrix") or {}).get("runner")) or [])
        if set(st) - {"matrix", "fail-fast"} or set(st.get("matrix") or {}) != {"runner"} or runners != sorted(r for r, a in RUNNERS):
            bad.append("strategy must be exactly matrix.runner: both of %s (native runners, no emulation, no include/exclude)" % [r for r, a in RUNNERS])
    else:
        if j.get("runs-on") != "ubuntu-24.04": bad.append("the assemble job must run directly on the ubuntu-24.04 VM (rule 62), got %r" % j.get("runs-on"))
    if j.get("permissions") != spec["perm"]:
        bad.append("permissions must be exactly %s, got %s" % (spec["perm"], j.get("permissions")))
    steps = j.get("steps") or []
    if len(steps) < 3: return bad + ["fewer than three steps"]
    if allowed is not None:
        for s_ in steps:
            u_ = (s_.get("uses") or "").split(" ")[0]
            if PIN.match(u_) and u_ not in allowed: bad.append("action %s is not on the allowed-actions list" % u_)
    i = 0
    s = steps[i]; i += 1
    if set(s) - {"uses", "with", "name"} or not pinned(s.get("uses"), "actions/checkout", allowed) or (s.get("with") or {}) != CHECKOUT_WITH:
        bad.append("step 1 must be a digest-pinned actions/checkout (on the allowed list) with exactly %s" % CHECKOUT_WITH)
    if spec.get("mode"):         # a mode that is neither release nor snapshot would skip both Witness steps and upload nothing, green: refuse it first
        s = steps[i] if i < len(steps) else {}; i += 1
        if set(s) != {"name", "env", "run"} or s.get("env") != MODE_GUARD_ENV or str(s.get("run") or "").strip() != MODE_GUARD_RUN:
            bad.append("step %d must be exactly env %s, run: %s, and no if (the mode guard)" % (i, MODE_GUARD_ENV, MODE_GUARD_RUN))
    s = steps[i] if i < len(steps) else {}; i += 1
    if set(s) - {"run", "name"} or str(s.get("run") or "").strip() != "bash bin/install-scanner.sh witness":
        bad.append("step 2 must be exactly: run bash bin/install-scanner.sh witness (checksum-pinned Witness install, FIRST)")
    if spec.get("setup_go"):
        s = steps[i] if i < len(steps) else {}; i += 1
        if set(s) - {"run", "name"} or str(s.get("run") or "").strip() != INSTALL_GO:
            bad.append("step %d must be exactly: run %s (the checksum-pinned Go toolchain of the melange build, right "
                "after Witness)" % (i, INSTALL_GO))
    for cmd in spec["tools"]:       # an apk job installs melange only, an assemble job apko only (advisor Oct 12, item 4)
        s = steps[i] if i < len(steps) else {}; i += 1
        if set(s) - {"run", "name"} or str(s.get("run") or "").strip() != cmd:
            bad.append("step %d must be exactly: run %s (the checksum-pinned build tool this job uses and no other, right after the Witness and Go installs; no env, no secret)" % (i, cmd))
    for cmd in (INSTALL_CRANE, ARCHIVE_PULL) + ((INSTALL_HOSTTOOLS,) if spec.get("hosttools") else ()):       # REQ-CHAIN-004-AC16: the pinned crane, then the archive pull (AC17: and in an apk job the host tools out of it), each a step of a name and a run and nothing else
        s = steps[i] if i < len(steps) else {}; i += 1
        if set(s) - {"run", "name"} or str(s.get("run") or "").strip() != cmd:
            bad.append("step %d must be exactly: run %s (REQ-CHAIN-004-AC16: the archive is pulled by its committed digest right after the build tools of "
                       "bin/install-build-tools.sh and before the downloads; no env, no if, no continue-on-error, no other argument, no other install)" % (i, cmd))
    for nm, path_ in spec["down"]:
        s = steps[i] if i < len(steps) else {}; i += 1
        if (set(s) - {"uses", "with", "name", "if"} or not pinned(s.get("uses"), "actions/download-artifact", allowed)
                or (s.get("with") or {}) != {"name": nm, "path": path_} or "if" in s):
            bad.append("step %d must be a pinned actions/download-artifact with exactly name %s and path %s "
                       "(a fresh named directory, never . or bin/ or .github/)" % (i, nm, path_))
    for nm, path_ in spec.get("down_records", ()):       # A1: the digest lists the rapk jobs uploaded (release mode only), downloaded before the check
        s = steps[i] if i < len(steps) else {}; i += 1
        if (set(s) - {"uses", "with", "name", "if"} or not pinned(s.get("uses"), "actions/download-artifact", allowed)
                or (s.get("with") or {}) != {"name": nm, "path": path_} or s.get("if") != MODE_RELEASE_IF):
            bad.append("step %d must be a pinned actions/download-artifact with exactly name %s and path %s under if: %s (the digest list of one Rebuild apk job)" % (i, nm, path_, MODE_RELEASE_IF))
    if spec.get("check_rapk"):       # A1: what assemble downloaded of each rapk record is what that rapk job listed (release mode only), checked before anything is built
        s = steps[i] if i < len(steps) else {}; i += 1
        if set(s) - {"name", "if", "run"} or s.get("if") != MODE_RELEASE_IF or str(s.get("run") or "").strip() != RAPK_CHECK_RUN:
            bad.append("step %d must be exactly if: %s, run: %s (the rapk records are checked against the digest lists of their jobs before the Witness step; no env, no job output)" % (i, MODE_RELEASE_IF, RAPK_CHECK_RUN))
    s = steps[i] if i < len(steps) else {}; i += 1
    want_keys = {"run", "name"} | ({"if"} if spec.get("mode") else set())
    if set(s) - want_keys: bad.append("the Witness step may carry only %s (no shell, working-directory)" % sorted(want_keys))
    if spec.get("mode") and s.get("if") != MODE_RELEASE_IF:
        bad.append("the release Witness step must carry exactly if: %s" % MODE_RELEASE_IF)
    if "env" in s: bad.append("the Witness step has env")
    bad += witness_seam(s.get("run") or "", spec, family)
    if spec.get("mode"):         # the snapshot Witness step: its own closed step name and script, no GH_TOKEN, gated by the mode
        s = steps[i] if i < len(steps) else {}; i += 1
        snap = dict(spec, step=SNAPSHOT_STEP[spec["step"]])
        if "args" in spec: snap["args"] = spec["snap_args"]
        else: snap["kind"] = "snapshot-" + spec["kind"]
        if set(s) - {"run", "name", "if"} or s.get("if") != MODE_SNAPSHOT_IF:
            bad.append("step %d (the snapshot Witness step) may carry only name, run and if: %s" % (i, MODE_SNAPSHOT_IF))
        bad += witness_seam(s.get("run") or "", snap, family)
    if spec.get("probe"):        # the sandbox wall probe (sandboxed-build rules 3 and 5): a step of every build, with no condition
        for mode, cond in (("release", MODE_RELEASE_IF), ("snapshot", MODE_SNAPSHOT_IF)):
            s = steps[i] if i < len(steps) else {}; i += 1
            want = "%s %s" % (PROBE_RUN, PROBE_RECORD[mode])
            if set(s) - {"name", "run", "if"} or s.get("if") != cond or str(s.get("run") or "").strip() != want:
                bad.append("step %d must be exactly run: %s with if: %s (the sandbox wall probe runs in every build, on the record its mode's Witness step wrote)" % (i, want, cond))
    if spec.get("expose"):
        s = steps[i] if i < len(steps) else {}; i += 1
        if set(s) - {"id", "name", "run"} or s.get("id") != "digests" or str(s.get("run") or "").strip() != EXPOSE:
            bad.append("step %d must be exactly id: digests, run: %s (the stage output is the digests.json text, compact)" % (i, EXPOSE))
    if spec.get("records_file"):
        s = steps[i] if i < len(steps) else {}; i += 1
        if (set(s) - {"name", "if", "env", "run"} or s.get("if") != MODE_RELEASE_IF or s.get("env") != RAPK_RECORDS_ENV
                or str(s.get("run") or "").strip() != RAPK_RECORDS_FILE):
            bad.append("step %d must be exactly if: %s, env LEG: ${{ matrix.runner }}, run: %s (the record digests of this apk job, written to a file that is uploaded, release mode only; never a job output)" % (i, MODE_RELEASE_IF, RAPK_RECORDS_FILE))
    if spec.get("expose_records"):
        s = steps[i] if i < len(steps) else {}; i += 1
        if set(s) - {"id", "name", "if", "run"} or s.get("id") != "records" or s.get("if") != MODE_RELEASE_IF or str(s.get("run") or "").strip() != EXPOSE_RECORDS:
            bad.append("step %d must be exactly id: records, if: %s, run: %s (the stage output is the record digests Sign checks, release mode only)" % (i, MODE_RELEASE_IF, EXPOSE_RECORDS))
    if spec.get("hostile"):       # PR 1's static contract (bin/chain-hostile-test.sh) and REQ-CHAIN-004-AC19: the hostile Build step runs in every build, with no condition, then its upload
        s = steps[i] if i < len(steps) else {}; i += 1
        if set(s) - {"name", "run"} or str(s.get("run") or "").strip() != HOSTILE_RUN:
            bad.append("step %d must be exactly run: %s with no if (the hostile Build step runs in every build)" % (i, HOSTILE_RUN))
        s = steps[i] if i < len(steps) else {}; i += 1
        if (set(s) - {"name", "uses", "with"} or not pinned(s.get("uses"), "actions/upload-artifact", allowed) or (s.get("with") or {}) != HOSTILE_UP):
            bad.append("step %d must be a pinned actions/upload-artifact of %s with no if" % (i, HOSTILE_UP))
    for nm, path_ in spec["up"]:
        s = steps[i] if i < len(steps) else {}; i += 1
        want_if = ALWAYS if nm == VERDICT_ARTIFACT else (MODE_RELEASE_IF if nm.startswith("rebuild-records-") else None)      # the verdict is uploaded even when the comparison failed: it is the only place the differences are readable
        if (set(s) - {"uses", "with", "name", "if"} or s.get("if") != want_if or not pinned(s.get("uses"), "actions/upload-artifact", allowed)
                or (s.get("with") or {}) != {"name": nm, "path": path_}):
            bad.append("step %d must be a pinned actions/upload-artifact with exactly name %s and the ONE path %s%s "
                       "(the artifact is rooted at its common ancestor, so a second path changes every file name in it)"
                       % (i, nm, path_, " under if: %s" % want_if if want_if else " and no if"))
    if i != len(steps):
        bad.append("%d steps, the grammar has %d (no extra step)" % (len(steps), i))
    return bad


# ---- THE RULE 68 SEAM (three functions) -----------------------------------------------------------------------------------------------
STEPS = ("apk", "build", "rapk", "rebuild",
         "snapshot-apk", "snapshot-build", "snapshot-rapk", "snapshot-rebuild",
         "scanners", "acceptance", "runtime",
         "release-verify", "release-apks", "release-publish", "release-sign", "release-assets", "release-postverify")      # the closed list (PR 3 adds Check's three steps, PR 4 the six of Release); the record is witness-DIR/STEP-collection.json
# (DIR is STEP without a leading snapshot-, so a snapshot job uploads the same directories as a release job; the file name carries the snapshot marker)
# Handoff 0713: the collection is signed with the release KMS key by its alias, by the one signing function (chain-verify.py sign-record), after Witness has run with a throwaway key. The identity
# token (audience sts.amazonaws.com, the audience the AWS trust requires) is written to a file in a private directory under RUNNER_TEMP that a trap removes; the AWS SDK reads it through
# AWS_WEB_IDENTITY_TOKEN_FILE and AWS_ROLE_ARN. Witness itself runs with no token, no AWS_ROLE_ARN and no AWS_WEB_IDENTITY_TOKEN_FILE, for every step (on release-sign it holds RELEASE_ROLE_ARN, RELEASE_TOKEN_FILE,
# AWS_REGION and RELEASE_KMS_KEY_REF, none of them an AWS role or token-path name); the scripts of release-sign and release-apks, which sign with the key themselves, are handed the role and a token file as RELEASE_ROLE_ARN and RELEASE_TOKEN_FILE (sensitive names)
# and bin/release-sign.sh and bin/release-sign-apks.sh map them onto the two AWS variables themselves; the wrapped command is the plain `bash SCRIPT`, because the command-run record keeps it and record-env refuses a record that names the variables; the token made for the script is removed when Witness returns;
# a fresh token is fetched just before the one signing function is called; both variables are sensitive keys of the record.
SENSITIVE = ["ACTIONS_ID_TOKEN_REQUEST*", "ACTIONS_RUNTIME_TOKEN", "GH_TOKEN", "GITHUB_TOKEN", "DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN"]   # never github (raw OIDC token) and never slsa


def witnessed_lines():
    """The exact lines of bin/witnessed.sh (backslash continuations are joined before comparing: the committed file may break the long line)."""
    keys = " ".join("--env-add-sensitive-key %s" % ("'%s'" % k if "*" in k else k) for k in SENSITIVE)
    return ["set -euo pipefail", 'step="$1"', "shift",
            'case "$step" in release-verify|release-apks|release-publish|release-sign|release-assets|release-postverify) ;; '
            '*) echo "witnessed: unknown step $step" >&2; exit 2 ;; esac',
            'mkdir -p "witness-${step#snapshot-}"',
            "unset ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_RUNTIME_TOKEN ACTIONS_RUNTIME_URL AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN",
            "umask 077",
            'kd=$(mktemp -d "${RUNNER_TEMP:?}/witness-key.XXXXXX")',
            "trap 'rm -rf \"$kd\"' EXIT HUP INT TERM",
            'openssl genpkey -algorithm ed25519 -out "$kd/key.pem"',
            "rc=0",
            'witness run --step "$step" --signer-file-key-path "$kd/key.pem" '
            "-a environment,git,material,product --env-filter-sensitive-vars %s "
            '-o "witness-${step#snapshot-}/$step-collection.local.json" -- bash "$@" || rc=$?' % keys,
            'rm -rf "$kd"',
            '[ ! -e "$kd" ] || { echo "witnessed: the throwaway key directory still exists" >&2; exit 1; }',
            'exit "$rc"']


LOCAL_STEPS = "apk|build|rapk|rebuild|snapshot-apk|snapshot-build|snapshot-rapk|snapshot-rebuild|release-verify|scanners|acceptance|runtime"


def local_lines():
    """The exact lines of bin/witnessed-local.sh (owner Oct 22 2026, ops/docs/ratify/2026-10-22-witness-signed-outside-build.md, option 1): the building steps record under Witness
    with a throwaway ed25519 key made in the job and destroyed before it ends; no identity token, no certificate, no timestamp. Sign checks the record and signs its payload with the release KMS key. Key hygiene, not the
    trust boundary: the record carries no trust until Sign has checked its product digests (backslash continuations are joined before comparing)."""
    keys = " ".join("--env-add-sensitive-key %s" % ("'%s'" % k if "*" in k else k) for k in SENSITIVE)
    return ["set -euo pipefail", 'step="$1"', "shift",
            'case "$step" in %s) ;; *) echo "witnessed-local: unknown step $step" >&2; exit 2 ;; esac' % LOCAL_STEPS,
            'mkdir -p "witness-${step#snapshot-}"',
            "unset ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL ACTIONS_RUNTIME_TOKEN ACTIONS_RUNTIME_URL AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN",
            "umask 077",
            'kd=$(mktemp -d "${RUNNER_TEMP:?}/witness-key.XXXXXX")',
            "trap 'rm -rf \"$kd\"' EXIT HUP INT TERM",
            'openssl genpkey -algorithm ed25519 -out "$kd/key.pem"',
            "rc=0",
            'witness run --step "$step" --signer-file-key-path "$kd/key.pem" -a environment,git,material,product --env-filter-sensitive-vars %s '
            '-o "witness-${step#snapshot-}/$step-collection.local.json" -- bash "$@" || rc=$?' % keys,
            'rm -rf "$kd"',
            '[ ! -e "$kd" ] || { echo "witnessed-local: the throwaway key directory still exists" >&2; exit 1; }',
            'exit "$rc"']


def localhelper(path):
    """bin/witnessed-local.sh is exactly the canonical local helper: the only place a building step runs Witness."""
    raw = read_exact(path)
    commands, faults = commands_of(raw)
    return ["control character %s in the local helper" % c for c in control_chars(raw)] + faults + compare(commands, local_lines(), "the local helper")


def witness_seam(run, spec, family):
    """1/3: the stage's Witness step is exactly ONE line through the helper, with the step name of its job and the committed script of its kind."""
    want = "bash bin/witnessed-local.sh %s bin/build-stage-%s.sh" % (spec["step"], spec["kind"])
    if "args" in spec: want += " " + spec["args"]
    got = str(run).strip()
    return [] if got == want else ["the Witness step must be exactly the one line `%s`, found %r" % (want, got[:120])]


def helper(path):
    """2/3: bin/witnessed.sh is exactly the canonical helper: the only place the Witness flags and `timeout 540` live."""
    raw = read_exact(path)
    commands, faults = commands_of(raw)
    # #822 round 3 (REQ-CHAIN-007-AC12, AC15): the command-run attestor records the wrapped command, and record-env refuses a record that names the AWS role or token-file variables; so no AWS_ name and no
    # release-creds launcher stands in the wrapped command (after `--`), and --trace (which would put the child's environment in the record) is never given. The exact lines above already pin both; these name the reason.
    why = []
    if "--trace" in raw:
        why.append("the helper gives Witness --trace (the command-run record would hold the wrapped script's environment)")
    for c in commands:
        if c.startswith("witness run ") and " -- " in c and ("AWS_" in c.split(" -- ", 1)[1] or "release-creds" in c.split(" -- ", 1)[1]):
            why.append("the wrapped command of the helper names an AWS_ variable or a launcher literal (the command-run record would hold the name, and record-env refuses it)")
    return ["control character %s in the helper" % c for c in control_chars(raw)] + faults + why + compare(commands, witnessed_lines(), "the helper")


def directwitness(files):
    """3/3: nothing but the helper runs Witness: no `witness run` in a stage file or a stage script."""
    bad = []
    for f in files:
        try:
            if re.search(r"\bwitness\s+run\b", read_exact(f)): bad.append("%s names `witness run` directly (every stage goes through bin/witnessed.sh)" % f)
        except FileNotFoundError:
            bad.append("missing file: %s" % f)
    return bad


# ---- Build vs Rebuild --------------------------------------------------------------------------------------------------------------
def lockflow(files):
    bad = []
    for f in files:
        try:
            d = yaml.load(open(f).read(), Loader=yaml.BaseLoader)
        except FileNotFoundError:
            bad.append("missing file: %s" % f); continue
        # the one exception (advisor 0393 item 1; REQ-CHAIN-004-AC11 says so): the pinned installer line `bash bin/install-build-tools.sh apko` as a step of its own (a name and a run, nothing else)
        for j in ((d or {}).get("jobs") or {}).values():
            if isinstance(j, dict) and isinstance(j.get("steps"), list):
                j["steps"] = [s for s in j["steps"] if not (isinstance(s, dict) and set(s) <= {"name", "run"} and str(s.get("run") or "").strip() == INSTALL_APKO)]
        if re.search(r"\bapko\b", json.dumps(d)):
            bad.append("%s: names apko (only bin/assemble-image.sh may run it, always with the lock)" % f)
    return bad


def archive_listed(path, root):
    """REQ-CHAIN-004-AC16: the files the stage's pull step runs are rows of chain-scripts.json and exist."""
    bad = []
    try:
        rows = {r.get("path"): r for r in json.load(open(path)).get("scripts", [])}
    except (OSError, ValueError):
        return ["%s is unreadable" % path]
    for p in ARCHIVE_SCRIPTS:
        r = rows.get(p)
        if r is None: bad.append("%s is not a row of chain-scripts.json" % p); continue
        if not os.path.isfile(root + "/" + p): bad.append("%s is listed but missing" % p)
    return bad


def listed(path, root):
    bad = []
    try:
        rows = {r.get("path"): r for r in json.load(open(path)).get("scripts", [])}
    except (OSError, ValueError):
        return ["%s is unreadable" % path]
    for k, p in SCRIPTS.items():
        r = rows.get(p)
        if r is None: bad.append("%s is not a row of chain-scripts.json" % p); continue
        if not os.path.isfile(root + "/" + p): bad.append("%s is listed but missing" % p)
    return bad


# ---- nosource: no step of Build or Rebuild runs source code outside melange (sandboxed-build rule 1) -----------------
# In Build and Rebuild the compile of our source and of its dependencies happens only inside melange's sandbox
# (bin/build-apk.sh); apko only lays packages down.
# The judge reads every script the stage scripts and the workflows' other bin/ steps can start, 31 files, and reads no
# free-form shell or Python (orchestrator ruling of Oct 30):
#   shell by exact text: the six stage scripts, bin/witnessed-local.sh, the three helpers (build-apk.sh,
#   assemble-image.sh, apko-lock.sh) and the mode guard are compared
#   command by command with the lines held here (script, localhelper, shell_exact); a case, a loop, a function, a
#   subshell or a read in a helper is one more command,
#   so it is a finding. Line 1 of each is held too (the shebang picks the program that runs the file).
#   The stage lines and every python3 child that a closure file starts (chain_items.py) run python3 -I, so a file of bin/ cannot
#   shadow a module for them and they ignore PYTHON* variables. The program python3 is still found by PATH, and a file
#   written by one step and run by the next is not
#   seen (both: P6, filed).
# Which scripts are read: the `runs` rows of chain-scripts.json and every bin/ script the code names (also load_sibling
# and import). A file that does not read as UTF-8
# text or does not parse is a finding (its children could not be followed). bin/install-scanner.sh and
# bin/install-build-tools.sh are not read: install-scanner.sh is on
# the review list (its witness, go and crane arms run in Build, so a change there gets the second review), and
# install-build-tools.sh compiles nothing.
NS_ROOTS = ("bin/build-stage-*.sh", "bin/witnessed-local.sh", "bin/archive-pull.sh", "bin/install-host-bwrap.py",
            # what the run: lines of stage-build.yml and stage-reproducibility.yml start, bar NS_SKIP
            "bin/chain-hostile-step.sh", "bin/chain-sandbox-probe.sh", "bin/rebuild-records-digests.sh")
NS_SKIP = ("bin/install-scanner.sh", "bin/install-build-tools.sh")
# Only named by bin/dependabot-reviewer-version.sh, whose hash covers them; no stage starts them.
NS_NAMED_ONLY = ("bin/dependabot-reviewer.py",)
NS_NAME = re.compile(r"(?<![\w/.-])(?:\./)?(bin/[A-Za-z0-9_][A-Za-z0-9_.-]*)")


def ns_named(path, text):
    """The repository files a script's code names: shell words bin/NAME; for Python the strings that are exactly
    bin/NAME, load_sibling("NAME") and imports."""
    names = set()
    if path.endswith(".py"):
        import ast
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError) as e:
            raise ValueError("does not parse (%s)" % type(e).__name__)
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value,
                str) and re.fullmatch(r"bin/[A-Za-z0-9_][A-Za-z0-9_.-]*", n.value): names.add(n.value)
            elif isinstance(n, ast.Call) and getattr(n.func, "id",
                "") == "load_sibling" and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value,
                str):
                names.add("bin/%s.py" % n.args[0].value)
            elif isinstance(n, ast.Import):
                names.update("bin/%s.py" % x.name.split(".")[0] for x in n.names)
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                names.add("bin/%s.py" % n.module.split(".")[0])
    else:
        for cmd in commands_of(text)[0]:
            names.update(m.group(1).rstrip(".") for m in NS_NAME.finditer(cmd))
    return sorted(names)


def ns_closure(root):
    """(files, faults): the scripts the stage scripts can start. A file with no row in chain-scripts.json is a fault."""
    import glob
    try:
        rows = {r.get("path"): r for r in json.load(open(root + "/.github/policy/chain-scripts.json")).get("scripts",
            [])}
    except (OSError, ValueError, AttributeError):
        return None, ["chain-scripts.json cannot be read"]
    todo = [os.path.relpath(f, root) for g in NS_ROOTS for f in sorted(glob.glob(root + "/" + g))]
    seen, bad = [], []
    while todo:
        p = todo.pop()
        if p in seen or p in NS_SKIP or p in NS_NAMED_ONLY:
            continue
        seen.append(p)
        if p not in rows:
            bad.append("%s is started by a stage script but is not a row of chain-scripts.json" % p)
            continue
        children = list(rows[p].get("runs", []))
        try:
            text = open(root + "/" + p, encoding="utf-8").read()
            children += [n for n in ns_named(p, text) if n != p and os.path.isfile(root + "/" + n)]
        except (OSError, ValueError) as e:
            bad.append("%s cannot be followed: it %s (its children are not in the closure)" % (
                p, "does not read as UTF-8 text" if isinstance(e,
                UnicodeDecodeError) else str(e) if "parse" in str(e) else "cannot be read"))
        todo += children
    return sorted(seen), bad


def shell_exact(path, name, want):
    """A shell helper is exactly the lines held here. The first difference is named and so are the counts, even when
    both are the same."""
    try:
        raw = read_exact(path)
    except (OSError, ValueError):
        return ["%s cannot be read" % name]
    commands, faults = commands_of(raw)
    bad = compare(commands, want, name)
    if bad and not any("commands, the grammar has" in b for b in bad):
        bad.append("%s has %d commands, the grammar has %d (the order differs)" % (name, len(commands), len(want)))
    return ["control character %s in %s" % (c, name) for c in control_chars(raw)] + faults + bad


def ns_lines_held(name):
    """Whether ns_shell holds exact lines of this closure shell file (any other holds nothing, shebang included)."""
    return name in SCRIPTS.values() and name != SCRIPTS["witnessed"] or name == "bin/witnessed-local.sh" \
        or name in SHELL_LINES


def ns_shell(path, name):
    """One closure shell file: a stage script, the Witness local helper, a helper or the mode guard (each exact
    text); any other closure shell file holds only its shebang."""
    stage = {v: k for k, v in SCRIPTS.items() if k != "witnessed"}
    if name in stage:
        return ["%s: %s" % (name, b) for b in script(path, stage[name])]
    if name == "bin/witnessed-local.sh":
        return ["%s: %s" % (name, b) for b in localhelper(path)]
    if name in SHELL_LINES:
        return shell_exact(path, name, SHELL_LINES[name])
    return []


NS_SHEBANG = b"#!/usr/bin/env bash"

def nosource(root):
    seen, bad = ns_closure(root)
    if seen is None:
        return bad
    for p in seen:
        path = root + "/" + p
        try:
            raw = open(path, "rb").read()
        except OSError:
            bad.append("%s cannot be read" % p)
            continue
        if not p.endswith(".py"):
            if ns_lines_held(p) and raw.split(b"\n", 1)[0] != NS_SHEBANG:
                bad.append("%s: line 1 is not the held shebang %s" % (p, NS_SHEBANG.decode()))
            bad += ns_shell(path, p)
    return bad


SHELL_LINES = {      # per shell helper: its commands (comments and blank lines aside) exactly
    'bin/apko-lock.sh': [
        'set -euo pipefail',
        'PY3=/usr/bin/python3                 # TEST-SUBST',
        '"$PY3" -I -B bin/oci-digest.py lock "$@"',
    ],
    'bin/assemble-image.sh': [
        'set -euo pipefail',
        "HOST_OS=${BASH_VERSINFO[5]}          # TEST-SUBST (the running bash's own build host: no tool, no caller "
        "input)",
        'PY3=/usr/bin/python3                 # TEST-SUBST',
        'SUDO=/usr/bin/sudo                   # TEST-SUBST',
        'UNSHARE=/usr/bin/unshare             # TEST-SUBST',
        'BASHBIN=/bin/bash                    # TEST-SUBST',
        'APKO=/usr/local/bin/apko             # TEST-SUBST (the chain installs it there)',
        'ENVBIN=/usr/bin/env                  # TEST-SUBST',
        'WORKDIR=/work                        # TEST-SUBST (the fixed path the config and the locks name, rule 31)',
        'here_=${BASH_SOURCE[0]%/*}; [ "$here_" != "${BASH_SOURCE[0]}" ] || here_=.   # the script\'s own directory, '
        'no tool',
        'start_=$PWD',
        'cd -P "$here_/.."',
        'root=$PWD',
        '[[ $HOST_OS == *linux* ]] || { echo "assemble-image.sh: refusing to run on $HOST_OS: this script uses sudo," '
        '"unshare and the sealed build tools, which run on Linux only (inside a Linux container or on a GitHub '
        'runner)," "never on the Mac itself" >&2; exit 2; }',
        '[ "$start_" -ef "$root" ] || { echo "assemble-image.sh: assemble-image.sh runs from the repository root '
        '($root)," "not from $start_: the helpers are named by repo-root-relative paths" >&2; exit 2; }',
        '[ $# -eq 12 ] && [ "$1" = --variant ] && [ "$3" = --version ] && [ "$5" = --archive ] && [ "$7" = '
        '--melange-repo ] && [ "$9" = --keyring-dir ] && [ "${11}" = --out ] || { echo "assemble-image.sh: unknown '
        'argument or missing value" >&2; exit 2; }',
        'variant=$2; version=$4; archive=$6; melrepo=$8; keydir=${10}; out=${12}',
        'render=   # empty: a private temporary directory (the test copy sets its own)',
        '[ "$variant" = production ] || [ "$variant" = fips ] || { echo "assemble-image.sh: --variant must be '
        'production or fips" >&2; exit 2; }',
        '[[ $version =~ ^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)(-rc[1-9][0-9]*|-g[0-9a-f]{12})?$ || '
        '$version = 0.0.0-rc.1 ]] || { echo "assemble-image.sh: --version must be X.Y.Z, X.Y.Z-rcN, '
        'X.Y.Z-g<12 lowercase hex>" "or the snapshot version 0.0.0-rc.1 (numbers without leading zeros; '
        'not \'$version\')" >&2; exit 2; }',
        '[[ ${FSCACHE_REVISION:-} =~ ^[0-9a-f]{40}$ ]] || { echo "assemble-image.sh: FSCACHE_REVISION must be the 40 '
        'lowercase hex digits of the commit hash" >&2; exit 2; }',
        'pkg=$("$PY3" -I -B bin/oci-digest.py variant-field "$variant" pkg)',
        'config=$("$PY3" -I -B bin/oci-digest.py variant-field "$variant" config)',
        'baselock=$("$PY3" -I -B bin/oci-digest.py variant-field "$variant" baselock)',
        '"$PY3" -I -B bin/oci-digest.py check-roots "$archive" "$melrepo" "$keydir" "$out" "$render"',
        'archive=$("$PY3" -I -B bin/oci-digest.py abs-dir "$archive")',
        'melrepo=$("$PY3" -I -B bin/oci-digest.py abs-dir "$melrepo")',
        'keydir=$("$PY3" -I -B bin/oci-digest.py abs-dir "$keydir")',
        'baselock=$("$PY3" -I -B bin/oci-digest.py abs-file "$baselock")',
        'config=$("$PY3" -I -B bin/oci-digest.py abs-file "$config")',
        '[ -z "$render" ] || render=$("$PY3" -I -B bin/oci-digest.py abs-file "$render")',
        'apkver=$("$PY3" -I -B bin/oci-digest.py apk-version "$version")',
        '[[ ${SOURCE_DATE_EPOCH:-} =~ ^[0-9]{1,12}$ ]] || { echo "assemble-image.sh: SOURCE_DATE_EPOCH must hold '
        'digits (the commit time, at most 12 digits)" >&2; exit 2; }',
        'build_date=$("$PY3" -I -B bin/oci-digest.py render-date "$SOURCE_DATE_EPOCH" 2>/dev/null) || { echo '
        '"assemble-image.sh: SOURCE_DATE_EPOCH $SOURCE_DATE_EPOCH is not a date" >&2; exit 2; }',
        '"$PY3" -I -B bin/oci-digest.py check-inputs "$archive" "$melrepo" "$keydir" "$out" "$config" "$baselock"',
        '"$PY3" -I -B bin/oci-digest.py check-config "$config" || exit 2',
        'keyrec=build/locks/archive-keys.sha256',
        '[ -f "$keyrec" ] || { echo "assemble-image.sh: the key record $keyrec is missing:" "cannot tell which keys '
        'the keyring directory must hold" >&2; exit 2; }',
        '"$PY3" -I -B bin/oci-digest.py check-keys "$keyrec" "$keydir" || exit 2',
        'idxrec=build/locks/archive-index.sha256',
        '[ -f "$idxrec" ] || { echo "assemble-image.sh: the index record $idxrec is missing:" "cannot tell which '
        'package index the archive must hold" >&2; exit 2; }',
        '"$PY3" -I -B bin/oci-digest.py check-index "$idxrec" "$archive" >/dev/null || exit 2',
        '"$BASHBIN" bin/apko-lock.sh verify-archive --lock "$baselock" --archive "$archive" --index-record "$idxrec" '
        '|| { echo "assemble-image.sh: the archive does not satisfy the base lock $baselock (see above)" >&2; exit 2; '
        '}',
        '"$PY3" -I -B bin/oci-digest.py check-melrepo "$melrepo" "$pkg" "$apkver"',
        '"$PY3" -I -B bin/oci-digest.py check-melrepo "$melrepo" fscache-baselayout "$apkver"',
        'workdir=$WORKDIR',
        'lock=$workdir/.assemble.lock',
        'tmp=$(mktemp -d)',
        'made=()',
        'trap \'rm -rf "$tmp" 2>/dev/null || "$SUDO" rm -rf "$tmp" >/dev/null 2>&1 || true\' EXIT',
        'rdir=$("$PY3" -I -B bin/oci-digest.py prepare-render "$render" "$tmp")',
        'rendered=$rdir/$(basename "$config")',
        '"$PY3" -I -B bin/oci-digest.py render-config "$config" "$rendered" "$apkver" "$version" "$FSCACHE_REVISION" || { echo "assemble-image.sh: '
        'cannot render the config $config" >&2; exit 1; }',
        '"$PY3" -I -B bin/oci-digest.py check-out "$out" "$variant"',
        'mkdir -p "$out"',
        'out=$("$PY3" -I -B bin/oci-digest.py abs-dir "$out")',
        'view=$rdir/archive-view',
        '"$PY3" -I -B bin/oci-digest.py make-view "$idxrec" "$archive" "$view" || exit 2',
        '"$SUDO" mkdir -p "$workdir" || { echo "assemble-image.sh: cannot create $workdir" >&2; exit 2; }',
        '"$SUDO" mkdir "$lock" || { echo "assemble-image.sh: another assembly is in progress" "(could not take '
        '$lock)" >&2; exit 2; }',
        'cleanup() {',
        '  "$SUDO" rm -f "${made[@]}"',
        '  "$SUDO" rmdir "$lock"',
        '  rm -rf "$tmp" 2>/dev/null || "$SUDO" rm -rf "$tmp"',
        '}',
        'trap \'cleanup || true\' EXIT',
        '"$SUDO" ln -sT "$view" "$workdir/archive" || { echo "assemble-image.sh: cannot make the link '
        '$workdir/archive" "(it exists: another assembly?); stopping" >&2; exit 2; }',
        'made+=("$workdir/archive")',
        '"$SUDO" ln -sT "$melrepo" "$workdir/melange-repo" || { echo "assemble-image.sh: cannot make the link" '
        '"$workdir/melange-repo (it exists: another assembly?); stopping" >&2; exit 2; }',
        'made+=("$workdir/melange-repo")',
        '"$SUDO" ln -sT "$keydir" "$workdir/keyring" || { echo "assemble-image.sh: cannot make the link '
        '$workdir/keyring" "(it exists: another assembly?); stopping" >&2; exit 2; }',
        'made+=("$workdir/keyring")',
        'mkdir -p "$tmp/apko-cache"',
        'mapfile -d \'\' -t sealed < <("$PY3" -I -B bin/build-apk-helper.py sealed-env build/sealed-env.json)',
        '[ "${#sealed[@]}" -ge 4 ] || { echo "assemble-image.sh: the sealed environment could not be made" '
        '"(build/sealed-env.json, SOURCE_DATE_EPOCH)" >&2; exit 1; }',
        'full=$tmp/$variant.full.lock.json',
        'cd "$rdir"',
        '"$SUDO" "$ENVBIN" -i "${sealed[@]}" "$UNSHARE" -n "$APKO" lock "$(basename '
        '"$rendered")" --cache-dir "$tmp/apko-cache" --output "$full" >"$tmp/apko.err" 2>&1 && rc=0 || rc=$?',
        'cd "$root"',
        'cat "$tmp/apko.err" >&2',
        '[ "$rc" != 0 ] && grep -Eqi -e \'ENETUNREACH|network is unreachable|dial tcp|no such host|no route to host\' '
        '-e \'connection refused|network request blocked|name resolution|Name or service not known|could not resolve '
        'host\' "$tmp/apko.err" 2>/dev/null && probe=0 || probe=',
        '[ -z "$probe" ] || "$SUDO" "$UNSHARE" -n "$PY3" -I -B bin/net-probe.py >/dev/null 2>&1 || probe=$?',
        '"$PY3" -I -B bin/oci-digest.py apko-verdict lock "$rc" "$probe"',
        '"$BASHBIN" bin/apko-lock.sh compare "$baselock" "$full" --apk "$pkg,fscache-baselayout" || { echo '
        '"assemble-image.sh: the full '
        'lock\'s package entries differ from the base lock (see above);" "not building" >&2; exit 2; }',
        '"$BASHBIN" bin/apko-lock.sh arch-check "$full" || { echo "assemble-image.sh: the full lock resolves '
        'different versions per architecture (see above);" "not building" >&2; exit 2; }',
        '"$BASHBIN" bin/apko-lock.sh verify-archive --lock "$full" --archive "$archive" --melange-repo "$melrepo" '
        '--index-record "$idxrec" || { echo "assemble-image.sh: the full lock does not verify against the archive and '
        'the melange repository" "(see above)" >&2; exit 2; }',
        'cp "$full" "$out/$variant.full.lock.json"',
        'mkdir -p "$tmp/sbom"   # apko renames its SBOMs into --sbom-path and does not create it (real-run finding)',
        'cd "$rdir"',
        '"$SUDO" "$ENVBIN" -i "${sealed[@]}" "$UNSHARE" -n "$APKO" build "$(basename '
        '"$rendered")" "$pkg:$version" "$tmp/$variant.tar" --offline --cache-dir "$tmp/apko-cache" --lockfile "$full" '
        '--vcs=false --sbom-path "$tmp/sbom" --build-date "$build_date" >"$tmp/apko.err" 2>&1 && rc=0 || rc=$?',
        'cd "$root"',
        'cat "$tmp/apko.err" >&2',
        '[ "$rc" != 0 ] && grep -Eqi -e \'ENETUNREACH|network is unreachable|dial tcp|no such host|no route to host\' '
        '-e \'connection refused|network request blocked|name resolution|Name or service not known|could not resolve '
        'host\' "$tmp/apko.err" 2>/dev/null && probe=0 || probe=',
        '[ -z "$probe" ] || "$SUDO" "$UNSHARE" -n "$PY3" -I -B bin/net-probe.py >/dev/null 2>&1 || probe=$?',
        '"$PY3" -I -B bin/oci-digest.py apko-verdict build "$rc" "$probe"',
        '"$PY3" -I -B bin/oci-digest.py unpack "$tmp/$variant.tar" "$out/$variant" "$out/$variant.digest" '
        '"$out/$variant.manifests" || { echo "assemble-image.sh: the image layout is unusable (see above)" >&2; exit '
        '1; }',
        'sbomsrc=$("$PY3" -I -B bin/oci-digest.py pick-sbom "$tmp/sbom")',
        'mkdir -p "$out/$variant-sbom"',
        'cp "$sbomsrc" "$out/$variant-sbom/sbom.json"',
        'echo "assembled $variant $version: $(cat "$out/$variant.digest")"',
    ],
    'bin/build-baselayout-apk.sh': [
        'set -euo pipefail',
        'PY3=/usr/bin/python3            # TEST-SUBST',
        'SUDO=/usr/bin/sudo              # TEST-SUBST',
        'UNSHARE=/usr/bin/unshare        # TEST-SUBST',
        'MELANGE=/usr/local/bin/melange  # TEST-SUBST (the chain installs it there)',
        'ENVBIN=/usr/bin/env             # TEST-SUBST',
        'SEALED_ENV=build/sealed-env.json  # TEST-SUBST',
        'RECIPE=$PWD/build/melange-baselayout.yaml  # TEST-SUBST',
        '[ -f bin/build-baselayout-apk.sh ] && [ -f bin/build-apk-helper.py ] && [ -f build/sealed-env.json ]'
        ' || { echo "build-baselayout-apk.sh: run bin/build-baselayout-apk.sh from the repository root" "(its'
        ' helpers are named by repo-relative paths)" >&2; exit 2; }',
        'root_=$PWD',
        '"$PY3" -I -B bin/build-apk-helper.py baselayout-check-args "$(uname -s)" "$(uname -m)" "$@" >/dev/nu'
        'll',
        'src=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg src "$@")',
        'arch=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg arch "$@")',
        'version=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg version "$@")',
        'apkver=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg apkver "$@")',
        'build_date=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg build-date "$@")',
        'repo=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg repo "$@")',
        'keyring=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg keyring "$@")',
        'mlock=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg melange-lock "$@")',
        'out=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg out "$@")',
        'render=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg render-dir "$@")',
        'apkcache=$("$PY3" -I -B bin/build-apk-helper.py baselayout-arg apk-cache-dir "$@")',
        'assembly_key=$PWD/build/keys/assembly.rsa',
        '[ -f "$assembly_key" ] || { echo "build-baselayout-apk.sh: the committed assembly key $assembly_key '
        'is missing" >&2; exit 2; }',
        '[ -f "$RECIPE" ] || { echo "build-baselayout-apk.sh: recipe not found: $RECIPE" >&2; exit 2; }',
        'recipe=$("$PY3" -I -B bin/build-apk-helper.py abs-file "$RECIPE")',
        'mkdir -p "$out"',
        '[ -z "$render" ] || mkdir -p "$render"',
        'tmp=$(mktemp -d)',
        'trap \'rm -rf "$tmp" 2>/dev/null || "$SUDO" rm -rf "$tmp" >/dev/null 2>&1 || true\' EXIT',
        '"$PY3" -I -B bin/build-apk-helper.py baselayout-source "$src"',
        '"$PY3" -I -B bin/build-apk-helper.py baselayout-facts "$recipe" "$tmp/recipe.facts"',
        'pkg=$(sed -n \'s/^name=//p\' "$tmp/recipe.facts")',
        'sed -n \'s/^pin=//p\' "$tmp/recipe.facts" >"$tmp/pins"',
        'missing=$(grep -Fxv -f "$mlock" "$tmp/pins" | head -n 1 || true)',
        '[ -z "$missing" ] || { echo "build-baselayout-apk.sh: the recipe pins $missing but the melange lock '
        '$mlock does not" "have it; the recipe and the lock must agree" >&2; exit 2; }',
        'extra=$(grep -v \'^$\' "$mlock" | grep -Fxv -f "$tmp/pins" || true)',
        '[ -z "$extra" ] || { echo "build-baselayout-apk.sh: the melange lock $mlock has lines the recipe doe'
        's not pin" "($(printf \'%s\' "$extra" | head -n 3 | tr \'\\n\' \' \')): the recipe and the lock must agree '
        'both ways" >&2; exit 2; }',
        'rdir=${render:-$tmp/render}; mkdir -p "$rdir"',
        'rendered=$rdir/$(basename "$recipe")',
        'sed "s/@VERSION@/$apkver/g" "$recipe" >"$rendered"',
        'mkdir -p "$tmp/cache"',
        'margs=(build "$(basename "$rendered")" --arch "$arch" --runner bubblewrap --namespace fosterstack',
        '  --signing-key "$assembly_key"',
        '  --keyring-append "$keyring" --repository-append "$repo" --build-date "$build_date"',
        '  --cache-dir "$tmp/cache" --source-dir "$src" --out-dir "$out")',
        '[ -z "$apkcache" ] || margs+=(--apk-cache-dir "$apkcache")',
        'melange_bin=$MELANGE; [ -x "$melange_bin" ] || { echo "build-baselayout-apk.sh: melange is not insta'
        'lled (the chain installs it before this step)" >&2; exit 1; }',
        'mapfile -d \'\' -t sealed < <("$PY3" -I -B bin/build-apk-helper.py sealed-env "$SEALED_ENV")',
        '[ "${#sealed[@]}" -ge 4 ] || { echo "build-baselayout-apk.sh: the sealed environment could not be ma'
        'de" "(build/sealed-env.json, SOURCE_DATE_EPOCH)" >&2; exit 1; }',
        'call=("$ENVBIN" -i "${sealed[@]}" "$UNSHARE" -n "$melange_bin" "${margs[@]}")',
        'why=$("$PY3" -I -B bin/build-apk-helper.py sealed-call --sealed-env "$SEALED_ENV" "${call[@]}" 2>&1)'
        ' || { echo "build-baselayout-apk.sh: refusing the melange call: $why" >&2; exit 2; }',
        '"$SUDO" sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 ||',
        '  echo "build-baselayout-apk.sh: warning: could not relax kernel.apparmor_restrict_unprivileged_user'
        'ns" "(not needed off Ubuntu 24.04)" >&2',
        'cd "$rdir"',
        '"$SUDO" "${call[@]}" 2>"$tmp/melange.err" && rc=0 || rc=$?',
        'cd "$root_"',
        'cat "$tmp/melange.err" >&2',
        'probe=',
        '[ "$rc" != 0 ] && grep -Eqi -e \'ENETUNREACH|network is unreachable|dial tcp|no such host|name resolu'
        'tion\' -e \'Name or service not known|could not resolve host\' "$tmp/melange.err" 2>/dev/null && probe='
        '0 || probe=',
        '[ -z "$probe" ] || "$SUDO" "$UNSHARE" -n "$PY3" -I -B bin/net-probe.py >/dev/null 2>&1 || probe=$?',
        '"$PY3" -I -B bin/build-apk-helper.py melange-verdict "$rc" "$probe"',
        'apk=$out/$arch/$pkg-$apkver-r0.apk',
        '[ -f "$apk" ] || { echo "build-baselayout-apk.sh: melange did not produce $apk" >&2; exit 1; }',
        'signer=$("$PY3" -I -B bin/apk-tool.py signer "$apk") || { echo "build-baselayout-apk.sh: cannot read'
        ' the signer of $apk" >&2; exit 1; }',
        '[ "$signer" = assembly.rsa.pub ] || { echo "build-baselayout-apk.sh: $apk is signed by \'$signer\', no'
        't assembly.rsa.pub:" "the assembly key is the only build signer" >&2; exit 1; }',
        '"$PY3" -I -B bin/apk-tool.py verify "$apk" build/keys/assembly.rsa.pub >/dev/null || { echo "build-b'
        'aselayout-apk.sh: the signature of $apk does not verify against the committed" "build/keys/assembly.'
        'rsa.pub: the apk is not signed with the assembly key" >&2; exit 1; }',
        '"$PY3" -I -B bin/apk-tool.py cat "$apk" etc/group | cmp -s - "$src/build/baselayout/etc/group" || { '
        'echo "build-baselayout-apk.sh: etc/group in $apk differs from build/baselayout/etc/group" >&2; exit '
        '1; }',
        '"$PY3" -I -B bin/apk-tool.py cat "$apk" etc/hosts | cmp -s - "$src/build/baselayout/etc/hosts" || { '
        'echo "build-baselayout-apk.sh: etc/hosts in $apk differs from build/baselayout/etc/hosts" >&2; exit '
        '1; }',
        '"$PY3" -I -B bin/apk-tool.py cat "$apk" etc/nsswitch.conf | cmp -s - "$src/build/baselayout/etc/nssw'
        'itch.conf" || { echo "build-baselayout-apk.sh: etc/nsswitch.conf in $apk differs from the source" "b'
        'uild/baselayout/etc/nsswitch.conf" >&2; exit 1; }',
        '"$PY3" -I -B bin/apk-tool.py cat "$apk" etc/os-release | cmp -s - "$src/build/baselayout/etc/os-rele'
        'ase" || { echo "build-baselayout-apk.sh: etc/os-release in $apk differs from the source" "build/base'
        'layout/etc/os-release" >&2; exit 1; }',
        '"$PY3" -I -B bin/apk-tool.py cat "$apk" etc/passwd | cmp -s - "$src/build/baselayout/etc/passwd" || '
        '{ echo "build-baselayout-apk.sh: etc/passwd in $apk differs from build/baselayout/etc/passwd" >&2; e'
        'xit 1; }',
        '"$PY3" -I -B bin/apk-tool.py cat "$apk" etc/protocols | cmp -s - "$src/build/baselayout/etc/protocol'
        's" || { echo "build-baselayout-apk.sh: etc/protocols in $apk differs from build/baselayout/etc/proto'
        'cols" >&2; exit 1; }',
        '"$PY3" -I -B bin/apk-tool.py cat "$apk" etc/services | cmp -s - "$src/build/baselayout/etc/services"'
        ' || { echo "build-baselayout-apk.sh: etc/services in $apk differs from build/baselayout/etc/services'
        '" >&2; exit 1; }',
        '"$PY3" -I -B bin/apk-tool.py members "$apk" >"$tmp/members.raw" || { echo "build-baselayout-apk.sh: '
        'cannot list the entries of $apk" >&2; exit 1; }',
        'LC_ALL=C sort "$tmp/members.raw" >"$tmp/members"',
        'sed "s/@VERSION@/$apkver/g" "$src/build/baselayout/members.txt" | LC_ALL=C sort >"$tmp/members.want"',
        'if ! cmp -s "$tmp/members" "$tmp/members.want"; then',
        '  first=$(grep -m1 -Fxv -f "$tmp/members.want" "$tmp/members" || true)',
        '  if [ -z "$first" ]; then',
        '    first=$(grep -m1 -Fxv -f "$tmp/members" "$tmp/members.want" || true)',
        '  fi',
        '  echo "build-baselayout-apk.sh: the entries of $apk differ from build/baselayout/members.txt, first'
        ' at: ${first:-a repeated line}" >&2',
        '  exit 1',
        'fi',
        '"$PY3" -I -B bin/apk-tool.py inputs-manifest --apk "$apk" --melange-lock "$mlock" --out "$out/inputs'
        '-manifest-baselayout.json" || { echo "build-baselayout-apk.sh: the inputs manifest could not be made'
        ' (see above)" >&2; exit 1; }',
        'echo "built $apk"',
    ],
    'bin/build-apk.sh': [
        'set -euo pipefail',
        'PY3=/usr/bin/python3            # TEST-SUBST',
        'GIT=/usr/bin/git                # TEST-SUBST',
        'SUDO=/usr/bin/sudo              # TEST-SUBST',
        'UNSHARE=/usr/bin/unshare        # TEST-SUBST',
        'MELANGE=/usr/local/bin/melange  # TEST-SUBST (the chain installs it there)',
        'GO_TOOL=/usr/local/bin/fscache-go/bin/go  # TEST-SUBST (bin/install-scanner.sh go puts the pinned toolchain '
        'there)',
        'SHA256SUM=/usr/bin/sha256sum    # TEST-SUBST',
        'ENVBIN=/usr/bin/env             # TEST-SUBST',
        'SEALED_ENV=build/sealed-env.json  # TEST-SUBST',
        'RECIPE_STANDARD=$PWD/build/melange.yaml  # TEST-SUBST',
        'RECIPE_FIPS=$PWD/build/melange-fips.yaml  # TEST-SUBST',
        'FIPS_MODULE=$PWD/build/locks/fips-module.txt  # TEST-SUBST (the module the FIPS build uses; the daily '
        'refresh sets it)',
        '[ -f bin/build-apk.sh ] && [ -f bin/build-apk-helper.py ] && [ -f build/sealed-env.json ] || { echo '
        '"build-apk.sh: run bin/build-apk.sh from the repository root" "(its helpers are named by repo-relative '
        'paths)" >&2; exit 2; }',
        'root_=$PWD',
        'mode=$("$PY3" -I -B bin/build-apk-helper.py check-args "$(uname -s)" "$(uname -m)" "$@")',
        'src=$("$PY3" -I -B bin/build-apk-helper.py arg src "$@")',
        '[ "$mode" != sde ] || "$GIT" -C "$src" log -1 --format=%ct 2>/dev/null | grep -E \'^[0-9]+$\' || { echo '
        '"build-apk.sh: $src has no git history" >&2; exit 2; }',
        '[ "$mode" != sde ] || exit 0',
        'variant=$("$PY3" -I -B bin/build-apk-helper.py arg variant "$@")',
        'arch=$("$PY3" -I -B bin/build-apk-helper.py arg arch "$@")',
        'goarch=$("$PY3" -I -B bin/build-apk-helper.py arg goarch "$@")',
        'version=$("$PY3" -I -B bin/build-apk-helper.py arg version "$@")',
        'apkver=$("$PY3" -I -B bin/build-apk-helper.py arg apkver "$@")',
        'build_date=$("$PY3" -I -B bin/build-apk-helper.py arg build-date "$@")',
        'repo=$("$PY3" -I -B bin/build-apk-helper.py arg repo "$@")',
        'keyring=$("$PY3" -I -B bin/build-apk-helper.py arg keyring "$@")',
        'goarch_dir=$("$PY3" -I -B bin/build-apk-helper.py arg go-archive "$@")',
        'mlock=$("$PY3" -I -B bin/build-apk-helper.py arg melange-lock "$@")',
        'out=$("$PY3" -I -B bin/build-apk-helper.py arg out "$@")',
        'render=$("$PY3" -I -B bin/build-apk-helper.py arg render-dir "$@")',
        'apkcache=$("$PY3" -I -B bin/build-apk-helper.py arg apk-cache-dir "$@")',
        'assembly_key=$PWD/build/keys/assembly.rsa',
        '[ -f "$assembly_key" ] || { echo "build-apk.sh: the committed assembly key $assembly_key is missing" >&2; '
        'exit 2; }',
        'if [ "$variant" = fips ]; then recipe=$RECIPE_FIPS; else recipe=$RECIPE_STANDARD; fi',
        '[ -f "$recipe" ] || { echo "build-apk.sh: recipe not found: $recipe" >&2; exit 2; }',
        'recipe=$("$PY3" -I -B bin/build-apk-helper.py abs-file "$recipe")',
        'mkdir -p "$out"',
        '[ -z "$render" ] || mkdir -p "$render"',
        'tmp=$(mktemp -d)',
        'trap \'rm -rf "$tmp" 2>/dev/null || "$SUDO" rm -rf "$tmp" >/dev/null 2>&1 || true\' EXIT',
        '"$PY3" -I -B bin/build-apk-helper.py recipe-facts "$recipe" "$goarch" "$tmp/recipe.facts" || { echo '
        '"build-apk.sh: cannot read the recipe $recipe" >&2; exit 2; }',
        'pkg=$(sed -n \'s/^name=//p\' "$tmp/recipe.facts")',
        'gofile=$(sed -n \'s/^file=//p\' "$tmp/recipe.facts")',
        'gosha=$(sed -n \'s/^sha=//p\' "$tmp/recipe.facts")',
        '[ -f "$goarch_dir/$gofile" ] || { echo "build-apk.sh: the Go archive $goarch_dir has no $gofile" "(rule 12: '
        'Go comes from the archive)" >&2; exit 2; }',
        '[ -x "$SHA256SUM" ] || { echo "build-apk.sh: sha256sum is not installed at $SHA256SUM" >&2; exit 1; }',
        'mkdir -p "$tmp/cache"; cp "$goarch_dir/$gofile" "$tmp/cache/go-archive"',
        'got=$("$SHA256SUM" "$tmp/cache/go-archive" | cut -d\' \' -f1)',
        '[ "$got" = "$gosha" ] || { echo "build-apk.sh: sha256 checksum of $gofile ($got) differs from the recipe\'s '
        'pin ($gosha)" >&2; exit 2; }',
        'sed -n \'s/^pin=//p\' "$tmp/recipe.facts" >"$tmp/pins"',
        'missing=$(grep -Fxv -f "$mlock" "$tmp/pins" | head -n 1 || true)',
        '[ -z "$missing" ] || { echo "build-apk.sh: the recipe pins $missing but the melange lock $mlock does not '
        'have it;" "the recipe and the lock must agree" >&2; exit 2; }',
        'extra=$(grep -v \'^$\' "$mlock" | grep -Fxv -f "$tmp/pins" || true)',
        '[ -z "$extra" ] || { echo "build-apk.sh: the melange lock $mlock has lines the recipe does not pin" '
        '"($(printf \'%s\' "$extra" | head -n 3 | tr \'\\n\' \' \')): the recipe and the lock must agree both ways" '
        '>&2; exit 2; }',
        'rdir=${render:-$tmp/render}; mkdir -p "$rdir"',
        'rendered=$rdir/$(basename "$recipe")',
        'sed "s/@VERSION@/$apkver/g" "$recipe" >"$rendered"',
        'mv "$tmp/cache/go-archive" "$tmp/cache/sha256:$gosha"',
        'excl=$("$GIT" -C "$src" rev-parse --path-format=absolute --git-path info/exclude 2>/dev/null) || { echo '
        '"build-apk.sh: cannot locate the exclude file of $src (git rev-parse failed)" >&2; exit 1; }',
        'exdir=${excl%/*}',
        'mkdir -p "$exdir" 2>/dev/null || true   # a checkout made with an empty template has no info/ directory',
        '"$PY3" -I -B bin/build-apk-helper.py exclude-file "$excl" "$exdir"',
        'margs=(build "$(basename "$rendered")" --arch "$arch" --runner bubblewrap --namespace fosterstack',
        '  --signing-key "$assembly_key"',
        '  --keyring-append "$keyring" --repository-append "$repo" --build-date "$build_date"',
        '  --cache-dir "$tmp/cache" --source-dir "$src" --out-dir "$out")',
        '[ -z "$apkcache" ] || margs+=(--apk-cache-dir "$apkcache")',
        'melange_bin=$MELANGE; [ -x "$melange_bin" ] || { echo "build-apk.sh: melange is not installed (the chain '
        'installs it before this step)" >&2; exit 1; }',
        'mapfile -d \'\' -t sealed < <("$PY3" -I -B bin/build-apk-helper.py sealed-env "$SEALED_ENV")',
        '[ "${#sealed[@]}" -ge 4 ] || { echo "build-apk.sh: the sealed environment could not be made" '
        '"(build/sealed-env.json, SOURCE_DATE_EPOCH)" >&2; exit 1; }',
        'call=("$ENVBIN" -i "${sealed[@]}" "$UNSHARE" -n "$melange_bin" "${margs[@]}")',
        'why=$("$PY3" -I -B bin/build-apk-helper.py sealed-call --sealed-env "$SEALED_ENV" "${call[@]}" 2>&1) || { '
        'echo "build-apk.sh: refusing the melange call: $why" >&2; exit 2; }',
        '"$SUDO" sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 ||',
        '  echo "build-apk.sh: warning: could not relax kernel.apparmor_restrict_unprivileged_userns" "(not needed '
        'off Ubuntu 24.04)" >&2',
        'cd "$rdir"',
        '"$SUDO" "${call[@]}" 2>"$tmp/melange.err" && rc=0 || rc=$?',
        'cd "$root_"',
        'cat "$tmp/melange.err" >&2',
        'probe=',
        '[ "$rc" != 0 ] && grep -Eqi -e \'ENETUNREACH|network is unreachable|dial tcp|no such host|name resolution\' '
        '-e \'Name or service not known|could not resolve host\' "$tmp/melange.err" 2>/dev/null && probe=0 || probe=',
        '[ -z "$probe" ] || "$SUDO" "$UNSHARE" -n "$PY3" -I -B bin/net-probe.py >/dev/null 2>&1 || probe=$?',
        '"$PY3" -I -B bin/build-apk-helper.py melange-verdict "$rc" "$probe"',
        'apk=$out/$arch/$pkg-$apkver-r0.apk',
        'vsfx=; [ "$variant" = fips ] && vsfx=-fips   # standard and fips build into ONE --out: the fips files must '
        'not overwrite',
        '[ -f "$apk" ] || { echo "build-apk.sh: melange did not produce $apk" >&2; exit 1; }',
        'signer=$("$PY3" -I -B bin/apk-tool.py signer "$apk") || { echo "build-apk.sh: cannot read the signer of '
        '$apk" >&2; exit 1; }',
        '[ "$signer" = assembly.rsa.pub ] || { echo "build-apk.sh: $apk is signed by \'$signer\', not '
        'assembly.rsa.pub:" "the assembly key is the only build signer" >&2; exit 1; }',
        '"$PY3" -I -B bin/apk-tool.py verify "$apk" build/keys/assembly.rsa.pub >/dev/null || { echo "build-apk.sh: '
        'the signature of $apk does not verify against the committed build/keys/assembly.rsa.pub:" "the apk is not '
        'signed with the assembly key" >&2; exit 1; }',
        '"$PY3" -I -B bin/apk-tool.py cat "$apk" usr/share/fscache/buildinfo.txt >"$tmp/buildinfo.txt" || { echo '
        '"build-apk.sh: $apk has no usr/share/fscache/buildinfo.txt" >&2; exit 1; }',
        '"$PY3" -I -B bin/build-apk-helper.py check-buildinfo "$tmp/buildinfo.txt" "$version"',
        'headrev=$("$GIT" -C "$src" rev-parse HEAD 2>/dev/null) || { echo "build-apk.sh: cannot read the source HEAD '
        'of $src" >&2; exit 1; }',
        '"$PY3" -I -B bin/build-apk-helper.py check-revision "$tmp/buildinfo.txt" "$headrev" "$variant" "$FIPS_MODULE"',
        '"$PY3" -I -B bin/apk-tool.py cat "$apk" usr/bin/fscache >"$tmp/fscache.bin" || { echo "build-apk.sh: $apk '
        'has no usr/bin/fscache" >&2; exit 1; }',
        'gorc=127; gov=',
        '[ ! -x "$GO_TOOL" ] || gorc=0',
        '[ "$gorc" != 0 ] || gov=$("$ENVBIN" GOTOOLCHAIN=local GOFLAGS= GOENV=off "$GO_TOOL" version -m '
        '"$tmp/fscache.bin" 2>"$tmp/go.err") || gorc=$?',
        'printf \'%s\\n\' "$gov" >"$tmp/go.out"',
        '"$PY3" -I -B bin/build-apk-helper.py go-verdict "$gorc" "$tmp/go.out" "$tmp/buildinfo.txt" "$tmp/go.err"',
        '"$PY3" -I -B bin/go-module-sbom.py --modules "$src/vendor/modules.txt" --provenance '
        '"$src/dependency-provenance.json" --buildinfo "$tmp/buildinfo.txt" --name '
        '"$pkg" --version "$apkver" --out "$out/fscache-modules$vsfx.spdx.json" || { echo "build-apk.sh: the Go module list does not match the binary '
        '(see above)" >&2; exit 1; }',
        '"$PY3" -I -B bin/apk-tool.py inputs-manifest --apk "$apk" --melange-lock "$mlock" --out '
        '"$out/inputs-manifest$vsfx.json" || { echo "build-apk.sh: the inputs manifest could not be made (see above)" '
        '>&2; exit 1; }',
        'echo "built $apk"',
    ],
    'bin/build-stage-refuse-mode.sh': [
        'set -euo pipefail',
        'case "${1-}" in',
        '  release|snapshot) ;;',
        '  *) echo "::error::mode must be release or snapshot" >&2; exit 1 ;;',
        'esac',
    ],
    'bin/dependabot-reviewer-version.sh': [
        'set -euo pipefail',
        'files=(',
        '  bin/dependabot-reviewer.py',
        '  .github/policy/dependabot-reviewer-prompt.txt',
        '  .github/policy/required-checks.json',
        ')',
        'if [ "${1:-}" = --files ]; then printf \'%s\\n\' "${files[@]}"; exit 0; fi',
        'cd "${1:-.}"',
        'sha256sum "${files[@]}" | sha256sum | cut -d\' \' -f1',
    ],
}


# ---- release.yml --------------------------------------------------------------------------------------------------------------------
# REQ-REL-017 (v0.4 piece 8): release.yml starts on the push of the owner's signed tag vX.Y.Z and on workflow_call (the snapshot callers); nothing else. Its jobs are
# verify, build-apk, build-assemble, sign, hostile-verify, hostile-verdict, check-govulncheck, check, sign-check, compare, release-verify, release, merge, live-test-release and
# release-failed, plus rebuild-apk and rebuild-assemble that run in snapshot mode only. Each chain job has its exact needs, permissions, environment and if.
NOT_SNAPSHOT = "inputs.mode != 'snapshot'"
GUARD_S = ("inputs.mode != 'snapshot' && github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') && "
           "startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository))")      # guard S: a v* tag push of release.yml itself, never in snapshot mode or under a workflow_call
SIGN_IF = "${{ %s }}" % GUARD_S                                                    # sign, sign-check
AFTER_IF = SIGN_IF                                                                 # release: exactly guard S, as the sign jobs
VERIFY_IF = "${{ inputs.mode != 'snapshot' && github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') }}"     # verify runs on a tag push only, never on the hotfix dispatch (REQ-REL-018-AC10)
CHECK_IF = "${{ inputs.mode != 'snapshot' }}"                                     # verify, check-govulncheck and check: no tag, nothing to verify, in a snapshot call
REBUILD_IF = "${{ inputs.mode == 'snapshot' }}"                                   # rebuild-apk and rebuild-assemble run in snapshot mode only (REQ-REL-017-AC11)
# an `if` the spec states by what it must say, not by its exact text: (substrings it must hold, substrings it must not hold). No branch and no dry run starts a release.
NO_BRANCH = ("refs/heads", "dry-run", "schedule", "workflow_dispatch")
# build-apk needs nothing (REQ-REL-017-AC2 as amended: GitHub skips every job after a skipped job and verify is skipped in snapshot mode, so Build runs beside verify): it runs in snapshot mode and on a tag
BUILD_APK_IF = (("inputs.mode == 'snapshot'", "startsWith(github.ref, 'refs/tags/v')"), NO_BRANCH + ("needs.", "always()", "cancelled()"))
MERGE_IF = ((NOT_SNAPSHOT, "github.event_name == 'push'", "startsWith(github.ref, 'refs/tags/v')"), NO_BRANCH)
RELEASE_FAILED_IF = ((NOT_SNAPSHOT, "always()", "contains(needs.*.result, 'failure')", "needs.release.result == 'cancelled'", "startsWith(github.ref, 'refs/tags/v')"), tuple(x for x in NO_BRANCH if x != "workflow_dispatch"))   # it also opens the issue for a failed hotfix start (REQ-REL-018-AC11)
# the hotfix start (REQ-REL-018-AC1..AC3): its three jobs run on the dispatch from main only; their wiring is judged in detail by bin/release-workflow-wiring-test.sh
HOTFIX_IF = (("github.event_name == 'workflow_dispatch'", "github.ref == 'refs/heads/main'", "startsWith(github.workflow_ref, format('{0}/.github/workflows/release.yml@', github.repository)"), ())
LIVE_TEST_FINAL_IF = ((NOT_SNAPSHOT, "startsWith(github.ref, 'refs/tags/v')", "!contains(github.ref_name, '-rc')"), NO_BRANCH)
PERM_READ = {"contents": "read"}
SIGN_PERMISSIONS = {"contents": "read", "id-token": "write"}
SIGN_JOBS = ("sign", "sign-check")      # the only jobs in the environment sign and the only chain jobs with id-token write and the KMS role (REQ-REL-017-AC11)
TAG_PATH = ["verify", "build-apk", "build-assemble", "sign", "hostile-verify", "hostile-verdict", "check-govulncheck", "check", "sign-check", "compare", "scan", "release-verify", "release", "merge",
            "live-test-release", "release-failed"]      # REQ-REL-017-AC2
SNAPSHOT_ONLY = ["rebuild-apk", "rebuild-assemble"]
CHAIN_SPEC = {   # job -> exact needs, permissions, if and environment
    "verify": dict(needs=[], perm={"contents": "read", "checks": "read", "packages": "read"}, if_=VERIFY_IF, env=None),
    "build-apk": dict(needs=[], perm=PERM_READ, if_=BUILD_APK_IF, env=None),
    "build-assemble": dict(needs=["build-apk"], perm=PERM_READ, if_=None, env=None),
    "sign": dict(needs=["build-assemble", "compare", "scan", "verify"], perm=SIGN_PERMISSIONS, if_=SIGN_IF, env="sign"),
    "rebuild-apk": dict(needs=["build-assemble"], perm=PERM_READ, if_=REBUILD_IF, env=None),
    "rebuild-assemble": dict(needs=["rebuild-apk"], perm=PERM_READ, if_=REBUILD_IF, env=None),
    "check-govulncheck": dict(needs=["verify"], perm=PERM_READ, if_=CHECK_IF, env=None),
    "check": dict(needs=["build-assemble", "check-govulncheck"], perm=PERM_READ, if_=CHECK_IF, env=None),
    "sign-check": dict(needs=["build-assemble", "check", "sign"], perm=SIGN_PERMISSIONS, if_=SIGN_IF, env="sign"),
    "compare": dict(needs=["build-assemble", "verify"], perm=PERM_READ, if_=None, env=None),
    "release-verify": dict(needs=["compare", "sign", "sign-check"], perm=PERM_READ, if_=None, env=None),
    "release": dict(needs=["compare", "hostile-verdict", "release-verify", "verify"], perm={"contents": "write", "packages": "write"}, if_=AFTER_IF, env="release"),      # no id-token and no KMS role: every signature it pushes was made by sign-check, and release-sign checks each one before it is used
}
CHAIN = sorted(CHAIN_SPEC)
RELEASE_CONCURRENCY_LINE = re.compile(r"(?m)^  release:\n(?:    .*\n|\n)*?    concurrency:\n      group: release-publish\n      cancel-in-progress: false\n")
STATUS_FUNCTION = re.compile(r"always\(\)|cancelled\(\)|failure\(\)|success\(\)")     # a status function in a chain job's if lets it run after a failed predecessor

# The jobs of release.yml that are not chain jobs, each a finite spec: its exact permissions, whether it may name `environment: agent` and `secrets.`
# (the auditor App's secrets live in that environment), and the exact `needs` / `if` where they matter. merge is the one job with the auditor App's token
# (REQ-REL-017-AC15); the hostile-* jobs are PR 1's proof (contents: read, no environment, no secrets). Anything else is a way to publish around Compare or Check.
# The jobs decide, sign-tag, cut, patch-notes, patch-failed, sign-rebuild, release-compare, persona-uat-rc and persona-uat-compliance are gone (REQ-REL-017-AC11): the
# hotfix flow replaces the automatic patch release (v0.4 piece 9), Release no longer rebuilds, and the personas run in Promote and CI.
REMOVED_JOBS = ("decide", "patch-notes", "patch-failed", "sign-rebuild", "release-compare", "persona-uat-rc", "persona-uat-compliance")
# The live-test environment's Docker Hub credentials (REQ-SCAN-012-AC1, amended on the advisor reading of Oct 17): the test user and its push token (an organization access token
# scoped to the test repository only) and the read-only Scout token with its user; the same four in the live-test job, nothing else
LIVE_TEST_SECRETS = {"DOCKERHUB_USERNAME", "DOCKERHUB_TEST_USERNAME", "DOCKERHUB_TEST_PUSH_TOKEN", "DOCKERHUB_SCOUT_TOKEN"}
SCAN_SECRETS = {"DOCKERHUB_USERNAME", "DOCKERHUB_SCOUT_TOKEN"}      # the release scan job: the read-only Scout token and its user, nothing else (REQ-REL-017-AC18)
MERGE_SECRETS = {"AUDITOR_APP_ID", "AUDITOR_APP_PRIVATE_KEY"}      # the auditor App's id and key, in the environment agent (cut)
RELEASE_MERGE_SECRETS = {"RELEASE_MERGE_APP_ID", "RELEASE_MERGE_APP_PRIVATE_KEY"}      # the release-merge App's id and key, in the environment release-merge (merge alone)
# The secrets context in any spelling (secrets.X, secrets['X'], toJSON(secrets), secrets ['X']): the word itself, not the dotted form only.
# Contexts are case-insensitive and an expression may span lines or hold tabs, so every DECODED string of the job (keys too) is searched, never its JSON text.
SECRETS_CONTEXT = re.compile(r"\bsecrets\b", re.IGNORECASE)


def names_other_secrets(obj, allowed):
    """names_secrets, except for the dotted form secrets.NAME with NAME in `allowed`: every other spelling of the secrets context still counts"""
    if isinstance(obj, str):
        return bool(SECRETS_CONTEXT.search(re.sub(r"\bsecrets\.(\w+)", lambda m: "" if m.group(1) in allowed else m.group(0), obj, flags=re.IGNORECASE)))
    if isinstance(obj, dict):
        return any(names_other_secrets(k, allowed) or names_other_secrets(v, allowed) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(names_other_secrets(v, allowed) for v in obj)
    return False


def names_secrets(obj):
    if isinstance(obj, str):
        return bool(SECRETS_CONTEXT.search(obj))
    if isinstance(obj, dict):
        return any(names_secrets(k) or names_secrets(v) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(names_secrets(v) for v in obj)
    return False
NON_CHAIN = {
    # merge: needs release and verify; the environment agent (the auditor App's secrets), contents read, no identity token, no key, no registry credential (REQ-REL-017-AC15)
    "merge": {"perm": {"contents": "read"}, "agent": True, "environment": "release-merge", "secrets": RELEASE_MERGE_SECRETS, "needs": ["release", "verify"], "if": MERGE_IF},
    # scan (REQ-REL-017-AC18): Inspector, Docker Scout and Google scan the images compare has proven equal to the candidate; sign needs it. Environment agent (the Docker Hub read token and the Google
    # scanner identity live there), contents read and id-token write for the AWS Inspector role and Google's federation only, no key of the release, no environment sign, the two Scout secrets and no others.
    "scan": {"perm": {"contents": "read", "id-token": "write"}, "agent": True, "secrets": SCAN_SECRETS, "needs": ["build-assemble", "compare"], "if": CHECK_IF},
    # release-failed opens one issue when a job of the tag path failed or release was cancelled (REQ-REL-017-AC16); it needs every job of the tag path
    "release-failed": {"perm": {"contents": "read", "issues": "write"}, "agent": False, "needs": [j for j in TAG_PATH if j != "release-failed"], "if": RELEASE_FAILED_IF, "plus_hotfix": True},
    "hotfix-check": {"perm": {"contents": "read", "checks": "read", "packages": "read"}, "agent": False, "needs": [], "if": HOTFIX_IF},
    "sign-tag": {"perm": {"contents": "read", "id-token": "write"}, "agent": False, "env": "sign", "needs": ["hotfix-check"], "if": HOTFIX_IF, "kms": True},
    "cut": {"perm": {"contents": "read"}, "agent": True, "secrets": MERGE_SECRETS, "needs": ["hotfix-check", "sign-tag"], "if": HOTFIX_IF},
    # The rule-12 live test of our VEX files (REQ-SCAN-012): federated into the dedicated live-test accounts only (environment live-test, whose trust names nothing
    # else), after Release on a final tag; it publishes nothing, holds no secrets but the live-test environment's four Docker Hub test credentials (LIVE_TEST_SECRETS).
    # It stays in release.yml, guarded off in snapshot mode and under workflow_call, in its own environment with the identity token for its own federations only (ruling 8), never the KMS role.
    # REQ-REL-017-AC11 says the only jobs with id-token write are sign and sign-check, but the spec also keeps live-test-release (it is in the job list of AC2); the reading
    # of the advisor is that its own federation in the environment live-test stays (an ambiguity of the spec, reported).
    "live-test-release": {"perm": {"contents": "read", "id-token": "write"}, "agent": False, "env": "live-test", "needs": ["release"], "if": LIVE_TEST_FINAL_IF, "secrets": LIVE_TEST_SECRETS},
}
HOSTILE = {"perm": {"contents": "read"}, "agent": False}


def needs_of(job):
    needs = job.get("needs")
    return [] if needs is None else ([needs] if isinstance(needs, str) else list(needs))


class _NoDuplicateKeys(yaml.BaseLoader):
    """A YAML loader keeps the LAST of two equal mapping keys, so a first, wider definition of a job (or of a key inside one) would be invisible to the specs
    below. Every mapping key is unique or the file is refused (fail closed)."""
    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, "duplicate mapping key %r" % (key,), key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def if_problem(name, job, want):
    """The `if` of a job against its spec: None (no if), an exact text, or (substrings it must hold, substrings it must not hold)."""
    got = job.get("if")
    if want is None or isinstance(want, str):
        if got == want:
            return None
        return "%s must carry %s, got %r%s" % (name, "exactly the if %s" % want if want else "no if (it runs after its needs)", got,
                " (a status function such as always() or !cancelled() lets a job run after a failed predecessor)" if want is None and STATUS_FUNCTION.search(str(got or "")) else "")
    must, never = want
    text = got if isinstance(got, str) else ""
    missing = [m for m in must if m not in text]
    forbidden = [m for m in never if m in text]
    if missing or forbidden or not isinstance(got, str):
        return "%s's if must hold %s and none of %s, got %r" % (name, list(must), list(never), got)
    return None


UNPINNED_USES = re.compile(r"@[0-9a-f]{40}$")
TOOL_INSTALL = re.compile(r"\b(apt-get|apt|brew|pip3?|npm|yarn|go install|cargo install|gem install|snap|install-scanner\.sh|install-build-tools\.sh)\b|\bcurl\b|\bwget\b")


def steps_problems(name, job):
    """REQ-REL-017-AC17: verify, compare and merge install no tool (git, gh, jq, skopeo and python3 as the runner has them), pin every action to a full commit hash, and sign nothing keylessly."""
    bad = []
    for st in job.get("steps") or []:
        if "uses" in st and not UNPINNED_USES.search(st["uses"]):
            bad.append("%s: the action %s is not pinned to a full commit hash" % (name, st["uses"]))
        run = st.get("run") or ""
        if TOOL_INSTALL.search(run):
            bad.append("%s: a step installs a tool (%s): it uses git, gh, jq, skopeo and python3 as the runner has them" % (name, TOOL_INSTALL.search(run).group(0)))
        if re.search(r"cosign|sigstore|\bkeyless\b|COSIGN_EXPERIMENTAL", run + json.dumps(st.get("with") or {})):
            bad.append("%s: a step signs or names signing (no step of it signs keylessly)" % name)
    return bad


def graph(path):
    raw_text = read_exact(path)
    try:
        d = yaml.load(raw_text, Loader=_NoDuplicateKeys)
    except yaml.YAMLError as e:
        return ["%s cannot be read as a workflow: %s" % (path, str(e).replace("\n", " ")[:160])]
    jobs, bad = d.get("jobs") or {}, []
    if d.get("permissions") != {}:
        bad.append("workflow-level permissions must be empty, permissions: {} (every job declares its own), got %s" % d.get("permissions"))
    # REQ-REL-017-AC1: the push of a tag v*.*.* is the only event that starts a release; workflow_call stays for the snapshot callers: no branch push, no schedule, no workflow_dispatch
    on = d.get("on")
    # and, since REQ-REL-018-AC1, the one workflow_dispatch of the hotfix start with exactly one input, branch (the jobs it runs are judged by bin/release-workflow-wiring-test.sh)
    wd_ok = not isinstance(on, dict) or "workflow_dispatch" not in on or list((on["workflow_dispatch"] or {}).get("inputs") or {}) == ["branch"]
    if not isinstance(on, dict) or sorted(on) not in (["push", "workflow_call"], ["push", "workflow_call", "workflow_dispatch"]) or on.get("push") != {"tags": ["v*.*.*"]} or not wd_ok:
        bad.append("on: must be exactly a push of tags [v*.*.*], workflow_call and at most the hotfix start's workflow_dispatch with the one input branch (no branch push, no schedule, no dry-run input), got %s" % (on,))
    for name in REMOVED_JOBS:
        if name in jobs:
            bad.append("job %s is gone from release.yml (REQ-REL-017-AC11)" % name)
    for name in TAG_PATH + SNAPSHOT_ONLY:
        if name not in jobs:
            bad.append("job %s is missing (the jobs of release.yml are %s, plus %s that run in snapshot mode only)" % (name, TAG_PATH, SNAPSHOT_ONLY))
    # REQ-REL-017-AC2: verify is the first job and needs nothing; every other job of the tag path needs it, directly or through the jobs it needs
    def reaches_verify(n, seen=()):
        return n == "verify" or any(m not in seen and m in jobs and reaches_verify(m, seen + (n,)) for m in needs_of(jobs.get(n) or {}))
    for name in TAG_PATH:
        if name in ("build-apk", "build-assemble"):      # Build runs beside verify and holds nothing (the amendment of AC2)
            continue
        if name in jobs and not reaches_verify(name):
            bad.append("%s does not need verify, directly or through the jobs it needs (REQ-REL-017-AC2)" % name)
    # the identity token is held only after compare: sign must need compare, and no path from the start reaches sign or sign-check without passing compare (no cycle either)
    def needs_closure(n, seen=()):
        out = set()
        for m in needs_of(jobs.get(n) or {}):
            if m in jobs:
                out.add(m)
                if m not in seen and m != n:
                    out |= needs_closure(m, seen + (n,))
        return out
    if "sign" in jobs and "compare" not in needs_of(jobs["sign"] or {}):
        bad.append("sign must need compare directly (compare stops the run when the release images are not the candidate; sign holds the identity token and the KMS key)")
    for name in SIGN_JOBS:
        if name in jobs and "compare" not in needs_closure(name):
            bad.append("%s is reachable from the start without passing compare: sign and sign-check hold the identity token and run only after compare" % name)
    for name in jobs:
        if name in needs_closure(name):
            bad.append("job %s is in a needs cycle (compare needs verify and build-assemble only, so sign may need compare)" % name)
    for name in CHAIN:
        job, spec = jobs.get(name), CHAIN_SPEC[name]
        if job is None:
            bad.append("chain job %s is missing (the job id is the stage name, so a failure names it)" % name); continue
        # `concurrency` is allowed on the release job ONLY, and must be exactly the constant group with cancel-in-progress false (release review R3, Oct 22:
        # bin/release-publish.sh decides :X and :latest from the registry's tag list, so two release runs must not interleave; a cancelling or per-ref group
        # would kill a publication half way or not serialize at all). On any other chain job it stays outside the allowed keys.
        extra = set(job) - {"runs-on", "needs", "permissions", "steps", "strategy", "outputs", "if", "environment", "env", "timeout-minutes", "name"} - ({"concurrency"} if name == "release" else set())
        if name == "release" and (job.get("concurrency") != {"group": "release-publish", "cancel-in-progress": "false"} or not RELEASE_CONCURRENCY_LINE.search(raw_text)):
            # this loader keeps every scalar as text, so the quoted string "false" cannot be told from the boolean: the raw file must hold the unquoted line
            bad.append("release must hold exactly the concurrency {group: release-publish, cancel-in-progress: false} with the unquoted line `cancel-in-progress: false` (two publications must not interleave; actionlint refuses a quoted string), got %r" % (job.get("concurrency"),))
        if extra:
            bad.append("%s: keys outside the allowlist: %s (no continue-on-error, secrets, container, services, defaults, uses)" % (name, sorted(extra)))
        problem = if_problem(name, job, spec["if_"])
        if problem:
            bad.append(problem)
        if job.get("permissions") != spec["perm"]:
            bad.append("%s must hold exactly the permissions %s, got %s" % (name, spec["perm"], job.get("permissions")))
        if job.get("environment") != spec["env"]:
            bad.append("%s must be %s, got %r" % (name, "in the environment %s" % spec["env"] if spec["env"] else "in no environment", job.get("environment")))
        if sorted(needs_of(job)) != spec["needs"]:
            bad.append("%s must need exactly %s, got %s" % (name, spec["needs"], sorted(needs_of(job))))
        if "uses" in job:
            bad.append("%s has a job-level uses (%s): the jobs of the chain are jobs of this file" % (name, job["uses"]))
        if name in SIGN_JOBS and job.get("env", {}).get("AWS_ROLE_ARN") is None:
            bad.append("%s must carry the KMS role in its job env (AWS_ROLE_ARN): the two sign jobs hold it and no other job does" % name)
        if name not in SIGN_JOBS and "AWS_ROLE_ARN" in json.dumps(job):
            bad.append("%s names AWS_ROLE_ARN: only sign and sign-check ask for the KMS role" % name)
        if name not in SIGN_JOBS and "id-token" in (job.get("permissions") or {}):
            bad.append("%s asks for an identity token: only sign and sign-check of the chain do (REQ-REL-017-AC11)" % name)
        if names_secrets({k: v for k, v in job.items() if k != "steps"}) or ("secrets." in json.dumps(job) and name != "release"):
            bad.append("%s names the secrets context (only the release job reads the registry credentials)" % name)
        if name in ("verify", "compare"):
            bad.extend(steps_problems(name, job))
    # REQ-REL-017-AC10: compare downloads the candidate verify wrote and runs bin/release-candidate-compare.sh against Build's digests
    cmp_job = jobs.get("compare") or {}
    cmp_steps = cmp_job.get("steps") or []
    if "compare" in jobs and not (any("bin/release-candidate-compare.sh" in (st.get("run") or "") for st in cmp_steps)
                                  and any(st.get("uses", "").startswith("actions/download-artifact@") and (st.get("with") or {}).get("name") == "candidate" for st in cmp_steps)):
        bad.append("compare must download the artifact candidate (verify's candidate.json) and run bin/release-candidate-compare.sh (REQ-REL-017-AC10)")
    if "verify" in jobs and not any("bin/release-tag-verify.sh" in (st.get("run") or "") for st in (jobs["verify"].get("steps") or [])):
        bad.append("verify must run bin/release-tag-verify.sh (REQ-REL-017-AC2)")
    for name, job in jobs.items():
        if name in CHAIN_SPEC:
            continue
        job = job or {}
        granted = job.get("permissions", d.get("permissions"))
        spec = HOSTILE if name.startswith("hostile-") else NON_CHAIN.get(name)
        if "uses" in job:
            bad.append("job %s has a job-level uses (%s): no job of release.yml calls a workflow file" % (name, job["uses"]))
        if spec is None:
            bad.append("job %s is not one of the chain jobs or the allowed non-chain jobs %s plus hostile-*" % (name, sorted(NON_CHAIN)))
            continue
        if granted != spec["perm"]:
            bad.append("job %s must hold exactly the permissions %s, got %s" % (name, spec["perm"], granted))
        if spec["agent"]:
            if job.get("environment") != spec.get("environment", "agent"):
                bad.append("job %s must name environment: %s, got %r" % (name, spec.get("environment", "agent"), job.get("environment")))
            if names_other_secrets(job, spec.get("secrets", set())):
                bad.append("job %s may use only the secrets %s" % (name, sorted(spec.get("secrets", set()))))
        elif spec.get("env"):
            if job.get("environment") != spec["env"]: bad.append("job %s must name exactly environment: %s, got %r" % (name, spec["env"], job.get("environment")))
            if names_other_secrets(job, spec.get("secrets", set())):
                bad.append("job %s may not use secrets. (%s)" % (name, "it holds only %s" % sorted(spec["secrets"]) if spec.get("secrets") else "none"))
        else:
            if "environment" in job: bad.append("job %s may not name an environment (the App secrets live in agent), got %r" % (name, job["environment"]))
            if names_secrets(job): bad.append("job %s may not use secrets. (only merge holds the App's)" % name)
        if name not in ("live-test-release", "sign-tag", "scan") and "id-token" in (granted or {}):
            bad.append("job %s asks for an identity token: only sign, sign-check, sign-tag, scan and live-test-release do (REQ-REL-017-AC11, REQ-REL-017-AC18, REQ-REL-018-AC3)" % name)
        if not spec.get("kms") and ("release-signing" in json.dumps(job) or "RELEASE_KMS_KEY_REF" in json.dumps(job)):
            bad.append("job %s names the release signing role or key: only sign, sign-check and sign-tag hold them" % name)
        if "if" in spec:
            problem = if_problem(name, job, spec["if"])
            if problem: bad.append(problem)
        want_needs = list(spec["needs"]) + ([h for h in ("hotfix-check", "sign-tag", "cut") if h in jobs] if spec.get("plus_hotfix") else []) if "needs" in spec else None
        if want_needs is not None and sorted(needs_of(job)) != sorted(want_needs):
            bad.append("job %s must need exactly %s, got %s" % (name, want_needs, sorted(needs_of(job))))
        if name == "merge":
            # REQ-REL-017-AC15: the auditor App's installation token for contents write on this repository alone; the tagged commit (never the branch tip) into main with `incoming`, then main into develop with `keep`
            msteps = job.get("steps") or []
            tok = [st for st in msteps if str(st.get("uses", "")).startswith("actions/create-github-app-token@")]
            if len(tok) != 1 or (tok[0].get("with") or {}).get("repositories") != "cache" or (tok[0].get("with") or {}).get("permission-contents") != "write" \
                    or set(tok[0].get("with") or {}) - {"app-id", "private-key", "repositories", "permission-contents",
                                                                        "permission-workflows"}:
                bad.append("merge must mint the release-merge App's token for repository cache alone with "
                           "permission-contents write and permission-workflows write "
                           "(and no other permission), got %s" % [t.get("with") for t in tok])
            runs = "\n".join(st.get("run") or "" for st in msteps)
            into_main = [l for l in runs.split("\n") if "bin/release-merge.sh" in l and re.search(r"release-merge\.sh\s+main\b", l)]
            into_develop = [l for l in runs.split("\n") if "bin/release-merge.sh" in l and re.search(r"release-merge\.sh\s+develop\b", l)]
            if len(into_main) != 1 or not re.search(r"\bincoming\b", into_main[0]) or "release/" in into_main[0] or "origin/" in into_main[0]:
                bad.append("merge must run bin/release-merge.sh main <the tagged commit> incoming once (never the tip of the release branch), got %s" % into_main)
            if len(into_develop) != 1 or not re.search(r"\bkeep\b", into_develop[0]):
                bad.append("merge must run bin/release-merge.sh develop <main> keep once, got %s" % into_develop)
            bad.extend(steps_problems(name, job))
    return bad


# ---- the proof workflows call release.yml in snapshot mode (REQ-CHAIN-004-AC14) ---------------------------------------------------------
# scan.yml (every pull request and push) and main-candidate-rescan.yml (daily) keep their file names, because the scanner cloud trust names these two files
# (ops#107; and release.yml on a version tag, in the environment agent, for its job scan: REQ-SCAN-015) and REQ-SCAN-015 forbids anyone calling them. Their job `build` calls ./.github/workflows/release.yml with `mode: snapshot` and NOTHING
# else: no other input, no secrets, no `if`, no needs, and exactly the called file's permission set as a static ceiling. THE JUDGE READS ONLY `on` AND THE
# JOBS THAT CALL A WORKFLOW FILE: the scanner steps and the other jobs (`manifests` of main-candidate-rescan.yml, cache's REQ-REL-004-AC5) are not read here.
SNAPSHOT_CALLER_PERMISSIONS = {"contents": "write", "packages": "write", "id-token": "write", "issues": "write", "checks": "read"}     # REQ-CHAIN-004-AC14: the called file's set (issues write: release-failed opens its issue; checks read: verify; no actions: decide is gone), a STATIC CEILING pinned in both directions
# THE ALLOWLIST: in a proof workflow the only job that carries a job-level `uses` is build, calling EXACTLY ./.github/workflows/release.yml, whatever the form.
# release.yml runs Build and Rebuild in snapshot mode through that one call, so there is no rebuild or artifact-acceptance caller job.
CALLER_ALLOWLIST = {"build": "./.github/workflows/release.yml"}


def callers(path):
    d = yaml.load(read_exact(path), Loader=yaml.BaseLoader)
    if not isinstance(d, dict):
        return ["%s is not a YAML mapping (an empty or malformed workflow file is refused, never read as having no calls)" % path]
    bad, on = [], d.get("on")
    if not isinstance(on, dict) or "workflow_call" in on:
        bad.append("%s: on: must be a mapping without workflow_call (REQ-SCAN-015: nothing may call a scanner workflow), got %s" % (path, on))
    jobs = d.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return bad + ["%s: jobs must be a non-empty mapping, got %s" % (path, type(jobs).__name__)]
    for n, j in jobs.items():
        if not isinstance(j, dict):
            bad.append("job %s is not a mapping" % n)
        elif "uses" in j and n not in CALLER_ALLOWLIST:
            bad.append("job %s has a job-level uses (%s), which is not in the allowlist of this proof workflow (build only): a proof workflow reaches no other "
                       "workflow, in any form" % (n, j["uses"]))
        elif "uses" in j and j["uses"] != CALLER_ALLOWLIST[n]:
            bad.append("job %s must call exactly %s, got %r" % (n, CALLER_ALLOWLIST[n], j["uses"]))
    build = jobs.get("build")
    if not isinstance(build, dict):
        return bad + ["job build is missing (the proof workflow's one call of release.yml)"]
    if "uses" not in build:
        bad.append("job build must call exactly %s, got nothing" % CALLER_ALLOWLIST["build"])
    if build.get("with") != {"mode": "snapshot"}:
        bad.append("job build must pass exactly with: mode: snapshot (no other input), got %s" % build.get("with"))
    if build.get("permissions") != SNAPSHOT_CALLER_PERMISSIONS:
        bad.append("job build must hold exactly the static ceiling of the permissions release.yml's jobs request %s, got %s"
                   % (SNAPSHOT_CALLER_PERMISSIONS, build.get("permissions")))
    extra = set(build) - {"uses", "with", "permissions"}
    if extra:
        bad.append("job build: keys outside {uses, with, permissions}: %s (no secrets, if, needs, strategy)" % sorted(extra))
    return bad


# ---- no other workflow file is added (REQ-CHAIN-004-AC1) -------------------------------------------------------------------------------
KNOWN_WORKFLOWS = set("""acceptance.yml agent-review-gate.yml auditor.yml ci.yml codeql.yml
go-freshness.yml main-candidate-rescan.yml release.yml reserved-branch-guard.yml scan.yml scorecard.yml supply-chain.yml""".split())    # the v0.2.2 set that stays; every stage-*.yml is gone


def workflows(directory):
    import os
    have = set(os.listdir(directory))
    added = sorted(have - KNOWN_WORKFLOWS - {"persona-uat.yml", "full-suite.yml", "promote.yml", "wolfi-refresh.yml"})   # promote.yml (v0.4 piece 6); wolfi-refresh.yml: the daily refresh that left go-freshness.yml; no part of the release chain
    only = "(the only new files of v0.3.0 are persona-uat.yml, REQ-UAT-001, and full-suite.yml, REQ-CI-007; release.yml is the one file of the release chain)"
    bad = ["workflow file %s was added %s" % (f, only) for f in added]
    return bad + ["%s still exists (the stage files are folded into release.yml, REQ-CHAIN-005-AC5)" % f for f in sorted(have) if f.startswith("stage-")]


# ---- the Witness record -------------------------------------------------------------------------------------------------------------
NAMES = ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_RUNTIME_URL", "GH_TOKEN", "GITHUB_TOKEN")


def recordenv(path):
    import base64
    d = json.load(open(path))
    texts = [json.dumps(d)]
    if isinstance(d, dict) and "payload" in d:
        try:
            texts.append(base64.b64decode(d["payload"]).decode("utf-8", "replace"))
        except Exception:
            return ["the DSSE payload is not base64"]
    elif isinstance(d, dict) and "predicate" in d:
        return ["the record is a bare Statement, not a DSSE envelope (Witness -o writes {payloadType, payload, signatures})"]
    txt = "\n".join(texts)
    bad = []
    for v in NAMES:
        if v in txt: bad.append("the record names %s" % v)
    if re.search(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", txt): bad.append("the record holds a compact JWT")
    if re.search(r"\bgh[pousr]_[A-Za-z0-9]{20,}", txt): bad.append("the record holds a GitHub token")
    return bad


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "expected":
        print("\n".join(expected_lines(sys.argv[2]))); sys.exit(0)
    if sys.argv[2:3] and not os.path.exists(sys.argv[2]):
        print("missing file: %s" % sys.argv[2]); sys.exit(1)
    bad = {"stage": lambda: stage(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None), "script": lambda: script(sys.argv[2], sys.argv[3]),
           "lockflow": lambda: lockflow(sys.argv[2:]), "graph": lambda: graph(sys.argv[2]), "recordenv": lambda: recordenv(sys.argv[2]),
           "listed": lambda: listed(sys.argv[2], sys.argv[3]), "archive-listed": lambda: archive_listed(sys.argv[2], sys.argv[3]), "helper": lambda: helper(sys.argv[2]), "localhelper": lambda: localhelper(sys.argv[2]), "workflows": lambda: workflows(sys.argv[2]),
            "callers": lambda: callers(sys.argv[2]),
            "directwitness": lambda: directwitness(sys.argv[2:]), "nosource": lambda: nosource(sys.argv[2])}[cmd]()
    if bad and os.environ.get("CHAIN_FINDINGS") == "1":      # output only: the structured ids the known-red judge compares (bin/chain-known-red.py)
        print("FINDINGS-JSON " + json.dumps(bad), file=sys.stderr)
    print("; ".join(bad) or "ok")
    sys.exit(1 if bad else 0)
