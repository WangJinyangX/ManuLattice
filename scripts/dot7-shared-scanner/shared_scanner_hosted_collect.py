"""Single hosted collection-only job source. Current review pins are null.

Builds the exact public recipe only after explicit independent source/role
and candidate-output approval. No scanner scanning, no binary/OCI/raw
artifact, no user/service data, no production or release workflow.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import time

from shared_scanner_public_contract import (
    ContractError, need, digest, canon, exact_sha, SOURCE,
    safe_regular_handle, same_after,
)
from shared_scanner_workflow_gate import (
    approved_source_and_risk, exact_checkout, prepare_private_context,
    read_regular, strict_json,
)
from shared_scanner_oci import verify_extract, is_digest, MAX_EXPORT
from shared_scanner_typed_evidence import (public_candidate_projection,public_candidate_failure_projection,
                                            validate_typed_test_packages)

POLICY_NAME="approved-candidate-output.json"
OUTPUT_NAMES=("candidate-receipt.json","public-candidate-inventory.json")
MAX_OUTPUT=16*1024**2
MAX_CAPTURE=32*1024**2
POLICY={"schema":"dot7-typed-public-license-candidates-v3",
        "candidateInventorySchema":"public-role-per-coordinate-physical-and-generated-test-main-output-identities",
        "scope":"public-typed-candidate-metadata-only",
        "allowedFiles":list(OUTPUT_NAMES),"raw":False,"tool":False,
        "sourceArchive":False,"noticeContents":False,"maxBytes":MAX_OUTPUT,
        "requiresActualExactOCIAndPrivateFileProof":True,"requiresCleanupBeforeMarker":True}

# Private BuildKit log classification can name only fixed source roles.
# Non-unique/malformed steps or markers are deliberately unknown.
COLLECTOR_FAILURE_PHASES=frozenset(('binary-build-info', 'binary-elf-identity', 'binary-file-identity', 'binary-linked-roster', 'entry', 'go-archive-completion', 'go-archive-header', 'go-archive-identity', 'go-notice-kind', 'go-notice-physical', 'go-notice-size', 'go-notice-write', 'maintenance-lock-inputs', 'module-entry-crc', 'module-h1', 'module-input-identity', 'module-notice-write', 'module-reviewed-source-copy', 'module-same-file', 'module-zip-entry', 'module-zip-identity', 'private-candidate-write', 'private-destination', 'projection-identity', 'reviewed-source-completion', 'reviewed-source-requests'))
BUILD_STEP_PREFIXES=(
    (b"[internal] load build definition from Dockerfile","build-definition"),
    (b"[internal] load metadata for docker.io/library/alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e","official-base"),
    (b"[internal] load build context","build-context"),
    (b"RUN apk add --no-cache --upgrade 'busybox=1.38.0-r13'","official-apk"),
    (b"COPY build-scanner.sh /usr/local/bin/build-scanner","public-recipe-copy"),
    (b"COPY verify-module.go /usr/local/bin/verify-module.go","public-recipe-copy"),
    (b"COPY collect-public-linked-license-candidates.go /usr/local/bin/collect-public-linked-license-candidates.go","public-recipe-copy"),
    (b"COPY expected-public-linked-modules.json /usr/local/share/dot7/expected-public-linked-modules.json","public-recipe-copy"),
    (b"RUN --mount=type=cache,id=vocschool-trivy-module-v0770-v2,target=/mods,sharing=locked","public-recipe-and-collector"),
)
BUILD_ROLES=frozenset(x[1] for x in BUILD_STEP_PREFIXES)|{"unknown"}
EXIT_CLASSES=frozenset(("exit-1","exit-2","exit-other","signaled","not-started","not-completed","unknown"))
COMMAND_FAILURE_CATEGORIES=frozenset(("command-exit","command-launch","command-timeout","command-log-limit",
                                      "command-export-limit","cleanup-failure","unknown"))
def classify_private_build_failure(raw):
    if type(raw) is not bytes or len(raw)>MAX_CAPTURE:
        return "unknown","unknown"
    headers={};errors=[];markers={}
    for line in raw.splitlines():
        # Bound individual matches as well as the existing whole log.
        if len(line)>65536:return "unknown","unknown"
        error=re.fullmatch(rb"#([1-9][0-9]{0,5}) ERROR: .+",line)
        if error:
            errors.append(error.group(1));continue
        marker=re.fullmatch(rb"#([1-9][0-9]{0,5}) [0-9]{1,6}(?:\.[0-9]{1,6})? public legal evidence collector failed:(.*)",line)
        if marker:
            # Even malformed/duplicate markers on that node make the phase
            # unknown. Compare only known compile-time literal bytes.
            value=next((v for v in COLLECTOR_FAILURE_PHASES if marker.group(2)==b" "+v.encode("ascii")),"unknown")
            markers.setdefault(marker.group(1),[]).append(value)
            continue
        stage=re.fullmatch(rb"#([1-9][0-9]{0,5}) (.+)",line)
        if not stage:continue
        node,desc=stage.groups()
        if desc.startswith(b"[internal]"):
            matched=[role for prefix,role in BUILD_STEP_PREFIXES[:3] if desc==prefix]
        else:
            step=re.fullmatch(rb"\[scanner-tools [1-9][0-9]{0,2}/[1-9][0-9]{0,2}\] (.+)",desc)
            if not step:continue
            cmd=step.group(1)
            matched=[role for prefix,role in BUILD_STEP_PREFIXES[3:] if cmd==prefix or
                     (role in ("official-apk","public-recipe-and-collector") and cmd.startswith(prefix+b" "))]
        headers.setdefault(node,set()).add(matched[0] if len(matched)==1 else "unknown")
    if len(errors)!=1:return "unknown","unknown"
    node=errors[0];roles=headers.get(node,set())
    if len(roles)!=1:return "unknown","unknown"
    role=next(iter(roles));values=markers.get(node,[])
    phase=next(iter(values)) if role=="public-recipe-and-collector" and len(values)==1 else "unknown"
    if phase not in COLLECTOR_FAILURE_PHASES:phase="unknown"
    return role,phase

def known_enum(value,allowed):
    return value if type(value) is str and value in allowed else "unknown"

class HostedCommandFailure(ContractError):
    # Store only enumerated private-projection results, never output bytes.
    def __init__(self,category,exit_class="unknown",build_role="unknown",collector_phase="unknown"):
        super().__init__("hosted-command-failed")
        self.safe_category=known_enum(category,COMMAND_FAILURE_CATEGORIES)
        self.safe_exit=known_enum(exit_class,EXIT_CLASSES)
        self.safe_role=known_enum(build_role,BUILD_ROLES)
        self.safe_collector=known_enum(collector_phase,COLLECTOR_FAILURE_PHASES)

def public_build_failure_projection(error,cleanup_failed):
    category=exit_class=role=phase="unknown"
    if cleanup_failed:
        category="cleanup-failure"
    elif isinstance(error,HostedCommandFailure):
        category=known_enum(error.safe_category,COMMAND_FAILURE_CATEGORIES);exit_class=known_enum(error.safe_exit,EXIT_CLASSES)
        role=known_enum(error.safe_role,BUILD_ROLES);phase=known_enum(error.safe_collector,COLLECTOR_FAILURE_PHASES)
    elif isinstance(error,subprocess.TimeoutExpired):
        category="command-timeout";exit_class="not-completed"
    elif type(error) is ContractError and len(error.args)==1 and type(error.args[0]) is str:
        fixed={"hosted-command-timeout":"command-timeout","hosted-command-log-limit":"command-log-limit",
               "hosted-export-limit":"command-export-limit"}
        category=fixed.get(error.args[0],"unknown")
        if category!="unknown":exit_class="not-completed"
    return {"failureCategory":category,"exitClass":exit_class,"publicBuildRole":role,"collectorPhase":phase}

def require_collect_policy(spec,here):
    # Distinct from final verified-tool distribution pin. The current
    # material has neither, and no boolean alone enables execution.
    pin=spec.get("reviewedCandidateEvidencePolicySHA256")
    need(spec.get("reviewedLaunchMode")=="collect-public-license-evidence-only" and
         exact_sha(pin) and spec.get("reviewedCompleteLicenseProofSHA256") is None and
         spec.get("reviewedPhysicalScanProofSHA256") is None and
         spec.get("reviewedActualModificationRosterSHA256") is None and
         spec.get("reviewedArtifactAllowlistSHA256") is None and
         spec.get("reviewedCorrespondingSourceRequestsSHA256") is None,
         "collect-only-unreviewed")
    raw=read_regular(here,POLICY_NAME)
    need(digest(raw)==pin and strict_json(raw)==POLICY,"collect-output-policy")
    return pin

def run_bounded(args,env,seconds,limit=MAX_CAPTURE,watch=None):
    # No inherited credentials, no shell, no arbitrary log output. Process
    # is bounded and only the private output is returned to fixed parsers.
    try:
        p=subprocess.Popen(args,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT,start_new_session=True)
    except OSError:
        raise HostedCommandFailure("command-launch","not-started") from None
    out=bytearray();deadline=time.monotonic()+seconds
    try:
        with selectors.DefaultSelector() as s:
            s.register(p.stdout,selectors.EVENT_READ)
            while s.get_map():
                need(time.monotonic()<deadline,"hosted-command-timeout")
                if watch is not None and watch.exists():
                    need(watch.is_file() and not watch.is_symlink() and watch.stat().st_size<=MAX_EXPORT,
                         "hosted-export-limit")
                for key,_ in s.select(timeout=.5):
                    block=os.read(key.fd,65536)
                    if not block:s.unregister(key.fileobj);continue
                    out.extend(block);need(len(out)<=limit,"hosted-command-log-limit")
        rc=p.wait(timeout=max(1,deadline-time.monotonic()))
        if rc!=0:
            code="signaled" if rc<0 else "exit-1" if rc==1 else "exit-2" if rc==2 else "exit-other"
            role,phase=classify_private_build_failure(bytes(out)) if args[:3]==["docker","buildx","build"] else ("unknown","unknown")
            raise HostedCommandFailure("command-exit",code,role,phase)
        return bytes(out)
    except Exception:
        if p.poll() is None:
            os.killpg(p.pid,signal.SIGTERM)
            try:p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=10)
        raise
    finally:
        if p.stdout is not None:p.stdout.close()

def docker_env(private):
    home=private/"home";config=private/"docker-config"
    home.mkdir(mode=0o700);config.mkdir(mode=0o700)
    # Public source only. No Docker credentials, proxy secrets, Github token,
    # arbitrary build args or host credential directories are inherited.
    return {"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":str(home),
            "DOCKER_CONFIG":str(config),"LANG":"C.UTF-8",
            "DOCKER_BUILDKIT":"1","BUILDKIT_PROGRESS":"plain"}

def docker(args,env,seconds=45,limit=256*1024,watch=None):
    return run_bounded(["docker",*args],env,seconds,limit,watch)

def same_local_docker(env):
    need(docker(["context","show"],env).strip()==b"default","hosted-docker-context")
    endpoint=strict_json(docker(["context","inspect","default","--format",
        "{{json .Endpoints.docker.Host}}"],env))
    need(endpoint=="unix:///var/run/docker.sock","hosted-docker-endpoint")
    # Existing local default Docker driver only; it cannot silently create,
    # pull, initialize or switch to another builder or remote daemon.
    raw=docker(["buildx","inspect","default"],env).decode("utf8")
    def fields(name):
        return [x.strip() for x in re.findall(r"(?m)^"+name+r":\s*(.+)$",raw)]
    need(fields("Driver")==["docker"] and len(fields("Name"))==2 and
         fields("Name")[0]=="default" and fields("Endpoint") in (["default"],["unix:///var/run/docker.sock"]) and
         fields("Status")==["running"],"hosted-docker-builder")
    info=strict_json(docker(["info","--format","{{json .ID}}"],env))
    driver=strict_json(docker(["info","--format","{{json .Driver}}"],env))
    status=strict_json(docker(["info","--format","{{json .DriverStatus}}"],env))
    need(type(info) is str and bool(info) and type(driver) is str and
         type(status) is list,"hosted-docker-info")
    snapshotter=["driver-type","io.containerd.snapshotter.v1"] in status
    classic=driver=="overlay2" and not snapshotter
    need(classic or snapshotter,"hosted-docker-storage")
    return {"daemonSHA256":digest(info.encode("utf8")),"driver":driver,
            "classicConfigRoot":classic,"builderDriver":"docker"}

def image_rows(env):
    rows={}
    raw=docker(["image","ls","--all","--no-trunc","--format",
               "{{json .ID}} {{json .Repository}} {{json .Tag}}"],env)
    dec=json.JSONDecoder()
    for line in raw.decode("utf8").splitlines():
        values=[];i=0
        for _ in range(3):
            while i<len(line) and line[i]==" ":i+=1
            value,i=dec.raw_decode(line,i);values.append(value)
        need(not line[i:].strip() and is_digest(values[0]) and
             all(type(x) is str for x in values[1:]),"hosted-image-list")
        refs=rows.setdefault(values[0],set())
        if values[1:]!=["<none>","<none>"]:refs.add(tuple(values[1:]))
    return rows

def resource_snapshot(env):
    out={}
    for k,args in {"containers":["container","ls","--all","--quiet","--no-trunc"],
        "volumes":["volume","ls","--quiet"],"networks":["network","ls","--quiet","--no-trunc"]}.items():
        lines=docker(args,env).decode("utf8").splitlines()
        need(len(lines)==len(set(lines)),"hosted-resource-roster")
        out[k]=digest(canon(sorted(lines)))
    return out

def observe_image(tag,env,local,before):
    need(same_local_docker(env)==local,"hosted-image-daemon")
    def get(t):return strict_json(docker(["image","inspect","--format","{{json "+t+"}}",tag],env))
    actual=get(".Id");osname=get(".Os");arch=get(".Architecture")
    refs=get(".RepoTags");digests=get(".RepoDigests");diff=get(".RootFS.Layers")
    source=get('(index .Config.Labels "org.opencontainers.image.source")')
    revision=get('(index .Config.Labels "org.opencontainers.image.revision")')
    kind=get('(index .Config.Labels "dev.vocschool.scanner.kind")')
    need(source=="https://github.com/aquasecurity/trivy" and revision==SOURCE and
         kind=="local-maintenance-build","hosted-image-owner-label")
    need(is_digest(actual) and actual not in before and (osname,arch)==("linux","amd64") and
         refs==[tag] and (digests is None or digests==[]) and
         type(diff) is list and bool(diff) and all(is_digest(x) for x in diff),"hosted-image-identity")
    rows=image_rows(env)
    need(own_tag_ids(rows,tag)==[actual] and rows[actual]=={tuple(tag.rsplit(":",1))},
         "hosted-image-sole-reference")
    # Explicitly check consumers, including stopped containers. The
    # ancestor filter conservatively catches consumers of descendants;
    # no container filesystem or environment is inspected.
    need(not docker(["container","ls","--all","--quiet","--no-trunc",
                     "--filter","ancestor="+actual],env).strip(),"hosted-image-consumer")
    need(same_local_docker(env)==local,"hosted-image-daemon")
    return {"tag":tag,"engineID":actual,"orderedDiffIDs":diff,
            "classicConfigRoot":local["classicConfigRoot"],
            "daemonSHA256":local["daemonSHA256"],"soleTagNoDigestsNoConsumers":True}

def own_tag_ids(rows,tag):
    want=tuple(tag.rsplit(":",1))
    return [i for i,rs in rows.items() if want in rs]

def retire(tag,env,before,local,baseline,observed):
    # Never force/prune globally. If ownership or daemon identity changed,
    # the entire job fails and no output marker is set.
    need(same_local_docker(env)==local,"hosted-daemon-changed")
    rows=image_rows(env);present=own_tag_ids(rows,tag)
    need(len(present)<=1,"hosted-own-tag-ambiguity")
    if observed is None:
        # A failed or incomplete build has not established ownership.
        # A matching name or source label is never authority to delete.
        need(not present,"hosted-unknown-tag-retained")
    else:
        need(present==[observed["engineID"]] and observed["engineID"] not in before and
             observed.get("daemonSHA256")==local["daemonSHA256"] and
             observed.get("soleTagNoDigestsNoConsumers") is True,"hosted-owned-image-changed")
        now=observe_image(tag,env,local,before)
        need(now==observed,"hosted-owned-image-changed")
        # Never use the mutable tag as the deletion operand. A tag might
        # be rebound after re-observation; the already proven immutable
        # engine image ID ensures another image cannot become the target.
        # Docker's native nonforce conflicts remain hard failures.
        docker(["image","rm","--no-prune",observed["engineID"]],env,120)
    final=image_rows(env)
    IDs=docker(["image","ls","--all","--quiet","--no-trunc"],env).decode("ascii").splitlines()
    need(all(is_digest(x) for x in IDs) and set(IDs)==set(final),"hosted-cleanup-image-roster")
    need(not own_tag_ids(final,tag) and all(key in final and rs==final[key] for key,rs in before.items()) and
         (observed is None or observed["engineID"] not in final) and
         resource_snapshot(env)==baseline and same_local_docker(env)==local,"hosted-cleanup-boundary")
    return {"ownTagRetired":True,"ownedImageIdentityRetired":observed is not None,
            "preexistingImageIdentityAndTagsPreserved":True,
            "preexistingContainersVolumesNetworksPreserved":True,
            "newPullCacheInDisposableRunnerNotPruned":True}

def check_candidate_output(report,receipt):
    # Source-pinned projection functions already validate every actual
    # module, public path, raw-file hash and source role. This final boundary
    # additionally refuses any unexpected top-level output or widened scope.
    from shared_scanner_public_contract import BINARY, PLATFORM, linked_rows
    from shared_scanner_oci import ROLE_FILES
    fields={"scope","roleSourceIdentity","binarySHA256","ociIdentity",
            "actualLinkedModules","actualModuleProofs","actualUpstreamTrivy",
            "actualGoSourceNoticeCandidates","actualModuleModifications",
            "actualRoleFileSHA256","actualSelectedModuleCount","actualDownloadVerifiedCount",
            "actualSelectedPublicModules","actualPhysicalMaterials","compiledPackages","testPackages",
            "actualCompilerRoleReindependentReviewRequired","actualPhysicalFullScanReviewed",
            "actualLegalClearance","toolPublicationAllowed"}
    rf={"schema","jobIdentity","sourcePolicySHA256","prebuildRolePolicySHA256",
        "candidateOutputPolicySHA256","publicRecipeCommit","contextSHA256",
        "privateBuildLogSHA256","actualOCIIdentity","actualStaticBinary",
        "privateRoleFileCount","actualCandidateReceiptSHA256","physicalFullScanReviewed",
        "actualLegalClearance","toolPublicationAllowed","rawTransferred","binaryTransferred","cleanup"}
    need(type(report) is dict and set(report)==fields and type(receipt) is dict and set(receipt)==rf and
         report["scope"]=="public typed source and license candidates, not redistribution or scan approval" and
         receipt["schema"]=="dot7-public-collector-result-v1" and
         report["binarySHA256"]==BINARY and receipt["actualOCIIdentity"]==report["ociIdentity"] and
         receipt["publicRecipeCommit"]==SOURCE and
         len(linked_rows(report["actualLinkedModules"]))==378 and
         type(report["actualRoleFileSHA256"]) is dict and set(report["actualRoleFileSHA256"])==set(ROLE_FILES) and
         all(exact_sha(v) for v in report["actualRoleFileSHA256"].values()) and
         receipt["privateRoleFileCount"]==len(ROLE_FILES),"collect-artifact-output-shape")
    from shared_scanner_public_contract import module_key, h1_valid
    from shared_scanner_build_collect import TRIVY
    selected_rows=report["actualSelectedPublicModules"]
    need(type(selected_rows) is list and len(selected_rows)<=50000,"collect-typed-test-domains")
    public_domains=set()
    for row in selected_rows:
        need(type(row) is dict and set(row)=={"module","version","h1","goModH1"} and
             h1_valid(row["goModH1"]),"collect-typed-test-domains")
        key=module_key({k:row[k] for k in ("module","version","h1")})
        need(key[0] not in public_domains,"collect-typed-test-domains")
        public_domains.add(key[0])
    public_domains.add(TRIVY["module"])
    validate_typed_test_packages(report["testPackages"],public_domains)
    for k in ("actualPhysicalFullScanReviewed","actualLegalClearance","toolPublicationAllowed"):
        need(report[k] is False,"collect-artifact-output-scope")
    for k in ("physicalFullScanReviewed","actualLegalClearance","toolPublicationAllowed","rawTransferred","binaryTransferred"):
        need(receipt[k] is False,"collect-artifact-output-scope")
    need(report["actualCompilerRoleReindependentReviewRequired"] is True and
         receipt["cleanup"]=={"ownTagRetired":True,"ownedImageIdentityRetired":True,"preexistingImageIdentityAndTagsPreserved":True,
             "preexistingContainersVolumesNetworksPreserved":True,
             "newPullCacheInDisposableRunnerNotPruned":True},"collect-artifact-no-cleanup")
    static=receipt["actualStaticBinary"]
    need(type(static) is dict and set(static)=={"bytes","sha256","platform","interpreterAbsent","dynamicSegmentAbsent"} and
         type(static["bytes"]) is int and static["bytes"]>0 and static["sha256"]==BINARY and static["platform"]==PLATFORM and
         static["interpreterAbsent"] is True and static["dynamicSegmentAbsent"] is True,
         "collect-artifact-static-proof")
    for k in ("sourcePolicySHA256","prebuildRolePolicySHA256","candidateOutputPolicySHA256",
              "contextSHA256","privateBuildLogSHA256","actualCandidateReceiptSHA256"):
        need(exact_sha(receipt[k]),"collect-artifact-proof-sha")

def prepare_output(root,report,receipt):
    check_candidate_output(report,receipt)
    need(root.is_absolute() and root.parent.resolve(strict=True)==root.parent and
         not root.exists() and not root.is_symlink(),"collect-output-preexisting")
    root.mkdir(mode=0o700)
    payload=canon(report)+b"\n"
    need(0<len(payload)<=MAX_OUTPUT,"collect-output-size")
    receipt={**receipt,"publicInventoryBytes":len(payload),
             "publicInventorySHA256":digest(payload)}
    final=canon(receipt)+b"\n"
    need(0<len(final) and len(final)+len(payload)<=MAX_OUTPUT,"collect-output-size")
    files={OUTPUT_NAMES[0]:final,OUTPUT_NAMES[1]:payload}
    for name,data in files.items():
        with (root/name).open("xb") as f:f.write(data);f.flush();os.fsync(f.fileno())
    need({x.name for x in root.iterdir()}==set(files),"collect-output-roster")
    for name,data in files.items():need(read_regular(root,name,MAX_OUTPUT)==data,"collect-output-reopen")
    return digest(final)

def marker_seed(env,runner_temp,output_root):
    # Actual hosted step-file commands directory, exact new ordinary file.
    marker=Path(env["GITHUB_OUTPUT"])
    need(marker.is_absolute() and marker.resolve(strict=True)==marker and
         marker.parent==runner_temp/"_runner_file_commands" and marker.parent!=output_root and
         re.fullmatch(r"set_output_[0-9a-fA-F-]{36}",marker.name) and not marker.is_symlink(),
         "collect-marker-location")
    st=marker.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size==0,"collect-marker-old")
    return marker,(st.st_dev,st.st_ino,st.st_mode,st.st_nlink)

def exact_success_marker(env,runner_temp,output_root,original_seed):
    # No old/partial marker, no symlink and no re-open of mutable path data.
    marker,key=marker_seed(env,runner_temp,output_root)
    need((marker,key)==original_seed,"collect-marker-replaced")
    fd=os.open(marker,os.O_RDWR|os.O_NOFOLLOW)
    with os.fdopen(fd,"r+b") as f:
        identity=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_nlink)
        before=os.fstat(f.fileno())
        need(identity(before)==identity(marker.lstat())==key and before.st_size==0 and
             marker.resolve(strict=True)==marker,"collect-marker-replaced")
        value=b"ready=true\n"
        need(f.write(value)==len(value),"collect-marker-write")
        f.flush();os.fsync(f.fileno());f.seek(0)
        need(f.read(len(value)+1)==value and
             identity(os.fstat(f.fileno()))==identity(marker.lstat())==key and
             marker.resolve(strict=True)==marker,"collect-marker-reopen")

def main():
    stage="source-review-pending";cleanup_failed=False
    try:
        here=Path(__file__).resolve().parent;root=here.parent.parent
        spec=strict_json(read_regular(here,"material.json"))
        plan,risk=approved_source_and_risk(spec,here)
        policy= require_collect_policy(spec,here)
        identity=exact_checkout(root,spec,os.environ,plan)
        runner_temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        output=runner_temp/f"dot7-public-scanner-output-{identity['runId']}-{identity['runAttempt']}"
        need(not output.exists() and not output.is_symlink(),"collect-output-preexisting")
        marker=marker_seed(os.environ,runner_temp,output)
        # A preflight rejects before any Docker call if runner head, controls,
        # independent source/risk/policy or destination is invalid.
        stage="private-build-context"
        need(shutil.disk_usage(runner_temp).free>=10*1024**3,"collect-disk-space")
        tag=f"dot7-public-scanner-collector:{identity['runId']}-1";observed=None
        with tempfile.TemporaryDirectory(prefix=f"dot7-public-{identity['runId']}-",dir=runner_temp) as tmp:
            private=Path(tmp).resolve(strict=True)
            need(private.parent==runner_temp and not private.is_symlink(),"collect-private-root")
            files=prepare_private_context(private/"context",spec,here)
            env=docker_env(private)
            stage="local-daemon-preflight"
            local=same_local_docker(env)
            before=image_rows(env);baseline=resource_snapshot(env)
            need(not own_tag_ids(before,tag),"collect-tag-preexisting")
            try:
                stage="actual-public-recipe-build"
                meta=private/"build-meta.json"
                # One exact actual maintenance build. Default local Docker
                # driver explicitly loaded; do not require unsupported OCI
                # direct exporter, create a builder or change daemon.
                build_log=docker(["buildx","build","--builder","default","--platform","linux/amd64",
                   "--target","scanner-tools","--load","--progress","plain","--tag",tag,
                   "--build-arg","SOURCE_REVISION="+SOURCE,"--metadata-file",str(meta),str(private/"context")],
                   env,1800,MAX_CAPTURE)
                build_log_sha=digest(build_log)
                stage="actual-image-save-identity"
                observed=observe_image(tag,env,local,before)
                archive=private/"image-private.tar"
                docker(["image","save","--output",str(archive),tag],env,300,MAX_CAPTURE,archive)
                need(observe_image(tag,env,local,before)==observed and same_local_docker(env)==local,
                     "collect-image-changed")
                metadata=read_regular(private,"build-meta.json",MAX_OUTPUT)
                projection=read_regular(here,"expected-public-linked-modules.json")
                verified,*_=verify_extract(private,"image-private.tar",metadata,spec,projection,
                                              private/"extracted-private",observed)
                stage="actual-public-typed-candidate"
                report,_,_=public_candidate_projection(private/"extracted-private",projection,spec,verified)
                receipt={"schema":"dot7-public-collector-result-v1","jobIdentity":identity,
                    "sourcePolicySHA256":spec["reviewedSourcePlanSHA256"],"prebuildRolePolicySHA256":spec["reviewedActualRoleRiskSHA256"],
                    "candidateOutputPolicySHA256":policy,"publicRecipeCommit":SOURCE,
                    "contextSHA256":digest(canon(files)),"privateBuildLogSHA256":build_log_sha,
                    "actualOCIIdentity":verified["oci"],"actualStaticBinary":verified["staticBinary"],
                    "privateRoleFileCount":verified["copiedPrivateRoleFileCount"],
                    "actualCandidateReceiptSHA256":verified["candidate"]["collectorReceiptSHA256"],
                    "physicalFullScanReviewed":False,"actualLegalClearance":False,"toolPublicationAllowed":False,
                    "rawTransferred":False,"binaryTransferred":False}
            finally:
                attempted_stage=stage
                try:
                    cleanup=retire(tag,env,before,local,baseline,observed)
                except Exception:
                    cleanup_failed=True;stage=attempted_stage;raise
                stage=attempted_stage
        # Private actual tar, binary, candidate notices and original role
        # files were retired with the exclusive hosted temp directory.
        # The typed public scope only is available for later review.
        stage="typed-output"
        receipt["cleanup"]=cleanup
        final_sha=prepare_output(output,report,receipt)
        exact_success_marker(os.environ,runner_temp,output,marker)
        print(json.dumps({"state":"public-license-candidate-typed-only","receiptSHA256":final_sha,
                          "toolPublicationAllowed":False},sort_keys=True,separators=(",",":")))
        return 0
    except Exception as error:
        # Failure has no upload and no success marker. Never print raw
        # compiler logs, metadata, source content or arbitrary exception.
        failure={"state":"public-scanner-collection-blocked","stage":stage,
                 "cleanupFailed":cleanup_failed,"toolPublicationAllowed":False}
        if stage=="actual-public-recipe-build":
            failure.update(public_build_failure_projection(error,cleanup_failed))
        elif stage=="actual-public-typed-candidate":
            failure.update(public_candidate_failure_projection(error,cleanup_failed))
        print(json.dumps(failure,sort_keys=True,separators=(",",":")))
        return 1

if __name__=="__main__":raise SystemExit(main())

