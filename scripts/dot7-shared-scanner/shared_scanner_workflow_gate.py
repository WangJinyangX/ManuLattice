"""Source-gate and bounded private context preview for the existing checks job.

No Docker, network, scanner or upload is invoked here. Future actual build/scan
is a separate reviewed step using the exact context. With current null pins,
this source will deliberately reject any actual hosted preparation.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from shared_scanner_public_contract import (
    ContractError, need, digest, canon, exact_sha, BASE, BRANCH, REPO, JOB,
    SOURCE, hosted_preview_identity, safe_regular_handle, same_after,
)

# The actual intended source path after a later independent review.
JOB_DIR="scripts/dot7-shared-scanner"
WORKFLOW=".github/workflows/checks.yml"
CONTROL_NAMES=("material.json","approved-source-plan.json","approved-risk.json","approved-candidate-output.json")
CONTEXT_INPUTS=("Dockerfile","build-scanner.sh","verify-module.go",
                "collect-public-linked-license-candidates.go","expected-public-linked-modules.json")

def read_regular(root,relative,maximum=4*1024**2):
    f,target,before,ident=safe_regular_handle(root,relative,maximum)
    with f:
        result=f.read(before.st_size+1)
        need(len(result)==before.st_size,"file-short")
        same_after(f,target,before,ident)
    return result

def no_duplicate(pairs):
    result={}
    for k,v in pairs:
        need(k not in result,"json-duplicate")
        result[k]=v
    return result

def strict_json(raw):
    need(type(raw) is bytes and 0<len(raw)<=8*1024**2,"json-size")
    try:return json.loads(raw.decode("utf8"),object_pairs_hook=no_duplicate,
                      parse_constant=lambda _: (_ for _ in ()).throw(ContractError("json-constant")))
    except (ValueError,UnicodeError,RecursionError):raise ContractError("json-shape") from None

def public_spec_projection(spec):
    # Avoid a self-hash cycle; independently reviewed proof pins are validated
    # separately, while the material policy and required files are committed.
    omit={k for k in spec if k.startswith("reviewed")}
    return digest(canon({k:v for k,v in spec.items() if k not in omit}))

def git_read(root,args,maximum=4*1024**2):
    env={"PATH":"/usr/bin:/bin","HOME":"/tmp","GIT_OPTIONAL_LOCKS":"0",
         "GIT_TERMINAL_PROMPT":"0","LANG":"C.UTF-8"}
    result=subprocess.run(["git","-C",str(root),*args],env=env,stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=False,timeout=20)
    need(result.returncode==0 and len(result.stdout)<=maximum,"git-source-read")
    return result.stdout

def exact_checkout(root,spec,env,proof):
    head=git_read(root,["rev-parse","HEAD"]).decode("ascii").strip()
    parent=git_read(root,["rev-parse","HEAD^"]).decode("ascii").strip()
    identity=hosted_preview_identity(env,head,parent)
    need(git_read(root,["status","--porcelain=v1","-z","--untracked-files=all"])==b"",
         "dirty-preview-checkout")
    need(git_read(root,["rev-list","--count",BASE+"..HEAD"]).strip()==b"1","unexpected-preview-history")
    actual=set(x.decode("utf8") for x in
        git_read(root,["diff-tree","--no-commit-id","--name-only","-r","-z","HEAD"]).split(b"\0") if x)
    expected_controls={JOB_DIR+"/"+n for n in CONTROL_NAMES}
    expected=set(proof["files"])
    need(set(proof["allowedChanges"])==expected|expected_controls and
         actual==expected|expected_controls and WORKFLOW in expected and
         all(x==WORKFLOW or x.startswith(JOB_DIR+"/") for x in actual),"preview-source-roster")
    for name,record in proof["files"].items():
        need(type(record) is dict and set(record)=={"bytes","sha256"},"preview-source-meta")
        raw=read_regular(root,name)
        need(len(raw)==record["bytes"] and digest(raw)==record["sha256"] and raw==git_read(root,["show","HEAD:"+name]),
             "preview-source-identity")
    for name in expected_controls:
        raw=read_regular(root,name)
        need(raw==git_read(root,["show","HEAD:"+name]),"preview-control-identity")
    return identity

def approved_source_and_risk(spec,here):
    # Before even opening an approved source proof or producing a context,
    # the independently reviewed pre-build/source and precise role pins must
    # exist in the exact checked-in material. The current preview has none.
    keys=("reviewedSourcePlanSHA256","reviewedActualRoleRiskSHA256")
    need(all(exact_sha(spec.get(k)) for k in keys),"source-review-pending")
    planraw=read_regular(here,"approved-source-plan.json")
    riskraw=read_regular(here,"approved-risk.json")
    need(digest(planraw)==spec[keys[0]] and digest(riskraw)==spec[keys[1]],"source-review-identity")
    plan=strict_json(planraw);risk=strict_json(riskraw)
    need(type(plan) is dict and set(plan)=={"schema","repository","base","branch","policySHA256","files","allowedChanges","launchMode","publicArtifactScope"} and
         plan["schema"]=="dot7-public-tool-source-plan-v1" and plan["repository"]==REPO and
         plan["base"]==BASE and plan["branch"]==BRANCH and plan["policySHA256"]==public_spec_projection(spec) and
         plan["launchMode"]=="collect-public-license-evidence-only" and
         plan["publicArtifactScope"]=="strictly-approved-public-legal-evidence-only-no-tool-no-raw" and
         type(plan["files"]) is dict and bool(plan["files"]) and type(plan["allowedChanges"]) is list,
         "source-review-scope")
    need(type(risk) is dict and set(risk)=={"schema","officialGoArchiveSHA256","expectedBinarySHA256","publicRecipeCommit",
         "role","independentActualScopeEvidenceSHA256","officialAdvisoryIdentitySHA256","sourceAndExecutionRoleReviewed",
         "priorVendorObservationsSHA256","approvedKnownUnfixedID","currentActualScanAndLegalApprovalNotAssumed"} and
         risk["schema"]=="dot7-public-scanner-prebuild-role-review-v1" and
         risk["officialGoArchiveSHA256"]==spec["toolchain"]["sha256"] and
         risk["expectedBinarySHA256"]==spec["expectedBinarySHA256"] and risk["publicRecipeCommit"]==SOURCE and
         risk["role"]=="isolated-public-source-build-and-legal-collector-only" and
         risk["priorVendorObservationsSHA256"]==digest(canon(spec["priorExactVendorObservations"])) and
         risk["approvedKnownUnfixedID"]=="GO-2026-5970" and
         risk["currentActualScanAndLegalApprovalNotAssumed"] is True and
         risk["sourceAndExecutionRoleReviewed"] is True and exact_sha(risk["independentActualScopeEvidenceSHA256"]) and
         exact_sha(risk["officialAdvisoryIdentitySHA256"]),"prebuild-role-proof")
    return plan,risk

def exact_context(here,spec):
    # Original recipe from the precise public source. The adaptation itself
    # is additive except deferring the existing binary version probe to
    # independently cleared full tool execution. Collection-only must not
    # execute the scanner; original Go tests and vet/mod verify are unchanged.
    files={}
    original={}
    for item in spec["mandatoryPublicRecipeMembers"]:
        name=item["origin"]["path"].split("/")[-1]
        raw=read_regular(here,"recipe-original/"+name)
        need(len(raw)==item["bytes"] and digest(raw)==item["sha256"],"public-recipe-identity")
        original[name]=raw
    for row in spec["mandatoryAdditionalRecipeMembers"]:
        name=row["origin"]["publicPreviewFile"]
        raw=read_regular(here,name)
        need(len(raw)==row["bytes"] and digest(raw)==row["sha256"],"recipe-adaptation-identity")
        if name!="collector-build-recipe.patch":files[name]=raw
    for name,record in spec["adaptedPublicRecipe"].items():
        data=read_regular(here,"recipe-preview/"+name)
        need(len(data)==record["bytes"] and digest(data)==record["sha256"],"adapted-recipe-identity")
        files[name]=data
    need(set(files)==set(CONTEXT_INPUTS) and files["verify-module.go"]==original["verify-module.go"],"context-file-roster")
    return files

def prepare_private_context(output,spec,here):
    need(output.is_absolute() and output.parent.resolve(strict=True)==output.parent and
         not output.exists() and not output.is_symlink(),"context-directory")
    files=exact_context(here,spec);output.mkdir(mode=0o700)
    records={}
    for name in sorted(files):
        p=output/name
        with p.open("xb") as f:f.write(files[name])
        need(read_regular(output,name)==files[name],"context-output-identity")
        records[name]={"bytes":len(files[name]),"sha256":digest(files[name])}
    need({x.name for x in output.iterdir()}==set(CONTEXT_INPUTS),"context-output-roster")
    return records

def main():
    # Source preview never starts a tool. The later separately reviewed job
    # may consume this gate/context only after actual approvals are pinned.
    # A public artifact is NOT implied by a prepared context.
    try:
        here=Path(__file__).resolve().parent;root=here.parent.parent
        spec=strict_json(read_regular(here,"material.json"))
        plan,risk=approved_source_and_risk(spec,here)
        ident=exact_checkout(root,spec,os.environ,plan)
        tmp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        dest=tmp/f"manulattice-public-scanner-context-{ident['runId']}-{ident['runAttempt']}"
        records=prepare_private_context(dest,spec,here)
        print(json.dumps({"state":"public-build-context-verified","contextSHA256":digest(canon(records)),
                          "publicFiles":len(records),"formalCandidate":False,"toolPublicationAllowed":False},
                         separators=(",",":"),sort_keys=True))
        return 0
    except Exception:
        print('{"state":"public-scanner-source-preflight-blocked","toolPublicationAllowed":false}')
        return 1

if __name__=="__main__":raise SystemExit(main())
