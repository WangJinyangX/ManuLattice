"""Private same-build public-license candidate validator. Source preview only.

No Docker, network, executable scanner or upload. A future reviewed outer job
must bind a stopped container to the exact actual image and collect this fixed
tree. The collector inventory is NOT legal clearance or a safety result.
"""
from __future__ import annotations
import difflib
import os
from pathlib import Path
import stat
from shared_scanner_public_contract import (
    ContractError, need, digest, canon, exact_sha, relpath, module_key,
    linked_rows, is_notice_candidate, SOURCE, module_archive_proof,
)
from shared_scanner_workflow_gate import strict_json, read_regular

COLLECTOR_FILE="module-source-candidates.json"
COLLECTOR_SCOPE="private actual public legal candidates only; no legal or publication approval"
GO_SHA="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
TRIVY={"module":"github.com/aquasecurity/trivy","version":"v0.77.0",
       "h1":"h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA="}
UPSTREAM_MOD="530e378bcaf0b598f107d39c5b0bbf76f4316617b45964d7f6f9bdab8c1b9d52"
ARCHIVE_LIMIT=512*1024**2
NOTICE_LIMIT=8*1024**2
TOTAL_LIMIT=96*1024**2
MOD_STEM="source/modifications/root/upstream-trivy-and-maintenance/"
MOD_NAMES=("original-go.mod","original-go.sum","maintained-go.mod","maintained-go.sum")
ROLE_NAMES=("go-standard-library","actual-embedded-go-vendor")
PROOF_FIELDS={"module","version","h1","archiveBytes","archiveSHA256","allCRCAndH1Verified",
              "regularFiles","unpackedBytes","licenseCandidates","legalScopeReviewed"}

def exact_file_roster(root,expected):
    # Refuse extra files AND extra/linked dirs or any nonregular entries.
    need(root.is_absolute() and root.resolve(strict=True)==root and
         not root.is_symlink(),"candidate-root")
    expected=set(expected)
    dirs={"/".join(q.split("/")[:i]) for q in expected
          for i in range(1,len(q.split("/")))}
    actual=set();actual_dirs=set()
    for base,subdirs,files in os.walk(root,followlinks=False):
        for name in sorted(subdirs+files):
            need(len(actual)+len(actual_dirs)<=20000,"candidate-roster-limit")
            p=Path(base)/name
            relative=relpath(p.relative_to(root).as_posix())
            st=p.lstat()
            need(not p.is_symlink() and p.resolve(strict=True)==p,"candidate-link")
            if stat.S_ISDIR(st.st_mode):
                need(relative in dirs,"candidate-extra-directory")
                actual_dirs.add(relative)
            else:
                need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and
                     relative in expected,"candidate-extra-file")
                actual.add(relative)
    need(actual==expected and actual_dirs==dirs,"candidate-roster-mismatch")

def validate_collector_directory(root,projection_bytes,spec,source_requests_bytes=None):
    """Re-open actual same-build file bytes; no publication or legal decision."""
    need(type(projection_bytes) is bytes and len(projection_bytes)==spec["linkedProjection"]["bytes"] and
         digest(projection_bytes)==spec["linkedProjection"]["sha256"],"candidate-projection-identity")
    projection=strict_json(projection_bytes)
    need(projection["binarySHA256"]==spec["expectedBinarySHA256"],"candidate-projection-binary")
    raw=read_regular(root,COLLECTOR_FILE,8*1024**2)
    collection=strict_json(raw)
    need(type(collection) is dict and set(collection)=={
          "scope","binarySHA256","projectionSHA256","actualLinkedModules",
          "physicalStaticELF","noticeBytes","allCRCAndH1Verified","records",
          "upstreamTrivy","officialGoArchiveSHA256","goSourceNoticeCandidates",
          "publicModificationInputs","legalScopeReviewed"},"collector-shape")
    need(collection["scope"]==COLLECTOR_SCOPE and
         collection["binarySHA256"]==spec["expectedBinarySHA256"] and
         collection["projectionSHA256"]==spec["linkedProjection"]["sha256"] and
         collection["actualLinkedModules"]==378 and
         collection["physicalStaticELF"] is True and
         collection["allCRCAndH1Verified"] is True and
         collection["legalScopeReviewed"] is False and
         collection["officialGoArchiveSHA256"]==GO_SHA,"collector-identity")
    want=linked_rows(projection["modules"])
    need(len(want)==378,"collector-expected-linked-count")
    got=collection["records"]
    need(type(got) is list and len(got)==len(want),"collector-linked-count")
    expected_files={COLLECTOR_FILE:{"bytes":len(raw),"sha256":digest(raw)}}
    notice_total=0
    metadata=[]

    def register(p,item,maximum):
        need(type(item) is dict and set(item)=={"path","bytes","sha256"} and
             type(item["bytes"]) is int and 0<item["bytes"]<=maximum and
             exact_sha(item["sha256"]),"candidate-file-shape")
        p=relpath(p)
        need(p not in expected_files,"candidate-duplicate")
        expected_files[p]={"bytes":item["bytes"],"sha256":item["sha256"]}

    def one(proof,row):
        nonlocal notice_total
        need(type(proof) is dict and set(proof)==PROOF_FIELDS and
             {k:proof[k] for k in ("module","version","h1")}==row and
             proof["allCRCAndH1Verified"] is True and
             proof["legalScopeReviewed"] is False and
             type(proof["archiveBytes"]) is int and 0<proof["archiveBytes"]<=ARCHIVE_LIMIT and
             exact_sha(proof["archiveSHA256"]) and
             type(proof["regularFiles"]) is int and 0<proof["regularFiles"]<=250000 and
             type(proof["unpackedBytes"]) is int and 0<proof["unpackedBytes"]<=ARCHIVE_LIMIT and
             type(proof["licenseCandidates"]) is list and
             len(proof["licenseCandidates"])<=proof["regularFiles"],"candidate-source-identity")
        module,version=module_key(row)
        paths=[]
        subtotal=0
        for item in proof["licenseCandidates"]:
            p=relpath(item["path"])
            need(is_notice_candidate(p),"candidate-public-notice-name")
            register("licenses/modules/"+module+"/"+version+"/"+p,item,NOTICE_LIMIT)
            paths.append(p);subtotal+=item["bytes"]
        need(paths==sorted(set(paths)) and subtotal<=proof["unpackedBytes"],"candidate-notice-set")
        notice_total+=subtotal
        metadata.append({**row,"archiveBytes":proof["archiveBytes"],
                         "archiveSHA256":proof["archiveSHA256"],"licenseCandidateCount":len(paths)})

    for proof,row in zip(got,want):one(proof,row)
    one(collection["upstreamTrivy"],TRIVY)
    roles=collection["goSourceNoticeCandidates"]
    need(type(roles) is list and bool(roles),"candidate-go-notices")
    prev=None
    for item in roles:
        need(type(item) is dict and set(item)=={"role","path","bytes","sha256"} and
             item["role"] in ROLE_NAMES,"candidate-go-notice-shape")
        p=relpath(item["path"])
        is_vendor=p.startswith(("src/vendor/","src/cmd/vendor/"))
        need((item["role"]==ROLE_NAMES[1])==is_vendor and
             ((p.startswith("src/") and is_notice_candidate(p)) or
              p.lower() in {"license","patents","authors","contributors","notice"}),
             "candidate-go-notice-name")
        key=(item["role"],p)
        need(prev is None or prev<key,"candidate-go-notice-order");prev=key
        register("licenses/root/"+item["role"]+"/"+p,
                 {x:item[x] for x in ("path","bytes","sha256")},NOTICE_LIMIT)
        notice_total+=item["bytes"]
    need(type(collection["noticeBytes"]) is int and
         collection["noticeBytes"]==notice_total and 0<notice_total<=TOTAL_LIMIT,
         "candidate-notice-total")
    modifications=collection["publicModificationInputs"]
    need(type(modifications) is list and
         [x.get("path") for x in modifications]==[MOD_STEM+x for x in MOD_NAMES],
         "candidate-modification-roster")
    for item in modifications:register(item["path"],item,4*1024**2)
    need(expected_files[MOD_STEM+MOD_NAMES[0]]["sha256"]==UPSTREAM_MOD,
         "candidate-original-mod-identity")
    requested_rows={}
    pinned=spec.get("reviewedCorrespondingSourceRequestsSHA256")
    if source_requests_bytes is not None:
        need(exact_sha(pinned) and type(source_requests_bytes) is bytes and
             digest(source_requests_bytes)==pinned,"candidate-reviewed-source-request")
        requests=strict_json(source_requests_bytes)
        need(type(requests) is list and 0<len(requests)<=379,"candidate-source-request-roster")
        available={(x["module"],x["version"]):x for x in got+[collection["upstreamTrivy"]]}
        for request in requests:
            need(type(request) is dict and set(request)=={"module","version","h1","archiveSHA256","destination"},
                 "candidate-source-request-fields")
            row={k:request[k] for k in ("module","version","h1")}
            key=module_key(row);actual=available.get(key)
            path=("source/root/upstream-trivy-and-maintenance/original-trivy-module.zip" if row==TRIVY
                  else "source/modules/"+key[0]+"/"+key[1]+"/module.zip")
            need(actual is not None and actual["h1"]==row["h1"] and
                 request["archiveSHA256"]==actual["archiveSHA256"] and request["destination"]==path and
                 path not in expected_files,"candidate-source-request-identity")
            expected_files[path]={"bytes":actual["archiveBytes"],"sha256":actual["archiveSHA256"]}
            requested_rows[path]=(row,actual)
    else:
        need(pinned is None,"candidate-missing-required-sources")
    exact_file_roster(root,expected_files)
    mod_bytes={}
    for p,record in expected_files.items():
        if p in requested_rows:
            row,actual=requested_rows[p]
            independently_recomputed=module_archive_proof(root,p,row)
            need(independently_recomputed==actual,"candidate-source-archive-content")
            continue
        data=read_regular(root,p,max(record["bytes"],1))
        need(len(data)==record["bytes"] and digest(data)==record["sha256"],
             "candidate-bytes-mismatch")
        if p in {MOD_STEM+x for x in MOD_NAMES}:mod_bytes[p.rsplit("/",1)[1]]=data
    patches=[]
    for name in ("go.mod","go.sum"):
        old=mod_bytes["original-"+name];new=mod_bytes["maintained-"+name]
        need(b"\x00" not in old+new and b"\r" not in old+new and old.endswith(b"\n") and new.endswith(b"\n"),
             "candidate-public-lock-shape")
        try:a=old.decode("utf8").splitlines(keepends=True);b=new.decode("utf8").splitlines(keepends=True)
        except UnicodeDecodeError:raise ContractError("candidate-public-lock-encoding") from None
        patches.extend(difflib.unified_diff(a,b,fromfile="original/"+name,tofile="maintained/"+name,n=3))
    module_patch="".join(patches).encode("utf8")
    need(0<len(module_patch)<=4*1024**2,"candidate-module-patch")
    return {"scope":"private candidate inventory only; not legal clearance",
            "binarySHA256":spec["expectedBinarySHA256"],"publicRecipeCommit":SOURCE,
            "actualLinkedModules":len(want),"collectorReceiptSHA256":digest(raw),
            "candidateInventorySHA256":digest(canon(expected_files)),
            "moduleSourceInventorySHA256":digest(canon(metadata)),
            "totalNoticeBytes":notice_total,"candidateFileCount":len(expected_files),
            "moduleModificationPatchSHA256":digest(module_patch),
            "moduleModificationPatchBytes":len(module_patch),
            "legalScopeReviewed":False,"toolPhysicalScanReviewed":False,
            "toolPublicationAllowed":False},expected_files,module_patch

def require_independent_public_artifact(spec,*_):
    # Current collection preview cannot publish on a producer inventory.
    # Future independent exact actual legal/source/physical scans and
    # allowlist required; never create marker, repack cache or upload here.
    raise ContractError("artifact-independent-approval-pending")

