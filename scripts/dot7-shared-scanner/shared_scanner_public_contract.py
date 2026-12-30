"""Pure guards for an unstarted, public-only scanner distribution preview.

Not a builder, a scanner, a legal opinion, an artifact uploader or an approval.
No network or tool subprocess. Each eventual input must be produced and
independently reviewed in the genuinely authorized controlled workflow.
"""
from __future__ import annotations
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import zipfile

MAX_MODULE_ZIP=512*1024**2
MAX_MODULE_UNPACKED=512*1024**2
MAX_FILES=250000
MAX_TOOL_BYTES=512*1024**2
MAX_NOTICE_BYTES=8*1024**2
MAX_DISTRIBUTION_BYTES=1024**3
SHA=re.compile(r"[a-f0-9]{64}\Z")
H1=re.compile(r"h1:[A-Za-z0-9+/]{43}=\Z")
MOD=re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+/-]{0,299}\Z")
VER=re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?\Z")
PLATFORM="linux/amd64"
REPO="WangJinyangX/ManuLattice"
BRANCH="refs/heads/dot7-a4-shared-scanner-public-1229-r3"
JOB="shared_scanner_public_only"
WORKFLOW_REF=REPO+"/.github/workflows/checks.yml@"+BRANCH
BASE="972bf6bdc814e5318723270a28d696878c9880f3"
SOURCE="20002ed8a7612b09faa890fd2e94ad43085f289b"
BINARY="46af8d7b0ecfcd274103e29e90a935e862bf9707159f8faee8219e4763021e52"
PIN_KEYS=("reviewedSourcePlanSHA256","reviewedActualRoleRiskSHA256",
          "reviewedCompleteLicenseProofSHA256","reviewedPhysicalScanProofSHA256",
          "reviewedArtifactAllowlistSHA256")
OBLIGATIONS=frozenset(("license-text","notice-and-attribution",
                       "corresponding-source","local-modifications"))
class ContractError(ValueError):
    pass

def need(ok,category):
    if not ok:raise ContractError(category)

def digest(data):return hashlib.sha256(data).hexdigest()

def canon(data):return json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def exact_sha(value):return type(value) is str and bool(SHA.fullmatch(value))

def h1_valid(value):
    if type(value) is not str or not H1.fullmatch(value):return False
    try:b=base64.b64decode(value[3:],validate=True)
    except (ValueError,TypeError):return False
    return len(b)==32 and base64.b64encode(b).decode()==value[3:]

def relpath(name):
    need(type(name) is str and 0<len(name)<=800 and not name.startswith("/") and
         ":" not in name and "\\" not in name and
         all(x not in ("",".","..") for x in name.split("/")) and
         all(ord(x)>=32 and ord(x)!=127 for x in name),"public-relative-path")
    return name

def module_key(row):
    need(type(row) is dict and set(row)=={"module","version","h1"} and
         type(row["module"]) is str and MOD.fullmatch(row["module"]) and
         all(x not in ("",".","..") for x in row["module"].split("/")) and
         "." in row["module"].split("/")[0] and
         type(row["version"]) is str and VER.fullmatch(row["version"]) and h1_valid(row["h1"]),
         "public-module-coordinate")
    return row["module"],row["version"]

def linked_rows(rows,expected=None):
    need(type(rows) is list and 0<len(rows)<=2000,"linked-roster")
    out={}
    for row in rows:
        key=module_key(row)
        need(key[0] not in out,"linked-duplicate")
        out[key[0]]=row
    result=[out[x] for x in sorted(out)]
    if expected is not None:need(result==linked_rows(expected),"linked-roster-changed")
    return result

def parse_public_dep_only(raw,expected):
    need(type(raw) is bytes and 0<len(raw)<=256*1024,"build-info-bounds")
    out=[]
    for line in raw.splitlines():
        fields=line.strip().split()
        if not fields:continue
        need(fields[0]!=b"=>","linked-replacement")
        if fields[0]!=b"dep":continue
        need(len(fields)==4,"linked-shape")
        try:n,v,h=(x.decode("ascii") for x in fields[1:])
        except UnicodeError:raise ContractError("linked-shape") from None
        out.append({"module":n,"version":v,"h1":h})
    return linked_rows(out,expected)

def hosted_preview_identity(env,actual_head,actual_parent):
    # A future existing-workflow job would check the actual branch and commit.
    # This function neither contacts GitHub nor starts a subprocess.
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         env.get("RUNNER_OS")=="Linux" and env.get("RUNNER_ARCH")=="X64" and
         env.get("GITHUB_REPOSITORY")==REPO and env.get("GITHUB_EVENT_NAME")=="workflow_dispatch" and
         env.get("GITHUB_REF")==BRANCH and env.get("GITHUB_RUN_ATTEMPT")=="1" and
         env.get("GITHUB_JOB")==JOB and env.get("GITHUB_WORKFLOW_REF")==WORKFLOW_REF and
         env.get("GITHUB_WORKFLOW_SHA")==actual_head and
         re.fullmatch("[a-f0-9]{40}",actual_head or "") and env.get("GITHUB_SHA")==actual_head and
         actual_parent==BASE and re.fullmatch("[0-9]{1,18}",env.get("GITHUB_RUN_ID","")),"hosted-manual-identity")
    return {"revision":actual_head,"base":actual_parent,"runId":int(env["GITHUB_RUN_ID"]),"runAttempt":1}

def require_publish_pins(spec,proof_bytes):
    # No mutable 'approved: true' from the running tool. All five complete
    # independently reviewed proofs, including legally sufficient licenses,
    # must be pinned in a distinct reviewed source/approval before publication.
    need(type(proof_bytes) is dict and set(proof_bytes)==set(PIN_KEYS),"reviewed-proof-roster")
    for key in PIN_KEYS:
        pinned=spec.get(key)
        need(exact_sha(pinned),"review-pending")
        data=proof_bytes[key]
        need(type(data) is bytes and len(data)>0 and digest(data)==pinned,"review-proof-mismatch")
    return True

def verify_static_stream(stream,size,expected_sha):
    # Only a regular ELF64 x86_64 executable accepted. A PT_INTERP or
    # PT_DYNAMIC is an independent runtime dependency concern: fail closed.
    # No disassembly, input execution or dynamic loader invoked.
    need(type(size) is int and 64<=size<=MAX_TOOL_BYTES and exact_sha(expected_sha),"elf-size")
    stream.seek(0);h=stream.read(64)
    need(len(h)==64 and h[:7]==b"\x7fELF\x02\x01\x01" and h[7] in (0,3),"elf-format")
    typ,machine,version,entry,phoff,_,_,ehsize,phsize,phnum,_,_,_=struct.unpack("<HHIQQQIHHHHHH",h[16:])
    need(typ in (2,3) and machine==62 and version==1 and ehsize==64 and phsize==56 and
         1<=phnum<=128 and 64<=phoff<=size and phoff+phsize*phnum<=size,"elf-program-header")
    stream.seek(phoff);exec_entry=False;loads=0
    for _ in range(phnum):
        p=stream.read(56);need(len(p)==56,"elf-program-header")
        kind,flags,offset,va,_,file_size,mem_size,_=struct.unpack("<IIQQQQQQ",p)
        need(kind not in (2,3),"elf-dynamic")
        need(offset<=size and file_size<=size-offset and file_size<=mem_size,"elf-segment-bounds")
        if kind==1:
            loads+=1
            if flags&1 and va<=entry<va+file_size:exec_entry=True
    need(loads>0 and exec_entry,"elf-entry")
    stream.seek(0);sha=hashlib.sha256();remaining=size
    while remaining:
        part=stream.read(min(1024**2,remaining));need(bool(part),"elf-truncated")
        sha.update(part);remaining-=len(part)
    need(stream.read(1)==b"" and sha.hexdigest()==expected_sha,"elf-byte-identity")
    return {"bytes":size,"sha256":expected_sha,"platform":PLATFORM,
            "interpreterAbsent":True,"dynamicSegmentAbsent":True}

def safe_regular_handle(root,relative,maximum):
    relative=relpath(relative);target=root.joinpath(*relative.split("/"))
    need(root.is_absolute() and root.resolve(strict=True)==root and
         target.resolve(strict=True)==target and not target.is_symlink(),"input-realpath")
    fd=os.open(target,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0))
    f=os.fdopen(fd,"rb")
    def ident(s):return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_mode,s.st_nlink)
    try:
        before=os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=maximum and
             ident(before)==ident(target.lstat()),"input-physical")
        return f,target,before,ident
    except BaseException:
        f.close();raise

def same_after(f,target,before,ident):
    need(ident(before)==ident(os.fstat(f.fileno()))==ident(target.lstat()) and
         target.resolve(strict=True)==target and not target.is_symlink(),"input-replaced")

def verify_static_file(root,relative,expected_sha):
    f,p,b,ident=safe_regular_handle(root,relative,MAX_TOOL_BYTES)
    with f:
        result=verify_static_stream(f,b.st_size,expected_sha)
        same_after(f,p,b,ident)
    return result

def is_notice_candidate(relative):
    parts=relative.lower().split("/")
    return ("licenses" in parts[:-1] or any(parts[-1].startswith(x) for x in (
        "license","licence","copying","notice","copyright","authors","patents","third-party","third_party")))

def zip_regular(info):
    # Only ordinary zip file input. Symlink, directory, duplicate or special
    # types are never interpreted or followed; no extraction is performed.
    mode=info.external_attr>>16
    return not info.is_dir() and stat.S_IFMT(mode) in (0,stat.S_IFREG) and not info.flag_bits&1

def module_archive_proof(root,relative,row):
    # Actual already downloaded module ZIP in the same approved build cache.
    # Go canonical Hash1 independently recomputed from every exact member.
    # Notice inventory is only candidates; legal review separately mandatory.
    name,version=module_key(row);prefix=name+"@"+version+"/"
    f,target,before,ident=safe_regular_handle(root,relative,MAX_MODULE_ZIP)
    with f:
        rawsha=hashlib.sha256()
        for chunk in iter(lambda:f.read(1024**2),b""):rawsha.update(chunk)
        f.seek(0);entries={};total=0;notices=[]
        try:
            with zipfile.ZipFile(f) as z:
                members=z.infolist()
                need(0<len(members)<=MAX_FILES,"module-zip-members")
                for item in members:
                    path=item.filename
                    need(path.startswith(prefix) and item.orig_filename==path and zip_regular(item),"module-zip-type")
                    short=relpath(path[len(prefix):])
                    need(path not in entries and item.file_size>=0 and item.file_size<=MAX_MODULE_UNPACKED,"module-zip-member")
                    total+=item.file_size
                    need(total<=MAX_MODULE_UNPACKED,"module-zip-unpacked")
                    entry=hashlib.sha256();n=0
                    with z.open(item) as stream:
                        for chunk in iter(lambda:stream.read(1024**2),b""):
                            n+=len(chunk);need(n<=item.file_size,"module-zip-length");entry.update(chunk)
                    need(n==item.file_size,"module-zip-length")
                    value=entry.hexdigest();entries[path]=value
                    if is_notice_candidate(short):
                        need(n<=MAX_NOTICE_BYTES,"notice-size")
                        notices.append({"path":short,"bytes":n,"sha256":value})
        except (zipfile.BadZipFile,RuntimeError,NotImplementedError,OSError):
            raise ContractError("module-zip-invalid") from None
        canonical=hashlib.sha256()
        for path,value in sorted(entries.items()):canonical.update((value+"  "+path+"\n").encode("utf8"))
        h1="h1:"+base64.b64encode(canonical.digest()).decode()
        need(h1==row["h1"],"module-h1-mismatch")
        same_after(f,target,before,ident)
    return {**row,"archiveBytes":before.st_size,"archiveSHA256":rawsha.hexdigest(),
            "allCRCAndH1Verified":True,"regularFiles":len(entries),"unpackedBytes":total,
            "licenseCandidates":sorted(notices,key=lambda x:x["path"]),
            "legalScopeReviewed":False}

def check_licensed_module_sources(expected, module_proofs, independently_reviewed):
    # Presence of a LICENSE file does not establish permission or full
    # obligations. Every actual linked source must match reviewed identity
    # and its actual required legal files. Root/Go/vendor licensing separate.
    expected=linked_rows(expected)
    need(type(module_proofs) is list and type(independently_reviewed) is list and
         len(expected)==len(module_proofs)==len(independently_reviewed),"license-closure")
    def maprows(rows):
        d={}
        for row in rows:
            key=module_key({k:row[k] for k in ("module","version","h1")})
            need(key not in d,"license-duplicate");d[key]=row
        return d
    original=maprows(module_proofs);review=maprows(independently_reviewed)
    need(set(original)==set(review)=={module_key(x) for x in expected},"license-roster")
    for x in expected:
        key=module_key(x);p=original[key];r=review[key]
        need(all(p[k]==r[k]==x[k] for k in ("module","version","h1")) and p["allCRCAndH1Verified"] is True and
             exact_sha(p["archiveSHA256"]) and p["archiveSHA256"]==r["archiveSHA256"] and
             exact_sha(r["independentLegalEvidenceSHA256"]) and r["redistributionApproved"] is True,
             "license-unreviewed")
        need(type(r["obligations"]) is list and r["obligations"] and
             set(r["obligations"])<=OBLIGATIONS and len(set(r["obligations"]))==len(r["obligations"]),
             "license-obligations")
        candidates=p["licenseCandidates"];files=r["requiredNotices"]
        need(type(candidates) is list and type(files) is list and files and
             all(row in candidates for row in files) and len({z["path"] for z in files})==len(files),
             "license-notice-incomplete")
        if "corresponding-source" in r["obligations"]:
            need(r.get("requiredSourceArchiveSHA256")==p["archiveSHA256"],"license-source-incomplete")
        stem=relpath("source/modifications/modules/"+x["module"]+"/"+x["version"])
        reviewed_modification_members(r,stem,p["archiveSHA256"],())
    return True

def check_vendor_risk(actual,expected_prior,actual_role):
    # Prior B3 raw19 scope is data only, not authorization. Current exact
    # A4 physical roles and same-authority query must be independently reviewed.
    need(type(actual_role) is dict and actual_role.get("sourceEvidenceReviewed") is True and
         actual_role.get("sameActualCompilerAndScannerRole") is True and
         actual_role.get("actualBinarySHA256")==BINARY and
         actual_role.get("role")=="isolated-internal-shared-scanner" and
         exact_sha(actual_role.get("currentPublicAdvisoryEvidenceSHA256")),"risk-actual-role")
    need(type(actual) is list and len(actual)==len(expected_prior)==19,"risk-occurrences")
    key=lambda row:(row["module"],row["version"],row["id"])
    want={key(x):x for x in expected_prior};got={}
    need(len(want)==19,"risk-duplicate")
    for x in actual:
        need(type(x) is dict and set(x)=={"module","version","id","modified","officialDetailSHA256","decision"},"risk-schema")
        k=key(x);need(k in want and k not in got,"risk-unknown")
        old=want[k];need(all(x[f]==old[f] for f in ("module","version","id","modified","officialDetailSHA256")) and
                         x["decision"]==old["priorB3ScopeDecision"],"risk-changed")
        got[k]=x
    need(set(got)==set(want),"risk-missing")
    accepted=[x for x in actual if x["decision"]=="accepted-risk-not-fixed"]
    need(len(accepted)==1 and accepted[0]["id"]=="GO-2026-5970" and
         accepted[0]["module"]=="golang.org/x/text" and accepted[0]["version"]=="v0.37.0","risk-exception")
    return {"rawOccurrences":19,"officialScopeOrRepair":18,"acceptedRisk":1,
            "unresolvedThisExactSubset":0,"formalGatePassed":False}

def exact_member(path,n,h):
    path=relpath(path)
    need(type(n) is int and 0<=n<=MAX_MODULE_ZIP and exact_sha(h),"artifact-member-meta")
    return {"path":path,"bytes":n,"sha256":h}

def notice_member(prefix,entry):
    need(type(entry) is dict and set(entry)=={"path","bytes","sha256"},"license-notice-shape")
    return exact_member(prefix+"/"+relpath(entry["path"]),entry["bytes"],entry["sha256"])

def reviewed_modification_members(review,stem,official_source_sha,mandatory):
    # The actual legal review identifies the required changed source files
    # and their official origin and actual derivation evidence; no arbitrary
    # nonempty recipe or URL satisfies a modification obligation.
    values=review.get("requiredModificationMembers")
    need(type(values) is list and exact_sha(official_source_sha),"modification-roster")
    seen=set();out=[]
    for row in values:
        need(type(row) is dict and set(row)=={"path","bytes","sha256",
             "officialSourceSHA256","actualDerivationEvidenceSHA256"} and
             row["officialSourceSHA256"]==official_source_sha and
             exact_sha(row["actualDerivationEvidenceSHA256"]) and
             type(row["path"]) is str and row["path"].startswith(stem+"/") and
             row["path"] not in seen and type(row["bytes"]) is int and row["bytes"]>0,
             "modification-origin")
        seen.add(row["path"])
        out.append(exact_member(row["path"],row["bytes"],row["sha256"]))
    if "local-modifications" in review["obligations"]:
        need(bool(values) and set(mandatory)<=seen,"modification-incomplete")
    else:
        need(not mandatory and not values,"modification-obligation")
    return out

def checked_recipe_roster(spec,actual):
    fixed=spec.get("mandatoryPublicRecipeMembers");added=spec.get("mandatoryAdditionalRecipeMembers")
    need(type(fixed) is list and len(fixed)==3 and type(added) is list and len(added)==3 and actual==fixed+added,
         "fixed-recipe-roster")
    expected={}
    public=spec["publicRecipe"]
    for path,row in public["files"].items():
        if path.startswith("deploy/docker/trivy/"):
            name="source/recipe/"+path
            expected[name]={"path":name,"bytes":row["bytes"],"sha256":row["sha256"],
               "origin":{"repository":public["repository"],"commit":public["commit"],
                         "path":path,"gitBlob":row["gitBlob"]}}
    need(len(expected)==3 and {x["path"]:x for x in fixed}==expected,"fixed-recipe-origin")
    additional_names={"collector-build-recipe.patch","collect-public-linked-license-candidates.go","expected-public-linked-modules.json"}
    need({x["path"] for x in added}=={"source/recipe/"+n for n in additional_names} and
         all(x["origin"]=={"kind":"deterministic-a4-public-auxiliary-adaptation",
                  "baseRecipeCommit":public["commit"],"publicPreviewFile":x["path"].split("/")[-1]} for x in added),
         "adapted-recipe-origin")
    return [exact_member(x["path"],x["bytes"],x["sha256"]) for x in fixed+added]

def check_bundle_roster(spec,expected_modules,module_proofs,module_reviews,root_reviews,recipe_members,artifact_members):
    # Ensure exact mandatory recipe and actual modified source bytes are
    # present in addition to independently reviewed notices/source. Root
    # Trivy, Go stdlib and actual embedded vendors are not optional.
    check_licensed_module_sources(expected_modules,module_proofs,module_reviews)
    need(type(root_reviews) is list and len(root_reviews)==3 and
         {x["role"] for x in root_reviews}=={"upstream-trivy-and-maintenance","go-standard-library","actual-embedded-go-vendor"},
         "root-license-coverage")
    mandatory=spec.get("mandatoryRootModificationPaths")
    need(type(mandatory) is dict and set(mandatory)=={x["role"] for x in root_reviews} and
         all(type(v) is list and len(set(v))==len(v) for v in mandatory.values()),
         "root-modification-policy")
    fixed_trivy_stem="source/modifications/root/upstream-trivy-and-maintenance/"
    fixed_trivy_paths={fixed_trivy_stem+x for x in ("original-go.mod","original-go.sum","maintained-go.mod","maintained-go.sum","module-changes.patch")}
    need(set(mandatory["upstream-trivy-and-maintenance"])==fixed_trivy_paths,
         "root-modification-policy")
    source_by_module={(x["module"],x["version"]):x for x in module_proofs}
    required=checked_recipe_roster(spec,recipe_members)
    for row in module_reviews:
        p=source_by_module[(row["module"],row["version"])]
        stem=relpath(row["module"]+"/"+row["version"])
        required.extend(notice_member("licenses/modules/"+stem,n) for n in row["requiredNotices"])
        if "corresponding-source" in row["obligations"]:
            required.append(exact_member("source/modules/"+stem+"/module.zip",p["archiveBytes"],p["archiveSHA256"]))
        required.extend(reviewed_modification_members(row,"source/modifications/modules/"+stem,p["archiveSHA256"],()))
    for row in root_reviews:
        need(row.get("redistributionApproved") is True and row.get("actualSourceIdentityVerified") is True and
             exact_sha(row.get("independentLegalEvidenceSHA256")) and exact_sha(row.get("actualSourceSHA256")) and
             type(row.get("requiredNotices")) is list and row["requiredNotices"] and
             type(row.get("obligations")) is list and row["obligations"] and
             set(row["obligations"])<=OBLIGATIONS and len(set(row["obligations"]))==len(row["obligations"]),"root-license-unreviewed")
        stem="source/modifications/root/"+row["role"]
        required.extend(reviewed_modification_members(row,stem,row["actualSourceSHA256"],mandatory[row["role"]]))
        required.extend(notice_member("licenses/root/"+row["role"],n) for n in row["requiredNotices"])
        if "corresponding-source" in row["obligations"]:
            source=row.get("correspondingSourceMember",{})
            need(type(source) is dict and set(source)=={"path","bytes","sha256"} and
                 source["path"].startswith("source/root/"+row["role"]+"/") and
                 source["sha256"]==row["actualSourceSHA256"],"root-corresponding-source")
            required.append(exact_member(source["path"],source["bytes"],source["sha256"]))
    need(type(artifact_members) is list and all(type(x) is dict and set(x)=={"path","bytes","sha256"} for x in artifact_members),"artifact-roster-shape")
    key=lambda x:x["path"]
    need(len(required)==len({key(x) for x in required}) and len(artifact_members)==len({key(x) for x in artifact_members}) and
         sorted(required,key=key)==sorted(artifact_members,key=key),"artifact-license-closure")
    return True


def verified_distribution_zip(root,relative,expected_members):
    # Complete exact independently reviewed public source/notice allowlist.
    # An archive containing whole arbitrary module cache, raw scan, log,
    # credential or other unknown path cannot pass by matching the tool.
    need(type(expected_members) is list and expected_members,"artifact-members")
    want={}
    for row in expected_members:
        need(type(row) is dict and set(row)=={"path","bytes","sha256"},"artifact-member-meta")
        path=relpath(row["path"])
        need(path not in want and type(row["bytes"]) is int and 0<=row["bytes"]<=MAX_MODULE_ZIP and exact_sha(row["sha256"]),
             "artifact-member-meta")
        # Explicit, narrow public package categories only. No logs, caches,
        # scan reports, dotfiles or credentials are output categories.
        need(path.split("/")[0] in ("source","licenses","notices") and
             all(not x.startswith(".") for x in path.split("/")) and
             not re.search(r"(^|/)(secrets?|credentials?|raw-scans?|logs?|cache)(/|$)",path,re.I),"artifact-member-scope")
        want[path]=row
    need(sum(x["bytes"] for x in want.values())<=MAX_DISTRIBUTION_BYTES,"artifact-bounds")
    f,p,before,ident=safe_regular_handle(root,relative,MAX_DISTRIBUTION_BYTES)
    with f:
        outer=hashlib.sha256()
        for chunk in iter(lambda:f.read(1024**2),b""):outer.update(chunk)
        f.seek(0)
        try:
            with zipfile.ZipFile(f) as z:
                files=z.infolist();need(len(files)==len(want),"artifact-roster")
                seen=set()
                for i in files:
                    name=relpath(i.filename);need(name==i.orig_filename and name in want and name not in seen and
                                                  zip_regular(i) and i.file_size==want[name]["bytes"],"artifact-entry")
                    seen.add(name);entry=hashlib.sha256();n=0
                    with z.open(i) as src:
                        for data in iter(lambda:src.read(1024**2),b""):
                            n+=len(data);need(n<=i.file_size,"artifact-length");entry.update(data)
                    need(n==i.file_size and entry.hexdigest()==want[name]["sha256"],"artifact-entry-sha")
        except (zipfile.BadZipFile,RuntimeError,NotImplementedError,OSError):
            raise ContractError("artifact-zip-invalid") from None
        same_after(f,p,before,ident)
    return {"bytes":before.st_size,"sha256":outer.hexdigest(),"exactPublicMembers":len(want)}
