"""Restricted typed projection from actual verified private OCI evidence.

No raw log, binary, OCI, environment, filesystem dump or notice text output.
Private raw source/compile/test identities remain separate from whether an
official advisory applies; this collector-only step cannot certify a scan.
"""
from __future__ import annotations
import json
import re
from pathlib import Path

from shared_scanner_public_contract import (
    ContractError, need, digest, canon, exact_sha, module_key, linked_rows,
    h1_valid, parse_public_dep_only, relpath, SOURCE,
    check_bundle_roster,
)
from shared_scanner_workflow_gate import strict_json, read_regular, no_duplicate
from shared_scanner_build_collect import (
    COLLECTOR_FILE, GO_SHA, TRIVY, MOD_STEM, MOD_NAMES, validate_collector_directory,
)
from shared_scanner_oci import ROLE_FILES

IMPORT=re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+/-]{0,599}")
FILE=re.compile(r"[A-Za-z0-9_.+-]{1,200}\.go")
MATERIAL=re.compile(r"([a-f0-9]{64})  (\./[A-Za-z0-9.!_~+/@-]{1,900}\.(?:info|mod|zip))")
MAX_ROLE=96*1024**2

def stream_json(raw):
    need(type(raw) is bytes and 0<len(raw)<=MAX_ROLE,"role-json-size")
    try:text=raw.decode("utf8")
    except UnicodeError:raise ContractError("role-json-encoding") from None
    decoder=json.JSONDecoder(object_pairs_hook=no_duplicate,
        parse_constant=lambda _: (_ for _ in ()).throw(ContractError("role-json-constant")))
    rows=[];i=0
    while i<len(text):
        while i<len(text) and text[i] in " \n\r\t":i+=1
        if i==len(text):break
        need(len(rows)<50000,"role-json-count")
        o,i=decoder.raw_decode(text,i)
        need(type(o) is dict,"role-json-shape");rows.append(o)
    need(bool(rows),"role-json-empty")
    return rows

def source_identity(raw,spec):
    require={"upstream":"v0.77.0","source_commit":spec["upstream"]["commit"],
        "module_sum":spec["upstream"]["moduleH1"],"module_go_mod_sum":spec["upstream"]["goModH1"],
        "go_archive_sha256":GO_SHA,"x_net_selected":"v0.64.0",
        "x_net_sum":"h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=",
        "license":"Apache-2.0","kind":"local-maintenance-build-not-upstream-binary"}
    need(raw==("".join(k+"="+v+"\n" for k,v in require.items())).encode("ascii"),"role-source-identity")
    return require

def selected_modules(raw):
    selected={};main=0
    for o in stream_json(raw):
        need(o.get("Error") is None and o.get("Replace") is None,"role-module-unknown")
        if o.get("Main") is True:
            need(o.get("Path")==TRIVY["module"] and not o.get("Version"),"role-main")
            main+=1;continue
        row={"module":o.get("Path"),"version":o.get("Version"),"h1":o.get("Sum")}
        # Go list may show only go.mod checksum for audit-only modules. Keep
        # metadata-only status, not falsely report it as downloaded bytes.
        h=o.get("GoModSum")
        need(h is None or h1_valid(h),"role-mod-sum")
        if row["h1"] is None:
            row["h1"]=h or TRIVY["h1"]
            key=module_key(row);row["h1"]=None
        else:key=module_key(row)
        need(key[0] not in selected,"role-module-duplicate")
        selected[key[0]]={**row,"goModH1":h}
    need(main==1 and bool(selected),"role-main-count")
    return selected

def downloaded_modules(raw,selected):
    out={}
    for o in stream_json(raw):
        need(o.get("Error") is None and o.get("Replace") is None,"role-download-error")
        row={"module":o.get("Path"),"version":o.get("Version"),"h1":o.get("Sum")}
        key=module_key(row);h=o.get("GoModSum")
        old=selected.get(key[0])
        need(old is not None and old["version"]==key[1] and
             old["h1"] in (None,row["h1"]) and h1_valid(h) and old["goModH1"] in (None,h) and
             key[0] not in out,"role-download-module")
        out[key[0]]={**row,"goModH1":h}
    need(set(out)==set(selected),"role-download-closure")
    return out

def canonical_cache_path(module,version,extension):
    def esc(v):return "".join("!"+ch.lower() if "A"<=ch<="Z" else ch for ch in v)
    return "./"+esc(module)+"/@v/"+esc(version)+"."+extension

def physical_materials(raw,zip_paths,allmod,actual_linked,collector_rows):
    need(type(raw) is bytes and len(raw)<=MAX_ROLE and type(zip_paths) is bytes and
         len(zip_paths)<=MAX_ROLE,"role-material-bounds")
    entries={}
    for line in raw.decode("ascii").splitlines():
        m=MATERIAL.fullmatch(line);need(m and m[2] not in entries,"role-material-shape")
        entries[m[2]]=m[1]
    allowed={canonical_cache_path(m["module"],m["version"],e)
             for m in [*allmod.values(),TRIVY] for e in ("zip","mod","info")}
    # The resolver may materialize earlier versions during its legitimate
    # selection. Keep these separate as exact public coordinate observations,
    # never as the linked or final selected set and never auto-dispose them.
    need(bool(entries),"role-no-material")
    extra=[]
    def unescape(v):
        def repl(m):return m.group(1).upper()
        out=re.sub(r"!([a-z])",repl,v);need("!" not in out,"role-material-encoding")
        return out
    for path in sorted(set(entries)-allowed):
        need(path.startswith("./") and path.count("/@v/")==1,"role-material-coordinate")
        n,tail=path[2:].split("/@v/")
        v,kind=tail.rsplit(".",1)
        module,version=unescape(n),unescape(v)
        module_key({"module":module,"version":version,"h1":TRIVY["h1"]})
        need(kind in ("mod","info","zip") and canonical_cache_path(module,version,kind)==path,
             "role-material-coordinate")
        extra.append({"module":module,"version":version,"kind":kind,"sha256":entries[path]})
    listed=zip_paths.decode("ascii").splitlines()
    need(listed==sorted(set(listed)) and set(listed)=={x for x in entries if x.endswith(".zip")},
         "role-zip-list")
    for row,record in zip(actual_linked,collector_rows):
        path=canonical_cache_path(row["module"],row["version"],"zip")
        need(entries.get(path)==record["archiveSHA256"],"role-linked-physical-archive")
    # Retain every selected coordinate's actual pre-audit physical
    # .mod/.info/.zip hashes, including nonlinked selected modules. Empty
    # material rows are explicitly absent before audit; this is neither
    # proof of use nor a physical zero-risk assertion. Additional observed
    # resolver versions stay in their own separately typed table.
    linked_keys={(x["module"],x["version"]) for x in actual_linked}
    selected_actual=[];accounted=set()
    for m in sorted([*allmod.values(),TRIVY],key=lambda x:(x["module"],x["version"])):
        keys={k:canonical_cache_path(m["module"],m["version"],k) for k in ("info","mod","zip")}
        present=[{"kind":kind,"sha256":entries[path]} for kind,path in keys.items() if path in entries]
        accounted.update(path for path in keys.values() if path in entries)
        selected_actual.append({"module":m["module"],"version":m["version"],
             "role":"physical-cache-before-audit-not-proof-of-execution",
             "linkedInActualBinary":(m["module"],m["version"]) in linked_keys,
             "upstreamActualMain":m["module"]==TRIVY["module"] and m["version"]==TRIVY["version"],
             "actualMaterials":present})
    need(accounted==set(entries)&allowed and len(accounted)+len(extra)==len(entries),
         "role-material-physical-accounting")
    return {"actualMaterialCount":len(entries),"actualArchiveCount":len(listed),
            "actualMaterialSHA256":digest(raw),"actualArchiveListSHA256":digest(zip_paths),
            "actualSelectedBeforeAuditMaterialCount":len(accounted),
            "actualSelectedBeforeAuditMaterials":selected_actual,
            "otherObservedResolverMaterialsNotLinkedDisposition":extra}

def import_name(n,domains):
    need(type(n) is str and len(n)<=1200,"role-import-name")
    a=n.split(" [")
    need(len(a)<=2 and IMPORT.fullmatch(a[0]) and
         not any(x in ("",".","..") for x in a[0].split("/")),"role-import-name")
    if len(a)==2:
        need(a[1].endswith("]") and IMPORT.fullmatch(a[1][:-1]),"role-test-variant")
    for x in [a[0],*(z[:-1] for z in a[1:])]:
        need("." not in x.split("/")[0] or any(x==d or x.startswith(d+"/") or x==d+".test" for d in domains),
             "role-import-outside-public-modules")
    return n

# Official Go 1.27.5 list -test replaces a generated main's singleton
# _testmain.go with the OutputFile cache path. The fixed Trivy source has
# exactly these two test-owner packages. Do not weaken ordinary Go source
# basename matching, and never emit any absolute cache path.
GENERATED_TEST_MAIN_OWNERS=frozenset((
    "github.com/aquasecurity/trivy/pkg/version.test",
    "github.com/aquasecurity/trivy/pkg/version/doc.test",
))
GENERATED_TEST_CACHE=re.compile(r"/go-build-cache/([a-f0-9]{2})/([a-f0-9]{64})-d")
GENERATED_TEST_ROLE="go-generated-test-main"

def ordinary_go_files(xs):
    need(type(xs) is list and len(xs)<=5000 and
         all(type(x) is str and FILE.fullmatch(x) for x in xs) and len(xs)==len(set(xs)),
         "role-go-file-list")
    return xs

def project_test_package(r,domains):
    path=import_name(r.get("ImportPath"),domains)
    ignored=ordinary_go_files(r.get("IgnoredGoFiles",[]))
    if path not in GENERATED_TEST_MAIN_OWNERS:
        return {"ImportPath":path,"GoFiles":ordinary_go_files(r.get("GoFiles",[])),"IgnoredGoFiles":ignored}
    # The official generated pmain has Name=main, one GoFiles item. Its
    # role comes from the exact known test owner and compiler cache shape,
    # not from a generic path exception or a claim we re-opened cache data.
    need(r.get("Name")=="main","role-generated-test-main-name")
    files=r.get("GoFiles")
    need(type(files) is list and len(files)==1 and type(files[0]) is str,"role-generated-test-main-singleton")
    m=GENERATED_TEST_CACHE.fullmatch(files[0])
    need(m and m[1]==m[2][:2],"role-generated-test-main-cache")
    return {"ImportPath":path,"GoFiles":[],"IgnoredGoFiles":ignored,
            "GeneratedGoFiles":[{"role":GENERATED_TEST_ROLE,"goCacheOutputID":m[2]}]}

def validate_typed_test_packages(rows,domains):
    # Nested output guard: all ordinary paths remain basenames; generated
    # rows retain exactly one original file identity as a typed opaque
    # OutputID. No path or other arbitrary nested field may be published.
    need(type(rows) is list and len(rows)<=50000,"role-typed-test-roster")
    seen=set();owners=set()
    for row in rows:
        need(type(row) is dict,"role-typed-test-row")
        path=import_name(row.get("ImportPath"),domains)
        expected={"ImportPath","GoFiles","IgnoredGoFiles"}
        if path in GENERATED_TEST_MAIN_OWNERS:
            expected.add("GeneratedGoFiles")
        need(set(row)==expected,"role-typed-test-fields")
        ordinary_go_files(row["GoFiles"]);ordinary_go_files(row["IgnoredGoFiles"])
        if path in GENERATED_TEST_MAIN_OWNERS:
            generated=row["GeneratedGoFiles"]
            need(row["GoFiles"]==[] and type(generated) is list and len(generated)==1 and
                 type(generated[0]) is dict and set(generated[0])=={"role","goCacheOutputID"} and
                 generated[0]["role"]==GENERATED_TEST_ROLE and exact_sha(generated[0]["goCacheOutputID"]) and
                 path not in owners,"role-typed-generated-main")
            owners.add(path)
        key=canon(row)
        need(key not in seen,"role-tested-duplicate");seen.add(key)

def package_projection(compiled,test,modules):
    domains={TRIVY["module"],*modules}
    names=[import_name(x,domains) for x in compiled.decode("ascii").splitlines()]
    need(0<len(names)<=50000 and len(names)==len(set(names)),"role-compiled-roster")
    rows=[project_test_package(r,domains) for r in stream_json(test)]
    validate_typed_test_packages(rows,domains)
    return {"compiledPackages":sorted(names),"testPackages":sorted(rows,key=canon)}

CANDIDATE_PHASES=frozenset(('actual-linked-build-info', 'actual-package-role', 'actual-physical-materials', 'candidate-reopen', 'downloaded-modules', 'linked-download-crosscheck', 'preaudit-cache-identity', 'private-role-files', 'selected-modules', 'source-and-report', 'upstream-source-identity'))
CANDIDATE_FIXED_ERRORS=frozenset(('build-info-bounds', 'linked-duplicate', 'linked-replacement', 'linked-roster', 'linked-roster-changed', 'linked-shape', 'public-module-coordinate', 'role-actual-cache-mutated', 'role-candidate-reopen', 'role-compiled-roster', 'role-download-closure', 'role-download-error', 'role-download-module', 'role-generated-test-main-cache', 'role-generated-test-main-name', 'role-generated-test-main-singleton', 'role-go-file-list', 'role-import-name', 'role-import-outside-public-modules', 'role-json-constant', 'role-json-count', 'role-json-empty', 'role-json-encoding', 'role-json-shape', 'role-json-size', 'role-linked-download', 'role-linked-physical-archive', 'role-main', 'role-main-count', 'role-material-bounds', 'role-material-coordinate', 'role-material-encoding', 'role-material-physical-accounting', 'role-material-shape', 'role-mod-sum', 'role-module-duplicate', 'role-module-unknown', 'role-no-material', 'role-private', 'role-source-identity', 'role-test-variant', 'role-tested-duplicate', 'role-trivy-license', 'role-typed-generated-main', 'role-typed-test-fields', 'role-typed-test-roster', 'role-typed-test-row', 'role-upstream-source-archive', 'role-zip-list'))

def candidate_error_category(error):
    if type(error) is ContractError and len(error.args)==1 and type(error.args[0]) is str:
        return error.args[0] if error.args[0] in CANDIDATE_FIXED_ERRORS else "unknown"
    if isinstance(error,json.JSONDecodeError):return "json-decode"
    if isinstance(error,UnicodeError):return "encoding"
    if isinstance(error,KeyError):return "missing-typed-field"
    if isinstance(error,TypeError):return "typed-field-type"
    if isinstance(error,OSError):return "io"
    return "unknown"

CANDIDATE_ERROR_CATEGORIES=CANDIDATE_FIXED_ERRORS|{"json-decode","encoding","missing-typed-field","typed-field-type","io","unknown","cleanup-failure"}

class CandidateProjectionFailure(ContractError):
    def __init__(self,phase,error):
        super().__init__("candidate-public-projection-failed")
        self.safe_phase=phase if type(phase) is str and phase in CANDIDATE_PHASES else "unknown"
        self.safe_category=candidate_error_category(error)

def public_candidate_failure_projection(error,cleanup_failed):
    phase="unknown";category="unknown"
    if cleanup_failed:
        category="cleanup-failure"
    elif isinstance(error,CandidateProjectionFailure):
        phase=error.safe_phase if type(error.safe_phase) is str and error.safe_phase in CANDIDATE_PHASES else "unknown"
        category=error.safe_category if type(error.safe_category) is str and error.safe_category in CANDIDATE_ERROR_CATEGORIES else "unknown"
    else:
        category=candidate_error_category(error)
    return {"candidatePhase":phase,"candidateCategory":category}

def public_candidate_projection(private_root,projection_bytes,spec,oci_proof):
    phase="private-role-files"
    try:
        # Exact private actual build evidence obtained only after OCI/ELF checks.
        phase="private-role-files"
        raw_roles={n:read_regular(private_root/"role-private",n,MAX_ROLE) for n in ROLE_FILES}
        phase="candidate-reopen"
        candidate_report,actual_files,module_patch=validate_collector_directory(
            private_root/"candidate",projection_bytes,spec)
        collector=strict_json(read_regular(private_root/"candidate",COLLECTOR_FILE,8*1024**2))
        need(candidate_report==oci_proof["candidate"],"role-candidate-reopen")
        phase="actual-linked-build-info"
        fixed=linked_rows(strict_json(projection_bytes)["modules"])
        linked=parse_public_dep_only(raw_roles["build-info.txt"],fixed)
        phase="selected-modules"
        selected=selected_modules(raw_roles["selected-modules.json"])
        phase="downloaded-modules"
        downloaded=downloaded_modules(raw_roles["module-downloads.json"],selected)
        phase="linked-download-crosscheck"
        for row in linked:
            need(all(downloaded.get(row["module"],{}).get(k)==row[k] for k in ("module","version","h1")),
                 "role-linked-download")
        phase="preaudit-cache-identity"
        need(raw_roles["actual-module-materials.txt"]==raw_roles["actual-module-materials-after-audit.txt"] and
             raw_roles["actual-module-zips.txt"]==raw_roles["actual-module-zips-after-audit.txt"],
             "role-actual-cache-mutated")
        phase="upstream-source-identity"
        need(digest(raw_roles["LICENSE"])==spec["upstream"]["rootLicenseSHA256"],"role-trivy-license")
        up=collector["upstreamTrivy"]
        need(strict_json(raw_roles["source-archive.json"])=={
            "moduleH1":up["h1"],"zipSHA256":up["archiveSHA256"],
            "zipBytes":up["archiveBytes"],"files":up["regularFiles"]},
             "role-upstream-source-archive")
        phase="actual-package-role"
        package=package_projection(raw_roles["compiled-packages.txt"],raw_roles["test-packages.json"],downloaded)
        phase="actual-physical-materials"
        material=physical_materials(raw_roles["actual-module-materials.txt"],raw_roles["actual-module-zips.txt"],
                                    downloaded,linked,collector["records"])
        # Fixed whitelist: every value is mechanically derived from already
        # authenticated public role files. No raw file, build args, path to host,
        # license content, source ZIP or binary is exported here.
        phase="source-and-report"
        role=source_identity(raw_roles["source-identity.txt"],spec)
        mods=[{"path":MOD_STEM+n,**actual_files[MOD_STEM+n]} for n in MOD_NAMES]
        mods.append({"path":MOD_STEM+"module-changes.patch","bytes":len(module_patch),"sha256":digest(module_patch)})
        report={"scope":"public typed source and license candidates, not redistribution or scan approval",
                "roleSourceIdentity":role,"binarySHA256":spec["expectedBinarySHA256"],
                "ociIdentity":oci_proof["oci"],"actualLinkedModules":linked,
                "actualModuleProofs":collector["records"],"actualUpstreamTrivy":collector["upstreamTrivy"],
                "actualGoSourceNoticeCandidates":collector["goSourceNoticeCandidates"],
                "actualModuleModifications":mods,"actualRoleFileSHA256":{k:digest(v) for k,v in raw_roles.items()},
                "actualSelectedModuleCount":len(selected),"actualDownloadVerifiedCount":len(downloaded),
                "actualSelectedPublicModules":list(sorted(downloaded.values(),key=lambda x:x["module"])),
                "actualPhysicalMaterials":material,**package,
                "actualCompilerRoleReindependentReviewRequired":True,
                "actualPhysicalFullScanReviewed":False,"actualLegalClearance":False,
                "toolPublicationAllowed":False}
        return report,actual_files,module_patch
    except Exception as error:
        raise CandidateProjectionFailure(phase,error) from None


def bind_actual_root_legal_reviews(candidate_report,actual_files,module_patch,root_reviews):
    # A root's legal review can identify only candidate-present actual bytes.
    # Candidate Go root/material declarations remain actual fixed official
    # publication identity, not proof of corresponding-source sufficiency.
    need(type(root_reviews) is list and len(root_reviews)==3,"actual-root-review-roster")
    byrole={r["role"]:r for r in root_reviews}
    need(set(byrole)=={"upstream-trivy-and-maintenance","go-standard-library","actual-embedded-go-vendor"},
         "actual-root-review-roster")
    trivy=candidate_report["actualUpstreamTrivy"]["archiveSHA256"]
    mods=candidate_report["actualModuleModifications"]
    computed=[{"path":MOD_STEM+n,**actual_files[MOD_STEM+n]} for n in MOD_NAMES]
    computed.append({"path":MOD_STEM+"module-changes.patch","bytes":len(module_patch),"sha256":digest(module_patch)})
    need(mods==computed,"actual-root-patch-bytes")
    derivation=digest(canon({"officialSourceSHA256":trivy,"actualModifications":computed}))
    for role,r in byrole.items():
        archive=trivy if role=="upstream-trivy-and-maintenance" else GO_SHA
        need(r.get("actualSourceSHA256")==archive,"actual-root-source-sha")
        prefix=("licenses/modules/"+TRIVY["module"]+"/"+TRIVY["version"]+"/"
                if role=="upstream-trivy-and-maintenance" else "licenses/root/"+role+"/")
        notices=r.get("requiredNotices")
        need(type(notices) is list and bool(notices) and len({x["path"] for x in notices})==len(notices),
             "actual-root-notice-roster")
        for n in notices:
            need(type(n) is dict and set(n)=={"path","bytes","sha256"} and
                 actual_files.get(prefix+relpath(n["path"]))=={"bytes":n["bytes"],"sha256":n["sha256"]},
                 "actual-root-notice-bytes")
        required=r.get("requiredModificationMembers")
        if role=="upstream-trivy-and-maintenance":
            need(r.get("requiredModificationMembers")==[{**x,"officialSourceSHA256":trivy,
                 "actualDerivationEvidenceSHA256":derivation} for x in computed],
                 "actual-root-modification-bytes")
        else:need(required==[],"actual-uncollected-modification")
        # Exact corresponding-source ZIP(s) require a later independently
        # approved, actually physically collected and verified source member.
        # Collection-only artifacts never satisfy such obligations by a URL.
        if "corresponding-source" in r.get("obligations",[]):
            need(role=="upstream-trivy-and-maintenance","actual-go-corresponding-source-not-yet-collected")
            path="source/root/upstream-trivy-and-maintenance/original-trivy-module.zip"
            actual={"bytes":candidate_report["actualUpstreamTrivy"]["archiveBytes"],"sha256":trivy}
            need(actual_files.get(path)==actual and r.get("correspondingSourceMember")=={"path":path,**actual},
                 "actual-root-corresponding-source-not-yet-collected")
    return {"actualRootNoticeAndModificationBinding":True,
            "actualDerivationEvidenceSHA256":derivation,"fullLegalClearance":False}



def bind_actual_module_legal_reviews(candidate_report,actual_files,module_reviews):
    # Independent legal decisions can choose only actual already H1/CRC
    # verified official material. Future legal approval itself is not made
    # here; actual corresponding-source ZIPs must be present in the exact
    # independently approved collector request roster and physical tree.
    from shared_scanner_public_contract import check_licensed_module_sources
    expected=candidate_report["actualLinkedModules"]
    proofs=candidate_report["actualModuleProofs"]
    check_licensed_module_sources(expected,proofs,module_reviews)
    actual={(p["module"],p["version"]):p for p in proofs}
    for row in module_reviews:
        key=(row["module"],row["version"]);p=actual[key]
        stem=key[0]+"/"+key[1]
        for n in row["requiredNotices"]:
            need(actual_files.get("licenses/modules/"+stem+"/"+n["path"])==
                 {"bytes":n["bytes"],"sha256":n["sha256"]},"actual-module-notice-bytes")
        if "corresponding-source" in row["obligations"]:
            path="source/modules/"+stem+"/module.zip"
            need(actual_files.get(path)=={"bytes":p["archiveBytes"],"sha256":p["archiveSHA256"]},
                 "actual-module-corresponding-source-not-yet-collected")
        # Current recipe modifies Trivy's own lock only. An assertion of
        # separate local edits to a dependency is outside this source scope.
        need(row["requiredModificationMembers"]==[] and "local-modifications" not in row["obligations"],
             "actual-module-uncollected-modifications")
    return {"actualExternalModuleNoticesAndSourcesBound":True,"fullLegalClearance":False}
