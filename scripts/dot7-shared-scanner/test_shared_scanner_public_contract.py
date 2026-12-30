"""Synthetic archive/identity/license checks only; no binaries or Go executed."""
import base64
import hashlib
import io
import os
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile

import shared_scanner_public_contract as c

def H(s):return hashlib.sha256(s).hexdigest()

def h1(entries):
    buf=b"".join((H(v)+"  "+k+"\n").encode() for k,v in sorted(entries.items()))
    return "h1:"+base64.b64encode(hashlib.sha256(buf).digest()).decode()

def zip_bytes(entries,symlink=False):
    raw=io.BytesIO()
    with zipfile.ZipFile(raw,"w",compression=zipfile.ZIP_DEFLATED) as z:
        for name,data in entries:
            if symlink and name.endswith("link"):
                x=zipfile.ZipInfo(name);x.create_system=3;x.external_attr=0o120777<<16
                z.writestr(x,data)
            else:z.writestr(name,data)
    return raw.getvalue()

def elf(dynamic=0,machine=62,entry=0x401000):
    raw=bytearray(128)
    raw[:16]=b"\x7fELF\x02\x01\x01\x00"+bytes(8)
    raw[16:64]=struct.pack("<HHIQQQIHHHHHH",2,machine,1,entry,64,0,0,64,56,1,0,0,0)
    # Ordinary executable PT_LOAD in bounded file.
    raw[64:120]=struct.pack("<IIQQQQQQ",dynamic or 1,5,120,0x401000,0,8,8,4096)
    raw[120:128]=b"PUBLIC!!"
    return bytes(raw)

class ContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
    def write(self,name,data):
        p=self.root/name
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(data);return p

    def test_actual_dep_only_exact_roster(self):
        row={"module":"golang.org/x/text","version":"v0.1.2","h1":h1({"demo":b"x"})}
        info=(b"go1.27.5\n\tdep\t"+row["module"].encode()+b"\t"+row["version"].encode()+b"\t"+row["h1"].encode()+b"\n\tbuild\tSYNTHETIC_PRIVATE=never project\n")
        self.assertEqual(c.parse_public_dep_only(info,[row]),[row])
        for raw in (info+info,info.replace(b"v0.1.2",b"v0.1.3"),info+b"\t=>\tprivate\n"):
            with self.assertRaises(c.ContractError):c.parse_public_dep_only(raw,[row])

    def test_static_elf_and_wrong_identity(self):
        raw=elf()
        self.assertTrue(c.verify_static_stream(io.BytesIO(raw),len(raw),H(raw))["dynamicSegmentAbsent"])
        for bad in (elf(dynamic=2),elf(dynamic=3),elf(machine=183),elf(entry=0)):
            with self.assertRaises(c.ContractError):c.verify_static_stream(io.BytesIO(bad),len(bad),H(bad))
        with self.assertRaises(c.ContractError):c.verify_static_stream(io.BytesIO(raw),len(raw),"0"*64)

    def test_static_file_same_root_and_no_hardlink(self):
        raw=elf();p=self.write("public-tool",raw)
        self.assertEqual(c.verify_static_file(self.root,"public-tool",H(raw))["bytes"],len(raw))
        # Windows sandbox rejected creation of a real hard link in the first
        # pure run. Do not attempt that operation again. Simulate only the
        # opened descriptor's hard-link-count field as a negative predicate.
        from unittest.mock import patch
        from types import SimpleNamespace
        v=p.stat()
        mock=SimpleNamespace(st_dev=v.st_dev,st_ino=v.st_ino,st_size=v.st_size,
             st_mtime_ns=v.st_mtime_ns,st_mode=v.st_mode,st_nlink=2)
        with patch.object(c.os,"fstat",return_value=mock):
            with self.assertRaises(c.ContractError):c.verify_static_file(self.root,"public-tool",H(raw))
        with self.assertRaises(c.ContractError):c.verify_static_file(self.root,"../nonpublic",H(raw))

    def module_data(self):
        source={"example.org/module@v1.2.3/LICENSE":b"synthetic license only for test",
                "example.org/module@v1.2.3/src/file.go":b"public nonexecuted synthetic"}
        row={"module":"example.org/module","version":"v1.2.3","h1":h1(source)}
        self.write("module.zip",zip_bytes(list(source.items())))
        return row,source

    def test_module_crc_and_canonical_h1_notice_presence_not_approval(self):
        row,_=self.module_data()
        r=c.module_archive_proof(self.root,"module.zip",row)
        self.assertTrue(r["allCRCAndH1Verified"])
        self.assertFalse(r["legalScopeReviewed"])
        self.assertEqual(r["licenseCandidates"][0]["path"],"LICENSE")
        with self.assertRaises(c.ContractError):
            c.module_archive_proof(self.root,"module.zip",dict(row,h1=h1({"bogus":b"wrong"})))

    def test_zip_unknown_traversal_or_link_refused(self):
        row,source=self.module_data()
        pre=row["module"]+"@"+row["version"]+"/"
        for entries,link in ((list(source.items())+[(pre+"../outside",b"x")],False),
                             (list(source.items())+[(pre+"link",b"x")],True),
                             (list(source.items())+[(pre+"x",b"1"),(pre+"x",b"2")],False)):
            self.write("bad.zip",zip_bytes(entries,link))
            with self.assertRaises(c.ContractError):c.module_archive_proof(self.root,"bad.zip",row)

    def test_complete_licenses_actual_h1_and_corresponding_source_required(self):
        row,_=self.module_data()
        p=c.module_archive_proof(self.root,"module.zip",row)
        r={**row,"archiveSHA256":p["archiveSHA256"],"independentLegalEvidenceSHA256":"a"*64,
           "redistributionApproved":True,"obligations":["license-text","corresponding-source"],
           "requiredNotices":p["licenseCandidates"],"requiredSourceArchiveSHA256":p["archiveSHA256"],"requiredModificationMembers":[]}
        self.assertTrue(c.check_licensed_module_sources([row],[p],[r]))
        for changed in (dict(r,redistributionApproved=False),dict(r,archiveSHA256="0"*64),
                        dict(r,requiredNotices=[]),dict(r,requiredSourceArchiveSHA256="0"*64),
                        dict(r,obligations=["unknown-publication-policy"])):
            with self.assertRaises(c.ContractError):c.check_licensed_module_sources([row],[p],[changed])
        with self.assertRaises(c.ContractError):c.check_licensed_module_sources([row],[p],[])

    def test_public_bundle_must_contain_actual_required_source_and_root_notices(self):
        import json
        spec=json.loads(Path(__file__).with_name("material.json").read_bytes())
        row,_=self.module_data()
        p=c.module_archive_proof(self.root,"module.zip",row)
        r={**row,"archiveSHA256":p["archiveSHA256"],"independentLegalEvidenceSHA256":"a"*64,
           "redistributionApproved":True,"obligations":["license-text","corresponding-source"],
           "requiredNotices":p["licenseCandidates"],"requiredSourceArchiveSHA256":p["archiveSHA256"],
           "requiredModificationMembers":[]}
        root_notice={"path":"LICENSE","bytes":1,"sha256":H(b"x")}
        roots=[{"role":role,"redistributionApproved":True,"actualSourceIdentityVerified":True,
                "independentLegalEvidenceSHA256":"a"*64,"actualSourceSHA256":"b"*64,
                "requiredNotices":[root_notice],"obligations":["license-text"],"requiredModificationMembers":[]} for role in
               ("upstream-trivy-and-maintenance","go-standard-library","actual-embedded-go-vendor")]
        roots[0]["obligations"].append("local-modifications")
        roots[0]["requiredModificationMembers"]=[
          {"path":name,"bytes":1,"sha256":H(b"m"),"officialSourceSHA256":"b"*64,
           "actualDerivationEvidenceSHA256":"c"*64} for name in
          spec["mandatoryRootModificationPaths"]["upstream-trivy-and-maintenance"]]
        recipe=spec["mandatoryPublicRecipeMembers"]+spec["mandatoryAdditionalRecipeMembers"]
        expected=[{k:x[k] for k in ("path","bytes","sha256")} for x in recipe]+[
            {"path":"licenses/modules/"+row["module"]+"/"+row["version"]+"/"+n["path"],
             "bytes":n["bytes"],"sha256":n["sha256"]} for n in p["licenseCandidates"]]
        expected.append({"path":"source/modules/"+row["module"]+"/"+row["version"]+"/module.zip",
                         "bytes":p["archiveBytes"],"sha256":p["archiveSHA256"]})
        expected.extend({"path":"licenses/root/"+z["role"]+"/LICENSE","bytes":1,"sha256":H(b"x")} for z in roots)
        expected.extend({k:x[k] for k in ("path","bytes","sha256")} for x in roots[0]["requiredModificationMembers"])
        self.assertTrue(c.check_bundle_roster(spec,[row],[p],[r],roots,recipe,expected))
        for bad in (expected[:-1], [x for x in expected if not x["path"].endswith("module.zip")],
                    expected+[{"path":"licenses/unrelated/file","bytes":0,"sha256":H(b"")}]):
            with self.assertRaises(c.ContractError):c.check_bundle_roster(spec,[row],[p],[r],roots,recipe,bad)
        with self.assertRaises(c.ContractError):c.check_bundle_roster(spec,[row],[p],[r],roots[:2],recipe,expected)
        # A nonempty but arbitrary recipe is not the immutable reviewed recipe.
        with self.assertRaises(c.ContractError):c.check_bundle_roster(spec,[row],[p],[r],roots,[recipe[0]],expected)
        from copy import deepcopy
        short=deepcopy(roots);short[0]["requiredModificationMembers"].pop()
        with self.assertRaises(c.ContractError):c.check_bundle_roster(spec,[row],[p],[r],short,recipe,expected)
        wrong=deepcopy(roots);wrong[0]["requiredModificationMembers"][0]["officialSourceSHA256"]="0"*64
        with self.assertRaises(c.ContractError):c.check_bundle_roster(spec,[row],[p],[r],wrong,recipe,expected)
        with self.assertRaises(c.ContractError):c.check_bundle_roster(spec,[row],[p],[r],roots,recipe,[x for x in expected if not x["path"].endswith("maintenance.patch") and not x["path"].endswith("module-changes.patch")])

    def test_module_modification_obligation_requires_real_members(self):
        row,_=self.module_data()
        p=c.module_archive_proof(self.root,"module.zip",row)
        r={**row,"archiveSHA256":p["archiveSHA256"],"independentLegalEvidenceSHA256":"a"*64,
           "redistributionApproved":True,"obligations":["license-text","local-modifications"],
           "requiredNotices":p["licenseCandidates"],"requiredModificationMembers":[]}
        with self.assertRaises(c.ContractError):c.check_licensed_module_sources([row],[p],[r])

    def test_manual_preview_source_identity(self):
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Linux","RUNNER_ARCH":"X64",
             "GITHUB_REPOSITORY":c.REPO,"GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_REF":c.BRANCH,
             "GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"1"*40,"GITHUB_RUN_ID":"123",
             "GITHUB_JOB":c.JOB,"GITHUB_WORKFLOW_REF":c.WORKFLOW_REF,"GITHUB_WORKFLOW_SHA":"1"*40}
        self.assertEqual(c.hosted_preview_identity(env,"1"*40,c.BASE)["runId"],123)
        for k,v in (("GITHUB_EVENT_NAME","pull_request_target"),("RUNNER_ENVIRONMENT","self-hosted"),
                    ("GITHUB_REF","refs/heads/main"),("GITHUB_RUN_ATTEMPT","2"),("RUNNER_ARCH","ARM64"),
                    ("GITHUB_JOB","verify"),("GITHUB_WORKFLOW_REF","unexpected"),("GITHUB_WORKFLOW_SHA","0"*40)):
            with self.assertRaises(c.ContractError):c.hosted_preview_identity(env|{k:v},"1"*40,c.BASE)
        with self.assertRaises(c.ContractError):c.hosted_preview_identity(env,"1"*40,"0"*40)

    def test_missing_review_pins_and_mismatched_proof_refuse(self):
        proofs={x:b"synthetic proof" for x in c.PIN_KEYS}
        spec={x:H(b"synthetic proof") for x in c.PIN_KEYS}
        self.assertTrue(c.require_publish_pins(spec,proofs))
        for key in c.PIN_KEYS:
            with self.assertRaises(c.ContractError):c.require_publish_pins(spec|{key:None},proofs)
            with self.assertRaises(c.ContractError):c.require_publish_pins(spec,proofs|{key:b"other"})

    def test_vendor_scope_only_one_actual_accepted_risk(self):
        import json
        spec=json.loads(Path(__file__).with_name("material.json").read_bytes())
        prior=spec["priorExactVendorObservations"]
        actual=[{k:x[k] for k in ("module","version","id","modified","officialDetailSHA256")}|{"decision":x["priorB3ScopeDecision"]} for x in prior]
        role={"sourceEvidenceReviewed":True,"sameActualCompilerAndScannerRole":True,"actualBinarySHA256":c.BINARY,
              "role":"isolated-internal-shared-scanner","currentPublicAdvisoryEvidenceSHA256":"2"*64}
        out=c.check_vendor_risk(actual,prior,role)
        self.assertEqual(out["acceptedRisk"],1)
        self.assertFalse(out["formalGatePassed"])
        for bad in (actual[:-1],actual+[actual[0]], [dict(actual[0],modified="other")]+actual[1:],
                    [dict(actual[0],decision="accepted-risk-not-fixed")]+actual[1:]):
            with self.assertRaises(c.ContractError):c.check_vendor_risk(bad,prior,role)
        with self.assertRaises(c.ContractError):c.check_vendor_risk(actual,prior,role|{"role":"production"})

    def test_artifact_zip_exact_public_only(self):
        entries=[("licenses/example/LICENSE",b"synthetic public text"),("source/example.zip",b"synthetic required source")];w=[{"path":n,"bytes":len(b),"sha256":H(b)} for n,b in entries]
        self.write("public.zip",zip_bytes(entries))
        self.assertEqual(c.verified_distribution_zip(self.root,"public.zip",w)["exactPublicMembers"],2)
        for bad in (entries+[("raw-scans/report.json",b"x")],[(entries[0][0],b"wrong")]+entries[1:],entries[:1]):
            self.write("bad-public.zip",zip_bytes(bad))
            with self.assertRaises(c.ContractError):c.verified_distribution_zip(self.root,"bad-public.zip",w)
        badw=w+[{"path":"licenses/secrets/user.txt","bytes":0,"sha256":H(b"")}]
        with self.assertRaises(c.ContractError):c.verified_distribution_zip(self.root,"public.zip",badw)

if __name__=="__main__":unittest.main()
