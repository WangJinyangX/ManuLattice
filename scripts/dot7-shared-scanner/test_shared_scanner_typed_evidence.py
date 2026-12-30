"""Pure typed evidence and actual-root binding tests only."""
import base64
import copy
import json
import unittest
from shared_scanner_public_contract import ContractError,canon,digest
from shared_scanner_typed_evidence import (
    bind_actual_root_legal_reviews,bind_actual_module_legal_reviews,source_identity,
    physical_materials,package_projection,selected_modules,downloaded_modules,
    MOD_STEM,MOD_NAMES,TRIVY,GO_SHA,canonical_cache_path,
)
H="h1:"+base64.b64encode(b"x"*32).decode()
class EvidenceTests(unittest.TestCase):
    def root_fixture(self):
        trivy="a"*64;actual={}
        roles=["upstream-trivy-and-maintenance","go-standard-library","actual-embedded-go-vendor"]
        notices=[]
        for role in roles:
            p=("licenses/modules/"+TRIVY["module"]+"/"+TRIVY["version"]+"/LICENSE"
               if role==roles[0] else "licenses/root/"+role+"/LICENSE")
            actual[p]={"bytes":5,"sha256":"b"*64}
            notices.append({"path":"LICENSE",**actual[p]})
        for n in MOD_NAMES:actual[MOD_STEM+n]={"bytes":8,"sha256":"c"*64}
        patch=b"synthetic patch only"
        mods=[{"path":MOD_STEM+n,**actual[MOD_STEM+n]} for n in MOD_NAMES]
        mods.append({"path":MOD_STEM+"module-changes.patch","bytes":len(patch),"sha256":digest(patch)})
        deriv=digest(canon({"officialSourceSHA256":trivy,"actualModifications":mods}))
        reviews=[{"role":role,"actualSourceSHA256":trivy if role==roles[0] else GO_SHA,
                  "requiredNotices":[notice],"requiredModificationMembers":
                  ([{**x,"officialSourceSHA256":trivy,"actualDerivationEvidenceSHA256":deriv} for x in mods]
                   if role==roles[0] else []),"obligations":["notice-and-attribution","local-modifications"] if role==roles[0] else ["notice-and-attribution"]}
                 for role,notice in zip(roles,notices)]
        report={"actualUpstreamTrivy":{"archiveSHA256":trivy,"archiveBytes":32},"actualModuleModifications":mods}
        return report,actual,patch,reviews

    def test_actual_root_bytes_and_derivation(self):
        report,actual,patch,reviews=self.root_fixture()
        ok=bind_actual_root_legal_reviews(report,actual,patch,reviews)
        self.assertTrue(ok["actualRootNoticeAndModificationBinding"])
        self.assertFalse(ok["fullLegalClearance"])
        bad=copy.deepcopy(reviews);bad[0]["actualSourceSHA256"]="d"*64
        with self.assertRaises(ContractError):bind_actual_root_legal_reviews(report,actual,patch,bad)
        bad=copy.deepcopy(reviews);bad[1]["requiredNotices"][0]["sha256"]="d"*64
        with self.assertRaises(ContractError):bind_actual_root_legal_reviews(report,actual,patch,bad)
        bad=copy.deepcopy(reviews);bad[0]["requiredModificationMembers"][0]["sha256"]="d"*64
        with self.assertRaises(ContractError):bind_actual_root_legal_reviews(report,actual,patch,bad)
        with self.assertRaises(ContractError):bind_actual_root_legal_reviews(report,actual,b"changed",reviews)

    def test_actual_root_missing_source(self):
        report,actual,patch,reviews=self.root_fixture()
        reviews[0]["obligations"].append("corresponding-source")
        path="source/root/upstream-trivy-and-maintenance/original-trivy-module.zip"
        reviews[0]["correspondingSourceMember"]={"path":path,"bytes":32,"sha256":"a"*64}
        with self.assertRaises(ContractError):bind_actual_root_legal_reviews(report,actual,patch,reviews)
        actual[path]={"bytes":32,"sha256":"a"*64}
        self.assertTrue(bind_actual_root_legal_reviews(report,actual,patch,reviews)["actualRootNoticeAndModificationBinding"])

    def test_actual_module_notice_and_source(self):
        row={"module":"example.org/module","version":"v1.2.3","h1":H}
        notice={"path":"LICENSE","bytes":5,"sha256":"a"*64}
        proof={**row,"archiveBytes":500,"archiveSHA256":"b"*64,"allCRCAndH1Verified":True,
               "licenseCandidates":[notice]}
        review={**row,"archiveSHA256":"b"*64,"independentLegalEvidenceSHA256":"c"*64,
                "redistributionApproved":True,"obligations":["notice-and-attribution"],"requiredNotices":[notice],
                "requiredModificationMembers":[]}
        actual={"licenses/modules/example.org/module/v1.2.3/LICENSE":{"bytes":5,"sha256":"a"*64}}
        report={"actualLinkedModules":[row],"actualModuleProofs":[proof]}
        self.assertTrue(bind_actual_module_legal_reviews(report,actual,[review])["actualExternalModuleNoticesAndSourcesBound"])
        bad={**review,"obligations":["notice-and-attribution","corresponding-source"],"requiredSourceArchiveSHA256":"b"*64}
        with self.assertRaises(ContractError):bind_actual_module_legal_reviews(report,actual,[bad])
        actual["source/modules/example.org/module/v1.2.3/module.zip"]={"bytes":500,"sha256":"b"*64}
        self.assertTrue(bind_actual_module_legal_reviews(report,actual,[bad])["actualExternalModuleNoticesAndSourcesBound"])

    def test_actual_public_package_projection_rejects_path(self):
        typed=package_projection(b"fmt\nexample.org/module/p\n",
                b'{"ImportPath":"example.org/module/p","GoFiles":["x.go"],"IgnoredGoFiles":[],"Dir":"ignored"}',
                {"example.org/module":{}})
        self.assertEqual(typed["testPackages"],[{"ImportPath":"example.org/module/p","GoFiles":["x.go"],"IgnoredGoFiles":[]}])
        with self.assertRaises(ContractError):package_projection(b"private.local/unknown\n",b"{}",{"example.org/module":{}})
        with self.assertRaises(ContractError):package_projection(b"fmt\n",b'{"ImportPath":"fmt","GoFiles":["../x.go"]}',{})

    def test_selected_downloaded_and_material_roles(self):
        selected=selected_modules((json.dumps({"Main":True,"Path":TRIVY["module"]})+
            json.dumps({"Path":"example.org/module","Version":"v1.2.3","GoModSum":H})).encode())
        downloads=downloaded_modules(json.dumps({"Path":"example.org/module","Version":"v1.2.3","Sum":H,"GoModSum":H}).encode(),selected)
        self.assertIsNone(selected["example.org/module"]["h1"])
        row={"module":"example.org/module","version":"v1.2.3","h1":H}
        new=canonical_cache_path(row["module"],row["version"],"zip")
        old=canonical_cache_path(row["module"],"v1.2.2","mod")
        raw=(("a"*64+"  "+new+"\n")+("b"*64+"  "+old+"\n")).encode()
        ans=physical_materials(raw,(new+"\n").encode(),downloads,[row],[{"archiveSHA256":"a"*64}])
        self.assertEqual(ans["otherObservedResolverMaterialsNotLinkedDisposition"],
                         [{"module":row["module"],"version":"v1.2.2","kind":"mod","sha256":"b"*64}])
        with self.assertRaises(ContractError):
            physical_materials(raw,(new+"\n").encode(),downloads,[row],[{"archiveSHA256":"c"*64}])

    def test_all_selected_preaudit_physical_rows_include_nonlinked_and_absent(self):
        linked={"module":"example.org/linked","version":"v1.0.0","h1":H}
        nonlinked={"module":"example.org/nonlinked","version":"v1.0.0","h1":H}
        absent={"module":"example.org/absent","version":"v1.0.0","h1":H}
        selected={x["module"]:x for x in (linked,nonlinked,absent)}
        lp=canonical_cache_path(linked["module"],linked["version"],"zip")
        np=canonical_cache_path(nonlinked["module"],nonlinked["version"],"mod")
        raw=(("a"*64+"  "+lp+"\n")+("b"*64+"  "+np+"\n")).encode()
        report=physical_materials(raw,(lp+"\n").encode(),selected,[linked],[{"archiveSHA256":"a"*64}])
        rows={x["module"]:x for x in report["actualSelectedBeforeAuditMaterials"]}
        self.assertEqual(report["actualSelectedBeforeAuditMaterialCount"],2)
        self.assertEqual(rows[linked["module"]]["actualMaterials"],[{"kind":"zip","sha256":"a"*64}])
        self.assertEqual(rows[nonlinked["module"]]["actualMaterials"],[{"kind":"mod","sha256":"b"*64}])
        self.assertFalse(rows[nonlinked["module"]]["linkedInActualBinary"])
        self.assertEqual(rows[absent["module"]]["actualMaterials"],[])
        self.assertFalse(rows[absent["module"]]["linkedInActualBinary"])

if __name__=="__main__":unittest.main()

