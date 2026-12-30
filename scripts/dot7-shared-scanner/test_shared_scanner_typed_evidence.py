"""Pure typed evidence and actual-root binding tests only."""
import base64
import copy
import json
import unittest
from unittest.mock import patch
from shared_scanner_public_contract import ContractError,canon,digest
from shared_scanner_typed_evidence import (
    bind_actual_root_legal_reviews,bind_actual_module_legal_reviews,source_identity,
    physical_materials,package_projection,selected_modules,downloaded_modules,
    MOD_STEM,MOD_NAMES,TRIVY,GO_SHA,canonical_cache_path,
    GENERATED_TEST_MAIN_OWNERS,GENERATED_TEST_ROLE,validate_typed_test_packages,
    CandidateProjectionFailure,public_candidate_failure_projection,public_candidate_projection,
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

    def test_exact_two_generated_test_main_roles_preserve_opaque_output_id(self):
        owners=sorted(GENERATED_TEST_MAIN_OWNERS)
        self.assertEqual(owners,["github.com/aquasecurity/trivy/pkg/version.test","github.com/aquasecurity/trivy/pkg/version/doc.test"])
        raw=[]
        for i,owner in enumerate(owners):
            opaque=("ab" if i==0 else "cd")+"a"*62
            raw.append({"ImportPath":owner,"Name":"main","GoFiles":["/go-build-cache/"+opaque[:2]+"/"+opaque+"-d"]})
        raw.append({"ImportPath":"fmt","GoFiles":["print.go"],"IgnoredGoFiles":["other.go"]})
        typed=package_projection(b"fmt\n",("".join(json.dumps(x) for x in raw)).encode(),{})
        self.assertEqual(len(typed["testPackages"]),3)
        for i,owner in enumerate(owners):
            row=next(x for x in typed["testPackages"] if x["ImportPath"]==owner)
            opaque=("ab" if i==0 else "cd")+"a"*62
            self.assertEqual(row,{"ImportPath":owner,"GoFiles":[],"IgnoredGoFiles":[],
                "GeneratedGoFiles":[{"role":GENERATED_TEST_ROLE,"goCacheOutputID":opaque}]})
        self.assertNotIn(b"/go-build-cache",canon(typed))
        self.assertIn({"ImportPath":"fmt","GoFiles":["print.go"],"IgnoredGoFiles":["other.go"]},typed["testPackages"])

    def test_generated_main_strict_role_path_bucket_and_singleton(self):
        owner="github.com/aquasecurity/trivy/pkg/version.test";opaque="ab"+"a"*62
        path="/go-build-cache/ab/"+opaque+"-d";good={"ImportPath":owner,"Name":"main","GoFiles":[path]}
        bads=[{**good,"Name":"not-main"},{**good,"ImportPath":"github.com/aquasecurity/trivy/pkg/version/app.test"},
              {**good,"ImportPath":"github.com/aquasecurity/trivy/pkg/version.test [github.com/aquasecurity/trivy/pkg/version.test]"},
              {**good,"GoFiles":[path.replace("/go-build-cache","/other")]},
              {**good,"GoFiles":[path.replace("/ab/","/bc/")]},
              {**good,"GoFiles":[path[:-3]+"z-d"]},{**good,"GoFiles":[path[:-1]+"a"]},
              {**good,"GoFiles":[path,"extra.go"]},{**good,"GoFiles":[]},{**good,"GoFiles":["_testmain.go"]},
              {**good,"IgnoredGoFiles":[path]},
              {"ImportPath":"fmt","Name":"main","GoFiles":[path]}]
        for bad in bads:
            with self.subTest(badShape=len(bad)):
                with self.assertRaises(ContractError):package_projection(b"fmt\n",json.dumps(bad).encode(),{})
        self.assertEqual(len(package_projection(b"fmt\n",json.dumps(good).encode(),{})["testPackages"]),1)

    def test_typed_generated_projection_rejects_nested_or_absolute_path(self):
        owner="github.com/aquasecurity/trivy/pkg/version/doc.test"
        good={"ImportPath":owner,"GoFiles":[],"IgnoredGoFiles":[],
              "GeneratedGoFiles":[{"role":GENERATED_TEST_ROLE,"goCacheOutputID":"a"*64}]}
        validate_typed_test_packages([good],{TRIVY["module"]})
        for bad in ({**good,"GoFiles":["x.go"]},{**good,"ImportPath":"fmt"}, {**good,"GeneratedGoFiles":[{"role":"bad","goCacheOutputID":"a"*64}]},
                    {**good,"GeneratedGoFiles":[{"role":GENERATED_TEST_ROLE,"goCacheOutputID":"/absolute/private"}]},
                    {**good,"GeneratedGoFiles":[{**good["GeneratedGoFiles"][0],"path":"/absolute/private"}]},
                    {"ImportPath":"fmt","GoFiles":["/absolute/private"],"IgnoredGoFiles":[]}):
            with self.assertRaises(ContractError):validate_typed_test_packages([bad],{TRIVY["module"]})
        with self.assertRaises(ContractError):validate_typed_test_packages([good,good],{TRIVY["module"]})

    def test_candidate_projection_failure_emits_only_fixed_enums(self):
        for error,want in ((ContractError("role-generated-test-main-cache"),"role-generated-test-main-cache"),
                           (ContractError("private arbitrary message"),"unknown"),
                           (ContractError(["nonliteral"]),"unknown"),(KeyError("private"),"missing-typed-field")):
            f=CandidateProjectionFailure("actual-package-role",error)
            self.assertEqual(public_candidate_failure_projection(f,False),
                {"candidatePhase":"actual-package-role","candidateCategory":want})
        f.safe_phase="/absolute/private";f.safe_category=["unknown"]
        self.assertEqual(public_candidate_failure_projection(f,False),{"candidatePhase":"unknown","candidateCategory":"unknown"})
        self.assertEqual(public_candidate_failure_projection(f,True),{"candidatePhase":"unknown","candidateCategory":"cleanup-failure"})
        from pathlib import Path
        with patch("shared_scanner_typed_evidence.read_regular",side_effect=ContractError("private arbitrary message")):
            with self.assertRaises(CandidateProjectionFailure) as e:public_candidate_projection(Path("."),b"",{}, {})
        self.assertEqual(public_candidate_failure_projection(e.exception,False),
                         {"candidatePhase":"private-role-files","candidateCategory":"unknown"})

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

