"""Pure synthetic hosted boundary tests. No Docker, Go, network or uploads."""
import copy
import json
import re
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import shared_scanner_hosted_collect as h
import shared_scanner_workflow_gate as g
from shared_scanner_public_contract import ContractError,canon,digest,BINARY,PLATFORM,SOURCE
from shared_scanner_oci import ROLE_FILES

HERE=Path(__file__).resolve().parent
SPEC=json.loads((HERE/"material.json").read_bytes())
PROJECTION=json.loads((HERE/"expected-public-linked-modules.json").read_bytes())

class HostedTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="synthetic-hosted-",dir=HERE)
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()

    def fixture(self):
        # Only exercise the final scope boundary; these are synthetic
        # receipts, not proof that a real OCI/source/license gate passed.
        oci={"synthetic":"not an actual OCI"}
        report={"scope":"public typed source and license candidates, not redistribution or scan approval",
                "roleSourceIdentity":{},"binarySHA256":BINARY,"ociIdentity":oci,
                "actualLinkedModules":PROJECTION["modules"],"actualModuleProofs":[],
                "actualUpstreamTrivy":{},"actualGoSourceNoticeCandidates":[],"actualModuleModifications":[],
                "actualRoleFileSHA256":{x:"a"*64 for x in ROLE_FILES},
                "actualSelectedModuleCount":0,"actualDownloadVerifiedCount":0,
                "actualSelectedPublicModules":[],"actualPhysicalMaterials":{},
                "compiledPackages":[],"testPackages":[],
                "actualCompilerRoleReindependentReviewRequired":True,"actualPhysicalFullScanReviewed":False,
                "actualLegalClearance":False,"toolPublicationAllowed":False}
        receipt={"schema":"dot7-public-collector-result-v1","jobIdentity":{},"sourcePolicySHA256":"a"*64,
                "prebuildRolePolicySHA256":"a"*64,"candidateOutputPolicySHA256":"a"*64,
                "publicRecipeCommit":SOURCE,"contextSHA256":"a"*64,"privateBuildLogSHA256":"a"*64,
                "actualOCIIdentity":oci,"actualStaticBinary":{"bytes":100,"sha256":BINARY,"platform":PLATFORM,
                    "interpreterAbsent":True,"dynamicSegmentAbsent":True},
                "privateRoleFileCount":len(ROLE_FILES),"actualCandidateReceiptSHA256":"a"*64,
                "physicalFullScanReviewed":False,"actualLegalClearance":False,"toolPublicationAllowed":False,
                "rawTransferred":False,"binaryTransferred":False,"cleanup":{
                    "ownTagRetired":True,"ownedImageIdentityRetired":True,"preexistingImageIdentityAndTagsPreserved":True,
                    "preexistingContainersVolumesNetworksPreserved":True,
                    "newPullCacheInDisposableRunnerNotPruned":True}}
        return report,receipt

    def test_workflow_exact_ordinary_and_only_two_current_outputs(self):
        original=(HERE/"checks-original.yml").read_text(encoding="utf8")
        preview=(HERE/"checks-preview-r3.yml").read_text(encoding="utf8")
        line="    if: ${{ !(github.repository == 'WangJinyangX/ManuLattice' && github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/dot7-a4-shared-scanner-public-1229-r4') }}\n"
        split=preview.index("  # Temporary collection-only source preview.")
        self.assertEqual(preview[:split].removesuffix("\n").replace(line,""),original)
        tail=preview[split:]
        self.assertEqual(tail.count("actions/upload-artifact@"),1)
        self.assertIn("success() && steps.collect.outcome == 'success' && steps.collect.outputs.ready == 'true'",tail)
        expected="${{ runner.temp }}/dot7-public-scanner-output-${{ github.run_id }}-${{ github.run_attempt }}/"
        paths=[x.strip() for x in tail.splitlines() if x.strip().startswith(expected)]
        self.assertEqual(paths,[expected+x for x in h.OUTPUT_NAMES])
        self.assertNotIn("always()",tail)

    def synthetic_unapproved_material(self):
        # A test fixture only: never edit/read back altered production
        # controls. Real prebuild approvals may already be present in CI.
        spec=copy.deepcopy(SPEC)
        pins=[key for key in spec if key.startswith("reviewed")]
        self.assertEqual(len(pins),9)
        for key in pins:spec[key]=None
        return spec

    def test_current_null_stops_before_docker(self):
        synthetic=canon(self.synthetic_unapproved_material())
        with patch.object(h,"read_regular",return_value=synthetic) as read, \
             patch.object(h,"docker") as call,patch.object(h,"print",create=True):
            self.assertEqual(h.main(),1)
            read.assert_called_once()
            call.assert_not_called()

    def test_collect_only_policy_does_not_require_final_pins(self):
        spec=self.synthetic_unapproved_material()
        with self.assertRaises(ContractError):h.require_collect_policy(spec,self.root)
        raw=canon(h.POLICY)
        (self.root/h.POLICY_NAME).write_bytes(raw)
        spec["reviewedLaunchMode"]="collect-public-license-evidence-only"
        spec["reviewedCandidateEvidencePolicySHA256"]=digest(raw)
        # Later actual legal/scan/artifact/modified-source pins remain null.
        self.assertEqual(h.require_collect_policy(spec,self.root),digest(raw))
        spec["reviewedPhysicalScanProofSHA256"]="b"*64
        with self.assertRaises(ContractError):h.require_collect_policy(spec,self.root)

    def test_source_and_risk_prebuild_pin_exact_not_final(self):
        spec=copy.deepcopy(SPEC)
        spec["reviewedLaunchMode"]="collect-public-license-evidence-only"
        proof={"schema":"dot7-public-tool-source-plan-v1","repository":g.REPO,"base":g.BASE,"branch":g.BRANCH,
               "policySHA256":g.public_spec_projection(spec),"files":{g.WORKFLOW:{"sha256":"a"*64,"bytes":1}},
               "allowedChanges":[g.WORKFLOW],"launchMode":"collect-public-license-evidence-only",
               "publicArtifactScope":"strictly-approved-public-legal-evidence-only-no-tool-no-raw"}
        risk={"schema":"dot7-public-scanner-prebuild-role-review-v1",
              "officialGoArchiveSHA256":spec["toolchain"]["sha256"],
              "expectedBinarySHA256":spec["expectedBinarySHA256"],"publicRecipeCommit":SOURCE,
              "role":"isolated-public-source-build-and-legal-collector-only","independentActualScopeEvidenceSHA256":"a"*64,
              "officialAdvisoryIdentitySHA256":"b"*64,"sourceAndExecutionRoleReviewed":True,
              "priorVendorObservationsSHA256":digest(canon(spec["priorExactVendorObservations"])),
              "approvedKnownUnfixedID":"GO-2026-5970","currentActualScanAndLegalApprovalNotAssumed":True}
        p=canon(proof);rr=canon(risk)
        (self.root/"approved-source-plan.json").write_bytes(p)
        (self.root/"approved-risk.json").write_bytes(rr)
        spec["reviewedSourcePlanSHA256"]=digest(p);spec["reviewedActualRoleRiskSHA256"]=digest(rr)
        self.assertEqual(g.approved_source_and_risk(spec,self.root),(proof,risk))
        risk["approvedKnownUnfixedID"]="GO-2026-9999"
        rr=canon(risk);(self.root/"approved-risk.json").write_bytes(rr)
        spec["reviewedActualRoleRiskSHA256"]=digest(rr)
        with self.assertRaises(ContractError):g.approved_source_and_risk(spec,self.root)

    def test_exact_output_and_no_stale_overwrite(self):
        report,receipt=self.fixture()
        path=self.root/"result"
        h.prepare_output(path,report,receipt)
        self.assertEqual({x.name for x in path.iterdir()},set(h.OUTPUT_NAMES))
        actual=json.loads((path/h.OUTPUT_NAMES[0]).read_bytes())
        payload=(path/h.OUTPUT_NAMES[1]).read_bytes()
        self.assertEqual(actual["publicInventorySHA256"],digest(payload))
        with self.assertRaises(ContractError):h.prepare_output(path,report,receipt)

    def test_widened_output_or_missing_cleanup_rejected(self):
        report,receipt=self.fixture()
        target=self.root/"result"
        with self.assertRaises(ContractError):h.prepare_output(target,{**report,"raw":"not allowed"},receipt)
        self.assertFalse(target.exists())
        with self.assertRaises(ContractError):h.prepare_output(target,report,{**receipt,"binaryTransferred":True})
        self.assertFalse(target.exists())
        with self.assertRaises(ContractError):h.prepare_output(target,report,{**receipt,"cleanup":{}})
        self.assertFalse(target.exists())

    def owner_fixture(self):
        tag="dot7-public-scanner-collector:123-1"
        image="sha256:"+"a"*64;base="sha256:"+"b"*64
        local={"daemonSHA256":"c"*64,"classicConfigRoot":True}
        old={base:{("old","one")}}
        current={**old,image:{tuple(tag.rsplit(":",1))}}
        owner={"tag":tag,"engineID":image,"orderedDiffIDs":["sha256:"+"d"*64],
               "classicConfigRoot":True,"daemonSHA256":local["daemonSHA256"],
               "soleTagNoDigestsNoConsumers":True}
        return tag,image,local,old,current,owner

    def test_real_owner_shape_requires_sole_tag_no_digest_no_consumer(self):
        tag,image,local,old,current,owner=self.owner_fixture()
        mapping={"{{json .Id}}":image,"{{json .Os}}":"linux","{{json .Architecture}}":"amd64",
            "{{json .RepoTags}}":[tag],"{{json .RepoDigests}}":[],
            "{{json .RootFS.Layers}}":owner["orderedDiffIDs"],
            '{{json (index .Config.Labels "org.opencontainers.image.source")}}':"https://github.com/aquasecurity/trivy",
            '{{json (index .Config.Labels "org.opencontainers.image.revision")}}':SOURCE,
            '{{json (index .Config.Labels "dev.vocschool.scanner.kind")}}':"local-maintenance-build"}
        consumers=[b""]
        def fake(args,*_):
            if args[:2]==["image","inspect"]:return canon(mapping[args[3]])
            if args[:2]==["container","ls"]:return consumers[0]
            self.fail("unexpected actual call")
        with patch.object(h,"same_local_docker",return_value=local), \
             patch.object(h,"image_rows",return_value=current),patch.object(h,"docker",side_effect=fake):
            self.assertEqual(h.observe_image(tag,{},local,old),owner)
            mapping["{{json .RepoTags}}"]=[tag,"unrelated:tag"]
            with self.assertRaises(ContractError):h.observe_image(tag,{},local,old)
            mapping["{{json .RepoTags}}"]=[tag];mapping["{{json .RepoDigests}}"]=["unrelated@sha256:"+"e"*64]
            with self.assertRaises(ContractError):h.observe_image(tag,{},local,old)
            mapping["{{json .RepoDigests}}"]=[];consumers[0]=b"consumer"
            with self.assertRaises(ContractError):h.observe_image(tag,{},local,old)

    def test_unknown_owner_never_deleted(self):
        tag,image,local,old,current,owner=self.owner_fixture()
        with patch.object(h,"same_local_docker",return_value=local), \
             patch.object(h,"image_rows",return_value=current),patch.object(h,"docker") as call:
            with self.assertRaises(ContractError):h.retire(tag,{},old,local,{},None)
            call.assert_not_called()

    def test_owned_only_retire_then_exact_image_id_and_baseline(self):
        tag,image,local,old,current,owner=self.owner_fixture()
        base=next(iter(old))
        with patch.object(h,"same_local_docker",return_value=local), \
             patch.object(h,"image_rows",side_effect=[current,old]), \
             patch.object(h,"resource_snapshot",return_value={}), \
             patch.object(h,"observe_image",return_value=owner), \
             patch.object(h,"docker",side_effect=[b"",base.encode()+b"\n"]) as call:
            cleanup=h.retire(tag,{},old,local,{},owner)
            self.assertTrue(cleanup["ownedImageIdentityRetired"])
            self.assertEqual(call.call_args_list[0].args[0],["image","rm","--no-prune",image])
        # A tag removal that leaves its actual ID dangling is not retirement.
        dangling={**old,image:set()}
        with patch.object(h,"same_local_docker",return_value=local), \
             patch.object(h,"image_rows",side_effect=[current,dangling]), \
             patch.object(h,"resource_snapshot",return_value={}), \
             patch.object(h,"observe_image",return_value=owner), \
             patch.object(h,"docker",side_effect=[b"",base.encode()+b"\n"+image.encode()+b"\n"]):
            with self.assertRaises(ContractError):h.retire(tag,{},old,local,{},owner)

    def test_tag_rebound_after_observation_never_deletes_other_id(self):
        tag,image,local,old,current,owner=self.owner_fixture()
        other="sha256:"+"f"*64
        base=next(iter(old))
        # Synthetic race: the mutable name now identifies a different ID.
        # Native nonforce rm remains targeted at the original proven ID;
        # the resulting changed tag fails final cleanup and cannot upload.
        after={**old,other:{tuple(tag.rsplit(":",1))}}
        calls=[]
        def docker_fake(args,*rest):
            calls.append(args)
            if args[:2]==["image","rm"]:
                self.assertEqual(args,["image","rm","--no-prune",image])
                self.assertNotIn(tag,args)
                self.assertNotIn(other,args)
                return b""
            if args[:2]==["image","ls"]:return (base+"\n"+other+"\n").encode()
            self.fail("unexpected actual command")
        with patch.object(h,"same_local_docker",return_value=local), \
             patch.object(h,"image_rows",side_effect=[current,after]), \
             patch.object(h,"resource_snapshot",return_value={}), \
             patch.object(h,"observe_image",return_value=owner), \
             patch.object(h,"docker",side_effect=docker_fake):
            with self.assertRaises(ContractError):h.retire(tag,{},old,local,{},owner)
        self.assertEqual([x for x in calls if x[:2]==["image","rm"]],[["image","rm","--no-prune",image]])

    def test_retire_reobserved_owner_mismatch_rejects_without_deletion(self):
        tag,image,local,old,current,owner=self.owner_fixture()
        with patch.object(h,"same_local_docker",return_value=local), \
             patch.object(h,"image_rows",return_value=current), \
             patch.object(h,"observe_image",return_value={**owner,"orderedDiffIDs":["sha256:"+"f"*64]}), \
             patch.object(h,"docker") as call:
            with self.assertRaises(ContractError):h.retire(tag,{},old,local,{},owner)
            call.assert_not_called()

    def test_nested_generated_main_output_gate_refuses_absolute_path(self):
        report,receipt=self.fixture()
        owner="github.com/aquasecurity/trivy/pkg/version.test"
        report["testPackages"]=[{"ImportPath":owner,"GoFiles":[],"IgnoredGoFiles":[],
             "GeneratedGoFiles":[{"role":"go-generated-test-main","goCacheOutputID":"f"*64}]}]
        h.check_candidate_output(report,receipt)
        report["testPackages"][0]["GeneratedGoFiles"][0]["goCacheOutputID"]="/go-build-cache/private"
        with self.assertRaises(ContractError):h.check_candidate_output(report,receipt)

    def test_marker_seed_requires_current_new_empty_file(self):
        d=self.root/"_runner_file_commands";d.mkdir()
        marker=d/"set_output_01234567-89ab-cdef-0123-456789abcdef";marker.write_bytes(b"")
        seed=h.marker_seed({"GITHUB_OUTPUT":str(marker)},self.root,self.root/"out")
        # Windows synthetic test only, no links created or permissions
        # bypassed. Real Linux runner requires O_NOFOLLOW per source.
        with patch.object(h.os,"O_NOFOLLOW",0,create=True):
            h.exact_success_marker({"GITHUB_OUTPUT":str(marker)},self.root,self.root/"out",seed)
        self.assertEqual(marker.read_bytes(),b"ready=true\n")
        with self.assertRaises(ContractError):
            h.marker_seed({"GITHUB_OUTPUT":str(marker)},self.root,self.root/"out")

    def test_public_failure_projection_only_exact_known_build_step(self):
        build=b"#12 [scanner-tools 7/7] RUN --mount=type=cache,id=vocschool-trivy-module-v0770-v2,target=/mods,sharing=locked ..."
        marker=b"#12 12.3 public legal evidence collector failed: go-notice-kind"
        error=b"#12 ERROR: private irrelevant text"
        self.assertEqual(h.classify_private_build_failure(b"\n".join((build,marker,error))),
                         ("public-recipe-and-collector","go-notice-kind"))
        apk=b"#5 [scanner-tools 2/7] RUN apk add --no-cache --upgrade 'busybox=1.38.0-r13' ..."
        self.assertEqual(h.classify_private_build_failure(apk+b"\n#5 ERROR: private"),("official-apk","unknown"))
        self.assertEqual(h.classify_private_build_failure(b"#12 [scanner-tools 7/7] RUN unknown\n"+error),("unknown","unknown"))

    def test_public_failure_projection_refuses_ambiguous_or_unbound(self):
        build=b"#12 [scanner-tools 7/7] RUN --mount=type=cache,id=vocschool-trivy-module-v0770-v2,target=/mods,sharing=locked ..."
        error=b"#12 ERROR: redacted"
        for body in (build+b"\n#99 ERROR: x\n"+error,build+b"\n"+error+b"\n"+error,
                     build+b"\n#12 [scanner-tools 7/7] RUN other\n"+error,build+b"\n"+b"x"*65537+b"\n"+error):
            self.assertEqual(h.classify_private_build_failure(body),("unknown","unknown"))
        for markers in (b"#13 1.1 public legal evidence collector failed: go-notice-kind",
                        b"#12 1.1 public legal evidence collector failed: arbitrary-unknown-value",
                        b"#12 1.1 public legal evidence collector failed: go-notice-kind\n#12 1.2 public legal evidence collector failed: go-notice-kind",
                        b"#12 1.1 public legal evidence collector failed: go-notice-kind\n#12 1.2 public legal evidence collector failed: module-h1"):
            self.assertEqual(h.classify_private_build_failure(b"\n".join((build,markers,error))),
                             ("public-recipe-and-collector","unknown"))
        with patch.object(h,"MAX_CAPTURE",10):
            self.assertEqual(h.classify_private_build_failure(build),("unknown","unknown"))

    def test_public_failure_enum_has_no_raw_exception_or_output(self):
        allowed=h.HostedCommandFailure("command-exit","exit-1","public-recipe-and-collector","go-notice-kind")
        self.assertEqual(h.public_build_failure_projection(allowed,False),{
            "failureCategory":"command-exit","exitClass":"exit-1","publicBuildRole":"public-recipe-and-collector","collectorPhase":"go-notice-kind"})
        self.assertEqual(h.public_build_failure_projection(allowed,True)["failureCategory"],"cleanup-failure")
        unknown=h.HostedCommandFailure("arbitrary","arbitrary","arbitrary","arbitrary")
        self.assertEqual(set(h.public_build_failure_projection(unknown,False).values()),{"unknown"})
        self.assertEqual(set(h.public_build_failure_projection(ContractError("arbitrary private error"),False).values()),{"unknown"})
        self.assertEqual(set(h.public_build_failure_projection(ContractError(["unhashable"]),False).values()),{"unknown"})
        untyped=h.HostedCommandFailure([],{},[],{})
        self.assertEqual(set(h.public_build_failure_projection(untyped,False).values()),{"unknown"})
        unknown.safe_category="arbitrary value";unknown.safe_exit=[];unknown.safe_role={};unknown.safe_collector="arbitrary value"
        self.assertEqual(set(h.public_build_failure_projection(unknown,False).values()),{"unknown"})
        self.assertEqual(h.public_build_failure_projection(ContractError("hosted-command-log-limit"),False)["failureCategory"],"command-log-limit")
        with patch.object(h.subprocess,"Popen",side_effect=OSError("private data")):
            with self.assertRaises(h.HostedCommandFailure) as error:h.run_bounded(["synthetic"],{},1)
        self.assertEqual(h.public_build_failure_projection(error.exception,False)["exitClass"],"not-started")

    def test_collector_literal_failure_enum_and_exact_two_directory_scope(self):
        source=(HERE/"collect-public-linked-license-candidates.go").read_text(encoding="utf8")
        literal=set(re.findall(r'privateFailureStage = "([a-z0-9-]+)"',source))
        self.assertEqual(literal,set(h.COLLECTOR_FAILURE_PHASES))
        self.assertIn('if header.Typeflag==tar.TypeDir {\n            need(header.Size==0 &&\n'
                      '                (rel=="src/cmd/vendor/github.com/google/pprof/third_party" ||\n'
                      '                 rel=="src/internal/copyright"))\n            continue\n        }\n'
                      '        need(header.Typeflag==tar.TypeReg || header.Typeflag==tar.TypeRegA)',source)

if __name__=="__main__":unittest.main()

