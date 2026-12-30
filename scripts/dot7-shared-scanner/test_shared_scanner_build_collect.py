"""Pure synthetic receipts; do not build, download, scan, execute or upload."""
import copy
import base64
import hashlib
import zipfile
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import shared_scanner_build_collect as c
from shared_scanner_public_contract import ContractError, digest

HERE=Path(__file__).resolve().parent
SPEC=json.loads((HERE/"material.json").read_text(encoding="utf8"))
PROJECTION_BYTES=(HERE/"expected-public-linked-modules.json").read_bytes()
PROJECTION=json.loads(PROJECTION_BYTES)

class CandidateValidatorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="candidate-synthetic-",dir=HERE)
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        def proof(row):
            return {**row,"archiveBytes":100,"archiveSHA256":"a"*64,
                    "allCRCAndH1Verified":True,"regularFiles":2,
                    "unpackedBytes":500,"licenseCandidates":[],"legalScopeReviewed":False}
        self.manifest={"scope":c.COLLECTOR_SCOPE,"binarySHA256":SPEC["expectedBinarySHA256"],
            "projectionSHA256":SPEC["linkedProjection"]["sha256"],"actualLinkedModules":378,
            "physicalStaticELF":True,"noticeBytes":0,"allCRCAndH1Verified":True,
            "records":[proof(x) for x in PROJECTION["modules"]],"upstreamTrivy":proof(c.TRIVY),
            "officialGoArchiveSHA256":c.GO_SHA,"goSourceNoticeCandidates":[],
            "publicModificationInputs":[],"legalScopeReviewed":False}
        data=b"synthetic legal test text\n"
        first=self.manifest["records"][0]
        module,version=c.module_key({k:first[k] for k in ("module","version","h1")})
        self.first_path="licenses/modules/"+module+"/"+version+"/LICENSE"
        first["licenseCandidates"]=[self.add(self.first_path,data,"LICENSE")]
        self.manifest["goSourceNoticeCandidates"]=[{
            "role":c.ROLE_NAMES[0],**self.add("licenses/root/go-standard-library/LICENSE",data,"LICENSE")}]
        self.manifest["noticeBytes"]=len(data)*2
        for n in c.MOD_NAMES:
            body=b"module synthetic.test/project\n" if n.startswith("original") else b"module synthetic.test/project\n// synthetic changed\n"
            self.manifest["publicModificationInputs"].append(self.add(c.MOD_STEM+n,body,c.MOD_STEM+n))
        self.old=self.manifest["publicModificationInputs"][0]["sha256"]

    def add(self,path,data,logical):
        p=self.root/path
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(data)
        return {"path":logical,"bytes":len(data),"sha256":digest(data)}

    def collect(self):
        (self.root/c.COLLECTOR_FILE).write_text(json.dumps(self.manifest),encoding="utf8")
        # Synthetic test only: do not substitute production official digest.
        with patch.object(c,"UPSTREAM_MOD",self.old):
            return c.validate_collector_directory(self.root,PROJECTION_BYTES,SPEC)

    def test_good_private_candidate_only(self):
        report,files,actualpatch=self.collect()
        self.assertEqual(report["actualLinkedModules"],378)
        self.assertFalse(report["legalScopeReviewed"])
        self.assertFalse(report["toolPublicationAllowed"])
        self.assertEqual(report["moduleModificationPatchSHA256"],digest(actualpatch))
        self.assertEqual(set(files),{c.COLLECTOR_FILE,self.first_path,
            "licenses/root/go-standard-library/LICENSE",*(c.MOD_STEM+x for x in c.MOD_NAMES)})

    def test_missing_or_extra_paths(self):
        self.add("unexpected.bin",b"synthetic","unexpected.bin")
        with self.assertRaises(ContractError):self.collect()
        (self.root/"unexpected.bin").unlink()
        (self.root/self.first_path).unlink()
        with self.assertRaises(ContractError):self.collect()

    def test_wrong_actual_file(self):
        (self.root/self.first_path).write_bytes(b"tampered only test")
        with self.assertRaises(ContractError):self.collect()

    def test_wrong_module_or_role(self):
        self.manifest["records"][0]["h1"]="h1:other"
        with self.assertRaises(ContractError):self.collect()
        self.manifest["records"][0]["h1"]=PROJECTION["modules"][0]["h1"]
        self.manifest["goSourceNoticeCandidates"][0]["role"]=c.ROLE_NAMES[1]
        with self.assertRaises(ContractError):self.collect()

    def test_duplicate_or_non_notice(self):
        rows=self.manifest["records"][0]["licenseCandidates"]
        rows.append(copy.deepcopy(rows[0]))
        with self.assertRaises(ContractError):self.collect()
        rows.pop();rows[0]["path"]="arbitrary.txt"
        with self.assertRaises(ContractError):self.collect()

    def test_exact_reviewed_source_request_physical_zip(self):
        # Synthetic official-lookalike source only. Real zip CRC and H1
        # are independently computed; production pin remains null.
        row=copy.deepcopy(PROJECTION["modules"][0])
        notice=(self.root/self.first_path).read_bytes()
        member=row["module"]+"@"+row["version"]+"/LICENSE"
        line=(hashlib.sha256(notice).hexdigest()+"  "+member+"\n").encode("utf8")
        row["h1"]="h1:"+base64.b64encode(hashlib.sha256(line).digest()).decode("ascii")
        selected=copy.deepcopy(PROJECTION);selected["modules"][0]=row
        projection=json.dumps(selected).encode("utf8")
        spec=copy.deepcopy(SPEC)
        spec["linkedProjection"]={"name":"synthetic","count":378,"sha256":digest(projection),"bytes":len(projection)}
        path="source/modules/"+row["module"]+"/"+row["version"]+"/module.zip"
        zip_path=self.root/path
        zip_path.parent.mkdir(parents=True)
        with zipfile.ZipFile(zip_path,"w") as z:z.writestr(member,notice)
        archive=zip_path.read_bytes()
        actual=self.manifest["records"][0]
        actual.update(row)
        actual.update({"archiveBytes":len(archive),"archiveSHA256":digest(archive),
                      "regularFiles":1,"unpackedBytes":len(notice)})
        self.manifest["projectionSHA256"]=digest(projection)
        request={**row,"archiveSHA256":digest(archive),"destination":path}
        req= json.dumps([request]).encode("utf8")
        spec["reviewedCorrespondingSourceRequestsSHA256"]=digest(req)
        (self.root/c.COLLECTOR_FILE).write_text(json.dumps(self.manifest),encoding="utf8")
        with patch.object(c,"UPSTREAM_MOD",self.old):
            _,files,_=c.validate_collector_directory(self.root,projection,spec,req)
            self.assertEqual(files[path],{"bytes":len(archive),"sha256":digest(archive)})
            with self.assertRaises(ContractError):
                c.validate_collector_directory(self.root,projection,spec,None)
            zip_path.write_bytes(archive+b"not approved")
            with self.assertRaises(ContractError):
                c.validate_collector_directory(self.root,projection,spec,req)

    def test_projection_byte_identity(self):
        with self.assertRaises(ContractError):
            c.validate_collector_directory(self.root,PROJECTION_BYTES+b" ",SPEC)

    def test_no_upload_and_no_approval(self):
        with self.assertRaises(ContractError):c.require_independent_public_artifact(SPEC)
        self.manifest["legalScopeReviewed"]=True
        with self.assertRaises(ContractError):self.collect()

if __name__=="__main__":unittest.main()

