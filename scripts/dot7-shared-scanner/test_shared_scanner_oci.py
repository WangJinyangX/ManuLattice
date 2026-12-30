"""Pure synthetic OCI fixtures; no real image, tools, network or external file."""
import gzip
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import shared_scanner_oci as c
from shared_scanner_public_contract import ContractError, digest, canon

HERE=Path(__file__).resolve().parent
def tbytes(entries):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w",format=tarfile.USTAR_FORMAT) as t:
        for name,kind,data in entries:
            m=tarfile.TarInfo(name);m.type=kind
            if kind==tarfile.REGTYPE:
                m.size=len(data);t.addfile(m,io.BytesIO(data))
            else:
                if kind==tarfile.SYMTYPE:m.linkname=data
                t.addfile(m)
    return out.getvalue()

def make_layer(n):
    return ("synthetic base/"+str(n),tarfile.REGTYPE,b"synthetic")
def desc(data,media):
    return {"digest":c.sha(data),"size":len(data),"mediaType":media}

class OciTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="synthetic-oci-",dir=HERE)
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.source=b"synthetic executable bytes"
        self.cfiles=[(c.CAND,tarfile.DIRTYPE,None),
                     (c.CAND+"/module-source-candidates.json",tarfile.REGTYPE,b"{}"),
                     (c.BINARY,tarfile.REGTYPE,self.source),
                     *((c.STEM+n,tarfile.REGTYPE,b"synthetic public role") for n in c.ROLE_FILES)]
        self.spec={"expectedBinarySHA256":digest(self.source)}

    def fixture(self,earlier=None,final=None,wrongdiff=False,extra=False,alter=False,wrongroot=False,saved=False,badtag=False,legacy=False,badlegacy=False,
                source_map=False,swapped_sources=False,declared_classic=False,wrong_media=False,attestation=False):
        one=tbytes([make_layer(1),*(earlier or [])])
        two=tbytes(self.cfiles if final is None else final)
        blobs={}
        layers=[];diff=[]
        for raw in (one,two):
            z=gzip.compress(raw,mtime=0)
            d=desc(z,"application/vnd.oci.image.layer.v1.tar+gzip")
            layers.append(d);diff.append(c.sha(raw));blobs[d["digest"]]=z
        if wrongdiff:diff[1]="sha256:"+"a"*64
        config={"os":"linux","architecture":"amd64","rootfs":{"type":"layers","diff_ids":diff},
                "config":{"Labels":{"org.opencontainers.image.source":"https://github.com/aquasecurity/trivy",
                                   "org.opencontainers.image.revision":"20002ed8a7612b09faa890fd2e94ad43085f289b"}}}
        raw=canon(config);cfg=desc(raw,"application/vnd.oci.image.config.v1+json");blobs[cfg["digest"]]=raw
        if legacy:
            # Independent synthetic v28 Moby V1 compatibility chain; each
            # blob is a private metadata object, not an executable layer.
            parent=None;chain=None
            for i,dd in enumerate(diff):
                chain=dd if chain is None else c.sha((chain+" "+dd).encode("ascii"))
                if i==0:
                    base={"created":"1970-01-01T00:00:00Z","container_config":{}}
                else:
                    base={"os":"linux","architecture":"amd64","created":None,"config":config["config"]}
                    if badlegacy:base["config"]={**config["config"],"Unrelated":"injected"}
                original={**base,"layer_id":chain}
                if parent:original["parent"]="sha256:"+parent
                legacy_id=digest(canon(original))
                stored={**base,"id":legacy_id,"os":"linux"}
                if parent:stored["parent"]=parent
                b=canon(stored);blobs[c.sha(b)]=b
                parent=legacy_id
        raw=canon({"schemaVersion":2,"config":cfg,"layers":layers})
        manifest=desc(raw,"application/vnd.oci.image.manifest.v1+json");blobs[manifest["digest"]]=raw
        leaf={**manifest,"platform":{"os":"linux","architecture":"amd64"}}
        leaves=[leaf]
        if attestation:
            # Known attached annotation shape on a different exact manifest.
            # Even if it references selected subject, collector-only does not
            # approve an additional attestation/raw artifact role.
            doc=canon({"schemaVersion":2,"config":cfg,"layers":layers,"annotations":{"synthetic":"attestation"}})
            ad=desc(doc,"application/vnd.oci.image.manifest.v1+json");blobs[ad["digest"]]=doc
            leaves.append({**ad,"platform":{"os":"unknown","architecture":"unknown"},
                "annotations":{"vnd.docker.reference.type":"attestation-manifest",
                               "vnd.docker.reference.digest":manifest["digest"]}})
        index=canon({"schemaVersion":2,"manifests":leaves})
        if extra:blobs[c.sha(b"extra")]=b"extra"
        if alter:
            key=layers[0]["digest"];blobs[key]+=b"changed"
        extra_entries=[]
        if saved:
            repo="dot7-public-scanner-collector";version="999-1";tag=repo+":"+version
            mapping={"Config":"blobs/sha256/"+cfg["digest"][7:],
                     "RepoTags":[tag if not badtag else "wrong:tag"],
                     "Layers":["blobs/sha256/"+d["digest"][7:] for d in layers]}
            if source_map:
                descriptors=list(reversed(layers)) if swapped_sources else layers
                mapping["LayerSources"]={d:row for d,row in zip(diff,descriptors)}
            extra_entries=[("manifest.json",tarfile.REGTYPE,canon([mapping])),
                           ("repositories",tarfile.REGTYPE,canon({repo:{version:diff[-1][7:]}}))]
            self.observed={"tag":tag,"classicConfigRoot":True,"engineID":cfg["digest"],"orderedDiffIDs":diff}
        arc=tbytes([("oci-layout",tarfile.REGTYPE,canon({"imageLayoutVersion":"1.0.0"})),
             ("index.json",tarfile.REGTYPE,index),*extra_entries,
             *(("blobs/sha256/"+k[7:],tarfile.REGTYPE,v) for k,v in blobs.items())])
        (self.root/"oci.tar").write_bytes(arc)
        metadata={"containerimage.digest":manifest["digest"],"containerimage.config.digest":cfg["digest"],
                  "containerimage.descriptor":manifest}
        if saved:metadata={"containerimage.digest":cfg["digest"],"containerimage.config.digest":cfg["digest"]}
        if saved and declared_classic:metadata["containerimage.descriptor"]={**cfg}
        if wrong_media:
            metadata["containerimage.descriptor"]={**metadata["containerimage.descriptor"],
                "mediaType":"application/vnd.oci.image.index.v1+json"}
        if wrongroot:metadata["containerimage.digest"]="sha256:"+"f"*64
        return canon(metadata)

    def extract(self,metadata,saved=None):
        # Only the synthetic executable and candidate inventory are mocked;
        # the archive, descriptors, layers and all extraction bytes are real.
        with patch.object(c,"verify_static_file",return_value={"synthetic":True}) as binary, \
             patch.object(c,"validate_collector_directory",return_value=({"synthetic":True},{},b"synthetic")):
            result=c.verify_extract(self.root,"oci.tar",metadata,self.spec,b"synthetic",self.root/"out",saved)
            binary.assert_called_once()
            return result

    def test_good_exact_oci(self):
        report,files,_,_=self.extract(self.fixture())
        self.assertEqual(report["oci"]["platform"],"linux/amd64")
        self.assertEqual(len(report["oci"]["orderedDiffIDs"]),2)
        self.assertEqual(files[c.BINARY]["sha256"],digest(self.source))
        self.assertEqual((self.root/"out/scanner-private").read_bytes(),self.source)
        self.assertEqual(report["copiedPrivateRoleFileCount"],len(c.ROLE_FILES))
        self.assertFalse(report["toolPublicationAllowed"])

    def test_unsupported_root(self):
        with self.assertRaises(ContractError):self.extract(self.fixture(wrongroot=True))

    def test_extra_blob(self):
        with self.assertRaises(ContractError):self.extract(self.fixture(extra=True))

    def test_raw_changed(self):
        with self.assertRaises(ContractError):self.extract(self.fixture(alter=True))

    def test_wrong_uncompressed_diffid(self):
        with self.assertRaises(ContractError):self.extract(self.fixture(wrongdiff=True))

    def test_old_layer_same_binary(self):
        with self.assertRaises(ContractError):self.extract(self.fixture(earlier=[(c.BINARY,tarfile.REGTYPE,self.source)]))

    def test_selected_whiteout(self):
        with self.assertRaises(ContractError):
            self.extract(self.fixture(earlier=[("opt/scanner/.wh.bin",tarfile.REGTYPE,b"")]))

    def test_selected_link(self):
        altered=[x for x in self.cfiles if x[0]!=c.BINARY]
        altered.append((c.BINARY,tarfile.SYMTYPE,"elsewhere"))
        with self.assertRaises(ContractError):self.extract(self.fixture(final=altered))

    def test_classic_exact_config_mapping(self):
        meta=self.fixture(saved=True)
        report,_,_,_=self.extract(meta,self.observed)
        self.assertEqual(report["oci"]["rootKind"],"classic-config")
        self.assertEqual(report["oci"]["root"],report["oci"]["config"])

    def test_classic_legacy_compatibility_exact_chain(self):
        meta=self.fixture(saved=True,legacy=True)
        report,_,_,_=self.extract(meta,self.observed)
        self.assertEqual(report["oci"]["legacyCompatibility"]["count"],2)

    def test_classic_unrelated_legacy_top_config(self):
        meta=self.fixture(saved=True,legacy=True,badlegacy=True)
        with self.assertRaises(ContractError):self.extract(meta,self.observed)

    def test_collector_rejects_even_related_attestation(self):
        with self.assertRaises(ContractError):self.extract(self.fixture(attestation=True))

    def test_declared_root_media_is_actual_role(self):
        with self.assertRaises(ContractError):self.extract(self.fixture(wrong_media=True))

    def test_declared_classic_exact_config_media_and_positional_sources(self):
        meta=self.fixture(saved=True,declared_classic=True,source_map=True)
        report,_,_,_=self.extract(meta,self.observed)
        self.assertEqual(report["oci"]["rootMediaType"],"application/vnd.oci.image.config.v1+json")
        self.assertEqual(report["oci"]["saveLayerSourcesCount"],2)

    def test_classic_wrong_declared_media(self):
        meta=self.fixture(saved=True,declared_classic=True,wrong_media=True)
        with self.assertRaises(ContractError):self.extract(meta,self.observed)

    def test_classic_swapped_layer_sources_same_digest_sets(self):
        meta=self.fixture(saved=True,source_map=True,swapped_sources=True)
        with self.assertRaises(ContractError):self.extract(meta,self.observed)

    def test_classic_wrong_tag(self):
        meta=self.fixture(saved=True,badtag=True)
        with self.assertRaises(ContractError):self.extract(meta,self.observed)

    def test_classic_unknown_root_or_engine(self):
        meta=self.fixture(saved=True)
        wrong={**self.observed,"engineID":"sha256:"+"f"*64}
        with self.assertRaises(ContractError):self.extract(meta,wrong)
    def test_traversal(self):
        with self.assertRaises(ContractError):
            self.extract(self.fixture(final=self.cfiles+[("../escape",tarfile.REGTYPE,b"synthetic")]))

if __name__=="__main__":unittest.main()

