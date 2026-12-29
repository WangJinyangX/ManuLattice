import base64
import hashlib
import json
import unittest
import oci_output_binding as oci
import build_candidate_stages as stage

class OutputAncestryTests(unittest.TestCase):
    def setUp(self):
        self.objects={}
        def raw(obj,media):
            data=json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
            dg="sha256:"+hashlib.sha256(data).hexdigest()
            self.objects[dg]=data
            return {"digest":dg,"mediaType":media,"size":len(data)}
        self.make=raw
        self.ix="application/vnd.oci.image.index.v1+json"
        self.man="application/vnd.oci.image.manifest.v1+json"
        self.os={"os":"linux","architecture":"amd64"}
        self.layer={"digest":"sha256:"+"c"*64,"size":102,"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip"}
        self.diffs=["sha256:"+"d"*64]
        self.cfg=raw(dict(self.os,rootfs={"type":"layers","diff_ids":self.diffs}),"application/vnd.oci.image.config.v1+json")
        self.manifest=raw({"schemaVersion":2,"mediaType":self.man,"config":self.cfg,"layers":[self.layer]},self.man)
        self.chosen=dict(self.manifest,platform=self.os)
        self.nested=raw({"schemaVersion":2,"mediaType":self.ix,"manifests":[self.chosen]},self.ix)
        self.other=dict(self.manifest,digest="sha256:"+"0"*64,platform={"os":"linux","architecture":"arm64"})
        self.top=raw({"schemaVersion":2,"mediaType":self.ix,"manifests":[self.nested,self.other]},self.ix)
        self.observed={"imageId":self.top["digest"],"platformEngineId":self.manifest["digest"],"orderedDiffIds":self.diffs}
        self.meta={"api":{"containerimage.digest":self.top["digest"],"containerimage.descriptor":self.top}}

    def test_same_archive_index_to_platform_config_and_order(self):
        ans=oci.bind([self.top],self.objects,self.top,self.observed)
        self.assertEqual(ans["configDigest"],self.cfg["digest"])
        self.assertEqual(ans["buildOutputDigest"],self.top["digest"])
        self.assertEqual(set(ans["ociSelection"]["objects"]),{d["digest"] for d in (self.top,self.nested,self.manifest,self.cfg)})
        self.assertEqual(stage.verify_identity(self.meta,"api",self.observed,proof=ans["ociSelection"]),ans)

    def test_mismatched_or_unlinked_bytes_signal_failure(self):
        ans=oci.bind([self.top],self.objects,self.top,self.observed)
        tampered=dict(ans["ociSelection"]["objects"]);tampered[self.cfg["digest"]]=base64.b64encode(b"{}").decode()
        with self.assertRaises(ValueError):oci.restored(dict(ans["ociSelection"],objects=tampered),self.top,self.observed)
        for observed in (dict(self.observed,imageId="sha256:"+"0"*64),dict(self.observed,orderedDiffIds=[]),dict(self.observed,platformEngineId="sha256:"+"f"*64)):
            with self.assertRaises(ValueError):oci.bind([self.top],self.objects,self.top,observed)
        for dropped in (self.manifest,self.nested,self.cfg):
            with self.assertRaises(ValueError):oci.bind([self.top],{k:v for k,v in self.objects.items() if k!=dropped["digest"]},self.top,self.observed)
        with self.assertRaises(ValueError):oci.bind([self.nested],self.objects,self.top,self.observed)
        with self.assertRaises(ValueError):stage.verify_identity(self.meta,"api",self.observed)

    def test_missing_unclassified_candidate_cannot_ride_beside_a_good_one(self):
        unknown=dict(self.manifest,digest="sha256:"+"f"*64)
        cap=self.make({"schemaVersion":2,"mediaType":self.ix,"manifests":[self.chosen,unknown]},self.ix)
        with self.assertRaises(ValueError):oci.bind([cap],self.objects,cap,dict(self.observed,imageId=cap["digest"]))
