"""Follow exact OCI descriptor bytes exported by the local engine; no mutable tag inference."""
import base64
import binascii
import hashlib
import json
import re
import subprocess
import tarfile
from contextlib import closing

DIGEST=re.compile(r"sha256:[0-9a-f]{64}")
MAX_JSON=2*1024*1024
INDEX={"application/vnd.oci.image.index.v1+json","application/vnd.docker.distribution.manifest.list.v2+json"}
MANIFEST={"application/vnd.oci.image.manifest.v1+json","application/vnd.docker.distribution.manifest.v2+json"}


def read_export(stream):
    objects={};roots=None
    with tarfile.open(fileobj=stream,mode="r|*") as archive:
        for member in archive:
            if not member.isfile() or member.size>MAX_JSON:continue
            match=re.fullmatch(r"blobs/sha256/([0-9a-f]{64})",member.name)
            if not match and member.name!="index.json":continue
            with closing(archive.extractfile(member)) as fd:body=fd.read()
            try:obj=json.loads(body)
            except (ValueError,UnicodeError):continue
            if not isinstance(obj,dict):continue
            if member.name=="index.json":
                if roots is not None:raise ValueError("Duplicate save index")
                roots=obj.get("manifests")
            elif any(k in obj for k in ("layers","manifests","rootfs")):
                dig="sha256:"+hashlib.sha256(body).hexdigest()
                if dig!="sha256:"+match[1] or dig in objects:raise ValueError("Incorrect or duplicate descriptor bytes")
                objects[dig]=body
    if not roots:raise ValueError("Save did not preserve the OCI ancestry: cannot infer missing config")
    return roots,objects


def bind(root,objects,expected,actual):
    def checked_desc(d):
        return isinstance(d,dict) and isinstance(d.get("size"),int) and d["size"]>=0 and DIGEST.fullmatch(str(d.get("digest","")))
    if not checked_desc(expected) or expected.get("mediaType") not in INDEX|MANIFEST:raise ValueError("Missing exact Bake descriptor")
    if not any(checked_desc(d) and all(d.get(k)==expected[k] for k in ("size","mediaType","digest")) for d in root):
        raise ValueError("Build output absent from local OCI roots")
    solutions=[]
    def get(d):
        if not checked_desc(d):raise ValueError("Malformed OCI descriptor")
        digest=d["digest"]
        raw=objects.get(digest)
        if raw is None:return None
        if len(raw)!=d["size"] or "sha256:"+hashlib.sha256(raw).hexdigest()!=digest:raise ValueError("Invalid local descriptor bytes")
        return json.loads(raw)
    def visit(d,ancestors):
        digest=d["digest"]
        if len(ancestors)>16 or digest in ancestors:raise ValueError("Invalid manifest graph")
        obj=get(d)
        if obj is None:raise ValueError("Selected or unclassified descriptor bytes are missing")
        trail=[*ancestors,digest]
        if obj.get("mediaType",d["mediaType"])!=d["mediaType"]:raise ValueError("Descriptor media type changed")
        if d["mediaType"] in INDEX:
            for child in obj.get("manifests",[]):
                if not checked_desc(child):raise ValueError("Malformed manifest child")
                platform=child.get("platform")
                explicit_other=platform and platform.get("os") and platform.get("architecture") and (platform["os"],platform["architecture"])!=("linux","amd64")
                attestation=(child.get("annotations") or {}).get("vnd.docker.reference.type")=="attestation-manifest"
                if explicit_other or attestation:continue
                if child.get("mediaType") in INDEX|MANIFEST:visit(child,trail)
        elif d["mediaType"] in MANIFEST:
            cfg=obj.get("config",{});data=get(cfg)
            if not data:raise ValueError("Missing selected configuration bytes")
            if (data.get("os"),data.get("architecture"))!=("linux","amd64"):return
            diffs=data.get("rootfs",{}).get("diff_ids");layers=obj.get("layers",[])
            if not diffs or diffs!=actual["orderedDiffIds"] or len(layers)!=len(diffs) or not all(checked_desc(l) for l in layers):return
            if actual["platformEngineId"] not in (digest,cfg["digest"]):return
            solutions.append((trail+[cfg["digest"]],cfg["digest"]))
    visit(expected,[])
    if len(solutions)!=1 or actual["imageId"] not in (expected["digest"],solutions[0][1]):
        raise ValueError("No unique exact loaded platform with matching config bytes and layer order")
    route,config=solutions[0]
    return {"configDigest":config,"buildOutputDigest":expected["digest"],"ociSelection":{
        "root":{k:expected[k] for k in ("size","digest","mediaType")},
        "objects":{d:base64.b64encode(objects[d]).decode("ascii") for d in route}}}


def capture(ref,expected,actual):
    with subprocess.Popen(["docker","image","save",ref],stdout=subprocess.PIPE) as p:
        roots,objects=read_export(p.stdout)
        if p.wait()!=0:raise ValueError("Docker export failed")
    return bind(roots,objects,expected,actual)


def restored(proof,expected,actual):
    try:objects={k:base64.b64decode(v,validate=True) for k,v in proof["objects"].items()}
    except (AttributeError,TypeError,KeyError,ValueError,binascii.Error) as ex:raise ValueError("Invalid private OCI proof") from ex
    result=bind([proof["root"]],objects,expected,actual)
    if result["ociSelection"]!=proof:raise ValueError("Extra or changed private descriptor records")
    return result
