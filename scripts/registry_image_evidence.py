"""Resolve immutable OCI indexes to the actual Linux/amd64 manifest/config for scan evidence."""
import hashlib
import json
import re
import subprocess

PATTERN=r"sha256:[0-9a-f]{64}"

def descriptor(ref):
    expected=ref.rsplit("@",1)[-1]
    if not re.fullmatch(PATTERN,expected):raise ValueError("A pinned digest is required")
    raw=subprocess.check_output(["docker","buildx","imagetools","inspect","--raw",ref])
    for candidate in (raw, raw.removesuffix(b"\n"), raw.removesuffix(b"\r\n")):
        if "sha256:"+hashlib.sha256(candidate).hexdigest()==expected:return json.loads(candidate)
    raise ValueError("Registry descriptor bytes differ from their declared digest")

def resolve(ref,read=descriptor):
    name,top=ref.rsplit("@",1)
    obj=read(ref);platform=top
    if "manifests" in obj:
        matches=[entry for entry in obj["manifests"] if entry.get("platform",{}).get("os")=="linux" and entry["platform"].get("architecture")=="amd64" and entry["platform"].get("variant") in (None,"","v1")]
        if len(matches)!=1:raise ValueError("Exactly one linux/amd64 platform required")
        platform=matches[0]["digest"];obj=read(name+"@"+platform)
    config=obj.get("config",{}).get("digest","")
    layers=[e.get("digest","") for e in obj.get("layers",[])]
    if obj.get("schemaVersion")!=2 or not layers or not all(re.fullmatch(PATTERN,d) for d in (top,platform,config,*layers)):
        raise ValueError("Missing immutable OCI identity or layer")
    return dict(inputDigest=top,platformManifestDigest=platform,configDigest=config,compressedLayers=layers)

def link(engine,registry):
    if (engine["imageId"] not in {registry["inputDigest"], registry["platformManifestDigest"], registry["configDigest"]}
        or engine["platformEngineId"] not in {registry["platformManifestDigest"],registry["configDigest"]}
        or len(engine["orderedDiffIds"])!=len(registry["compressedLayers"])):
        raise ValueError("Local image differs from its official platform descriptor")
    return {**engine,**registry}
