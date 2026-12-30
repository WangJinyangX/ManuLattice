"""Read-only exact public scanner-tools OCI export and private selected evidence.

Source only. This module does not invoke Docker, scanner, network or upload.
The caller must have approved and produced a same-run official OCI export.
Unknown export formats fail closed; never infer a loaded engine identity.
"""
from __future__ import annotations
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tarfile

from shared_scanner_public_contract import (
    ContractError, need, digest, canon, exact_sha, relpath,
    safe_regular_handle, same_after, verify_static_file,
)
from shared_scanner_workflow_gate import strict_json
from shared_scanner_build_collect import validate_collector_directory

D=re.compile(r"sha256:[0-9a-f]{64}")
B=re.compile(r"blobs/sha256/([0-9a-f]{64})")
INDEX={"application/vnd.oci.image.index.v1+json",
       "application/vnd.docker.distribution.manifest.list.v2+json"}
MANIFEST={"application/vnd.oci.image.manifest.v1+json",
          "application/vnd.docker.distribution.manifest.v2+json"}
CONFIG={"application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json"}
GZIP={"application/vnd.oci.image.layer.v1.tar+gzip",
      "application/vnd.docker.image.rootfs.diff.tar.gzip"}
PLAIN={"application/vnd.oci.image.layer.v1.tar",
       "application/vnd.docker.image.rootfs.diff.tar"}
MAX_EXPORT=4*1024**3
MAX_LAYER=2*1024**3
MAX_JSON=8*1024**2
MAX_BINARY=512*1024**2
MAX_ROLE=96*1024**2
MAX_PRIVATE=300*1024**2
STEM="opt/scanner/provenance/"
CAND=STEM+"dot7-public-legal-candidates"
BINARY="opt/scanner/bin/trivy"
ROLE_FILES=("source-archive.json","source-identity.txt","compiled-packages.txt",
            "test-packages.json","selected-modules.json","module-graph.txt",
            "actual-module-materials.txt","actual-module-materials-after-audit.txt",
            "actual-module-zips.txt","actual-module-zips-after-audit.txt",
            "module-downloads.json","build-info.txt","LICENSE","openpgp-alternate-modfile-trial.txt")
ROLE={STEM+n:n for n in ROLE_FILES}

def sha(data):
    return "sha256:"+digest(data)

def is_digest(value):
    return type(value) is str and bool(D.fullmatch(value))

def tar_name(name):
    # Canonical Docker/OCI tar paths: one explicit leading ./ and a root
    # directory entry are allowed, never collapse parent or empty components.
    need(type(name) is str and len(name)<=4096 and "\\" not in name and
         all(ord(c)>=32 and ord(c)!=127 for c in name),"oci-member-path")
    if name in (".","./"):return ""
    if name.startswith("./"):name=name[2:]
    if name.endswith("/"):name=name[:-1]
    need(bool(name) and not name.startswith("/") and
         all(x not in ("",".","..") for x in name.split("/")),"oci-member-path")
    return name

def read_exact(tf,member,maximum):
    need(member.isfile() and not member.pax_headers and 0<member.size<=maximum,"oci-small-object")
    f=tf.extractfile(member)
    need(f is not None,"oci-member-open")
    with f:
        result=f.read(member.size+1)
    need(len(result)==member.size,"oci-short")
    return result

def hash_blob(tf,member):
    need(member.isfile() and not member.pax_headers and 0<member.size<=MAX_EXPORT,"oci-blob-type")
    h=hashlib.sha256();count=0
    f=tf.extractfile(member);need(f is not None,"oci-blob-open")
    with f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            count+=len(chunk);need(count<=member.size,"oci-blob-overflow")
            h.update(chunk)
    need(count==member.size,"oci-blob-short")
    return "sha256:"+h.hexdigest()

def outer_index(tf,saved=False):
    blobs={}; small={};seen=set()
    for member in tf:
        n=tar_name(member.name)
        need(n not in seen and len(seen)<2048,"oci-archive-duplicate")
        seen.add(n)
        if n in ("","blobs","blobs/sha256"):
            need(member.isdir() and not member.pax_headers,"oci-directory")
        elif n in (("index.json","oci-layout","manifest.json","repositories") if saved else ("index.json","oci-layout")):
            small[n]=read_exact(tf,member,MAX_JSON)
        else:
            p=B.fullmatch(n);need(p,"oci-archive-member")
            dg="sha256:"+p[1]
            need(hash_blob(tf,member)==dg and dg not in blobs,"oci-blob-digest")
            blobs[dg]=member
    need({"index.json","oci-layout"}<=set(small) and
         ({"manifest.json"}<=set(small) if saved else set(small)=={"index.json","oci-layout"}) and bool(blobs) and
         strict_json(small["oci-layout"])=={"imageLayoutVersion":"1.0.0"},"oci-layout")
    root= strict_json(small["index.json"])
    need(type(root) is dict and root.get("schemaVersion")==2 and
         type(root.get("manifests")) is list,"oci-index-shape")
    return blobs,small["index.json"],root,small

def descriptor(tf,blobs,d):
    need(type(d) is dict and is_digest(d.get("digest")) and
         type(d.get("size")) is int and d["size"]>0 and type(d.get("mediaType")) is str and
         d["digest"] in blobs and blobs[d["digest"]].size==d["size"],"oci-descriptor")
    return blobs[d["digest"]]

def json_descriptor(tf,blobs,d,media):
    m=descriptor(tf,blobs,d)
    need(d["mediaType"] in media,"oci-descriptor-media")
    o=strict_json(read_exact(tf,m,MAX_JSON))
    need(type(o) is dict,"oci-object-shape")
    return o

def raw_json_fields(data):
    # Moby's classic V1 compatibility writer hashes a sorted top-level
    # map of RawMessage values, not a recursively re-sorted JSON object.
    parsed=strict_json(data)
    need(type(parsed) is dict,"oci-legacy-config-shape")
    text=data.decode("utf8");decoder=json.JSONDecoder()
    need(text.startswith("{") and text.endswith("}"),"oci-legacy-config-encoding")
    i=1;fields={}
    while i<len(text)-1:
        key,end=decoder.raw_decode(text,i)
        need(type(key) is str and key in parsed and key not in fields and
             end<len(text) and text[end]==":","oci-legacy-config-encoding")
        value,finish=decoder.raw_decode(text,end+1)
        fields[key]=text[end+1:finish]
        i=finish
        if i==len(text)-1:break
        need(text[i]==",","oci-legacy-config-encoding");i+=1
    need(set(fields)==set(parsed),"oci-legacy-config-encoding")
    return parsed,fields

def empty_default(value):
    if type(value) is dict:return all(empty_default(x) for x in value.values())
    if type(value) is list:return not value
    return value is None or value is False or value==0 or value==""

def semantic_public_config(original,actual):
    if type(original) is dict and type(actual) is dict:
        return (all(k in actual and semantic_public_config(v,actual[k]) for k,v in original.items()) and
                all(k in original or empty_default(v) for k,v in actual.items()))
    return original==actual

def classic_legacy_configs(tf,blobs,extras,diffids,selected_config):
    # Official Moby v28.0.4 image/tarexport/save.go: saveImage emits
    # one V1 compatibility config for each selected diffID. image/v1/
    # imagev1.go:CreateID binds its sorted raw fields plus exact ChainID
    # and legacy parent. They are NOT extra executable/runtime layers.
    if not extras:return {"count":0,"blobRosterSHA256":digest(canon([]))}
    need(len(extras)==len(diffids),"oci-legacy-config-count")
    rows={}
    known={"id","parent","comment","created","container","container_config","docker_version",
           "author","config","architecture","variant","os","Size"}
    for dg in extras:
        parsed,fields=raw_json_fields(read_exact(tf,blobs[dg],1024*1024))
        need(set(parsed)<=known and exact_sha(parsed.get("id")) and parsed.get("os")=="linux" and
             "created" in parsed,"oci-legacy-config-fields")
        parent=parsed.get("parent")
        need((parent is None or exact_sha(parent)) and parent not in rows,"oci-legacy-parent")
        rows[parent]=(dg,parsed,fields)
    parent=None;chain=None;matched=[]
    for i,diff in enumerate(diffids):
        need(parent in rows,"oci-legacy-chain")
        dg,obj,fields=rows[parent];last=i==len(diffids)-1
        chain=diff if chain is None else sha((chain+" "+diff).encode("ascii"))
        values=dict(fields);values.pop("id")
        if not last:
            need(set(obj)<={"id","parent","created","container_config","os"} and
                 obj["created"]=="1970-01-01T00:00:00Z" and empty_default(obj.get("container_config")),
                 "oci-legacy-nontop-config")
            values.pop("os")
        else:
            # Stored last V1 record is derived from the selected image's own
            # V1 fields; only zero/default additions from struct marshalling.
            need(obj.get("architecture")=="amd64" and
                 semantic_public_config(selected_config.get("config",{}),obj.get("config",{})),
                 "oci-legacy-top-config")
            for k in known-{"id","parent","os","config","container_config"}:
                if k in selected_config:
                    need(obj.get(k)==selected_config[k],"oci-legacy-top-identity")
                elif k in obj:
                    need(empty_default(obj[k]),"oci-legacy-top-unrelated")
            if "container_config" in selected_config:
                need(semantic_public_config(selected_config["container_config"],obj.get("container_config",{})),
                     "oci-legacy-top-container-config")
            else:need(empty_default(obj.get("container_config")),"oci-legacy-top-container-config")
        values.pop("parent",None)
        if parent is not None:values["parent"]=json.dumps("sha256:"+parent)
        values["layer_id"]=json.dumps(chain)
        reconstructed=("{"+",".join(json.dumps(k)+":"+values[k] for k in sorted(values))+"}").encode("utf8")
        need(digest(reconstructed)==obj["id"],"oci-legacy-chain-digest")
        parent=obj["id"];matched.append(dg)
    need(set(matched)==set(extras),"oci-legacy-config-unrelated")
    return {"count":len(matched),"blobRosterSHA256":digest(canon(matched))}

def select_manifest(tf,blobs,index_bytes,index,metadata,saved_identity=None):
    need(type(metadata) is dict and is_digest(metadata.get("containerimage.digest")),
         "oci-build-root")
    root=metadata["containerimage.digest"]
    cfg_expected=metadata.get("containerimage.config.digest")
    need(cfg_expected is None or is_digest(cfg_expected),"oci-build-config")
    declared=metadata.get("containerimage.descriptor")
    if declared is not None:
        need(type(declared) is dict and declared.get("digest")==root and
             type(declared.get("size")) is int and declared["size"]>0 and
             type(declared.get("mediaType")) is str,"oci-build-descriptor")
        if root==sha(index_bytes):need(declared["size"]==len(index_bytes),"oci-root-size")
        else:need(root in blobs and declared["size"]==blobs[root].size,"oci-root-size")
    found=[];seen=set();reachable=set();root_media={}
    def walk(doc,chain):
        need(type(doc) is dict and doc.get("schemaVersion")==2 and len(chain)<16 and
             type(doc.get("manifests")) is list and bool(doc["manifests"]),"oci-index-tree")
        for d in doc["manifests"]:
            m=descriptor(tf,blobs,d);dg=d["digest"]
            need(dg not in seen and dg not in chain,"oci-ambiguous-or-cycle")
            seen.add(dg);reachable.add(dg)
            ann=d.get("annotations",{});plat=d.get("platform",{})
            need(type(ann) is dict and type(plat) is dict,"oci-platform-shape")
            # Collector-only does not require or transfer an extra
            # attestation artifact. Unknown/other-subject attestations
            # cannot be added to the reachable graph merely by hashing.
            need("vnd.docker.reference.type" not in ann and
                 "vnd.docker.reference.digest" not in ann and
                 not (plat.get("os")=="unknown" or plat.get("architecture")=="unknown"),
                 "oci-attestation-not-in-collection-scope")
            root_media[dg]=d["mediaType"]
            if d["mediaType"] in INDEX:
                child=json_descriptor(tf,blobs,d,INDEX)
                need(child.get("mediaType",d["mediaType"])==d["mediaType"],"oci-index-media")
                walk(child,chain+[dg]);continue
            need(d["mediaType"] in MANIFEST,"oci-leaf-media")
            leaf=json_descriptor(tf,blobs,d,MANIFEST)
            need(leaf.get("schemaVersion")==2 and type(leaf.get("config")) is dict and
                 type(leaf.get("layers")) is list and
                 leaf.get("mediaType",d["mediaType"])==d["mediaType"],"oci-manifest-shape")
            c=leaf["config"];cfg=json_descriptor(tf,blobs,c,CONFIG);reachable.add(c["digest"])
            root_media[c["digest"]]=c["mediaType"]
            layers=leaf["layers"]
            for item in layers:descriptor(tf,blobs,item);reachable.add(item["digest"])
            need((cfg.get("os"),cfg.get("architecture"))==("linux","amd64") and
                 (not plat or (plat.get("os"),plat.get("architecture"))==("linux","amd64")),
                 "oci-unexpected-platform")
            labels=cfg.get("config",{}).get("Labels",{})
            need(type(labels) is dict and
                 labels.get("org.opencontainers.image.source")=="https://github.com/aquasecurity/trivy" and
                 labels.get("org.opencontainers.image.revision")=="20002ed8a7612b09faa890fd2e94ad43085f289b",
                 "oci-public-source-label")
            rfs=cfg.get("rootfs")
            need(type(rfs) is dict and rfs.get("type")=="layers" and
                 type(rfs.get("diff_ids")) is list and bool(layers) and
                 len(layers)==len(rfs["diff_ids"]) and
                 all(is_digest(x) for x in rfs["diff_ids"]) and
                 all(x["mediaType"] in GZIP|PLAIN for x in layers),"oci-layer-descriptors")
            found.append((chain+[dg],c["digest"],rfs["diff_ids"],layers,cfg))
    first=sha(index_bytes)
    # The archive root index media type can be omitted in OCI index.json;
    # only its exact canonical OCI role is implied by that file.
    root_media[first]=index.get("mediaType","application/vnd.oci.image.index.v1+json")
    need(root_media[first] in INDEX,"oci-index-root-media")
    walk(index,[first])
    # In the exact observed classic Docker save path, v28 generates
    # V1 compatibility configs in addition to the referenced OCI objects.
    # Accept only their exact selected-chain reconstruction, never opaque
    # extra blobs. A real OCI export has no such compatibility metadata.
    need(len(found)==1,"oci-selected-identity")
    extras=set(blobs)-reachable
    need(not extras or (saved_identity is not None and saved_identity.get("classicConfigRoot") is True),
         "oci-extra-or-missing-blob")
    selected=found[0]
    classic=(saved_identity is not None and saved_identity.get("classicConfigRoot") is True and
             saved_identity.get("engineID")==root==selected[1] and cfg_expected in (None,selected[1]))
    need((root in selected[0] or classic) and
         (cfg_expected is None or selected[1]==cfg_expected),"oci-selected-identity")
    actual_media=root_media.get(root)
    need(actual_media in (CONFIG if classic else INDEX|MANIFEST) and
         (declared is None or declared["mediaType"]==actual_media),"oci-root-descriptor-media")
    if saved_identity is not None:
        need(saved_identity["engineID"] in {selected[1],selected[0][-1],root} and
             saved_identity["orderedDiffIDs"]==selected[2],"oci-saved-engine-layer")
    ancestry,config,diffids,layers,config_doc=found[0]
    legacy=classic_legacy_configs(tf,blobs,extras,diffids,config_doc)
    return {"root":root,"rootKind":"classic-config" if classic else "oci-manifest-or-index","rootMediaType":actual_media,
            "archiveIndexSHA256":first[7:],"ancestry":ancestry,"legacyCompatibility":legacy,
            "manifest":ancestry[-1],"config":config,"platform":"linux/amd64",
            "orderedDiffIDs":diffids,"storedLayerDigests":[d["digest"] for d in layers]},layers

def check_saved_tag(small,proof,observed,layers):
    # The classic save manifest is a second actual mapping, not a
    # substitute for raw selected descriptor/config/layer verification.
    tag=observed.get("tag")
    need(type(tag) is str and re.fullmatch(r"dot7-public-scanner-collector:[0-9]{1,18}-1",tag),
         "oci-saved-tag")
    rows=strict_json(small["manifest.json"])
    need(type(rows) is list and len(rows)==1 and type(rows[0]) is dict,"oci-save-manifest")
    row=rows[0]
    # Docker save includes LayerSources on some engines. Every recorded
    # descriptor digest must remain inside the same actual selected layers.
    need(set(row)<={"Config","RepoTags","Layers","LayerSources"} and
         row.get("RepoTags")==[tag] and row.get("Config")=="blobs/sha256/"+proof["config"][7:] and
         row.get("Layers")==["blobs/sha256/"+x[7:] for x in proof["storedLayerDigests"]],
         "oci-save-selected-mapping")
    if "LayerSources" in row:
        sources=row["LayerSources"]
        need(type(sources) is dict and set(sources)==set(proof["orderedDiffIDs"]),
             "oci-save-layer-source-roster")
        # Moby save maps a DiffID to the descriptor from that exact
        # serialized layer. Require same ordered position, not independent
        # membership of the two digest sets; preserve size/media too.
        for diff,layer in zip(proof["orderedDiffIDs"],layers):
            source=sources[diff]
            need(type(source) is dict and all(source.get(k)==layer[k] for k in ("digest","size","mediaType")),
                 "oci-save-layer-source-position")
        proof["saveLayerSourcesCount"]=len(sources)
    else:
        proof["saveLayerSourcesCount"]=0
    # An optional historical repositories map is never needed for identity.
    # Accept only the single exact name/tag and exact known selected digest.
    if "repositories" in small:
        repos=strict_json(small["repositories"]);repo,version=tag.rsplit(":",1)
        need(type(repos) is dict and set(repos)=={repo} and
             type(repos[repo]) is dict and set(repos[repo])=={version} and
             repos[repo][version] in ({proof["orderedDiffIDs"][-1][7:]} if observed.get("classicConfigRoot") is True
                                     else {proof["config"][7:],proof["orderedDiffIDs"][-1][7:]}),
             "oci-save-repositories-mapping")

class BoundedHashReader:
    def __init__(self,source):
        self.source=source;self.h=hashlib.sha256();self.count=0
    def read(self,n=-1):
        if n<0:n=1024*1024
        b=self.source.read(n);self.count+=len(b)
        need(self.count<=MAX_LAYER,"oci-expanded-limit")
        self.h.update(b);return b
    def finish(self):
        while self.read(1024*1024):pass
        return "sha256:"+self.h.hexdigest()

def relation(name,target):
    return name==target or target.startswith(name+"/") or name.startswith(target+"/") or name==""

def selected_ancestor(name):
    return any(t.startswith(name+"/") or name=="" for t in [CAND,BINARY,*ROLE])

def whiteout_target(n):
    leaf=n.rsplit("/",1)[-1]
    if not leaf.startswith(".wh."):return None
    parent=n.rsplit("/",1)[0] if "/" in n else ""
    if leaf==".wh..wh..opq":return parent
    return (parent+"/" if parent else "")+leaf[4:]

def layer_scan(source,compression,last,out,selected_files,private_total):
    opened=gzip.GzipFile(fileobj=source,mode="rb") if compression in GZIP else source
    reader=BoundedHashReader(opened)
    seen=set();binary_seen=False;roles_seen=set();collector_dir=False
    with tarfile.open(fileobj=reader,mode="r|") as t:
        for m in t:
            name=tar_name(m.name)
            need(name not in seen and len(seen)<500000,"oci-layer-duplicate")
            seen.add(name)
            deleted=whiteout_target(name)
            if deleted is not None:
                need(not any(relation(deleted,x) for x in [CAND,BINARY,*ROLE]),"oci-selected-whiteout")
                continue
            if selected_ancestor(name):
                need(m.isdir() and not m.pax_headers,"oci-selected-ancestor")
            if name==CAND:
                need(last and m.isdir() and not m.pax_headers,"oci-candidate-directory")
                collector_dir=True;continue
            if not (name.startswith(CAND+"/") or name==BINARY or name in ROLE):
                continue
            need(last and not m.pax_headers,"oci-selected-not-last-layer")
            if name.startswith(CAND+"/"):
                suffix=relpath(name[len(CAND)+1:])
                target=out/"candidate"/suffix
                if m.isdir():
                    target.mkdir(parents=True,exist_ok=True)
                    continue
                maxsize=MAX_PRIVATE
            elif name==BINARY:
                target=out/"scanner-private"
                maxsize=MAX_BINARY;binary_seen=True
            else:
                target=out/"role-private"/ROLE[name]
                maxsize=MAX_ROLE;roles_seen.add(ROLE[name])
            need(m.isfile() and 0<m.size<=maxsize,"oci-selected-member-type")
            need(name not in selected_files,"oci-selected-duplicate")
            if name!=BINARY:
                private_total[0]+=m.size
                need(private_total[0]<=MAX_PRIVATE,"oci-private-evidence-limit")
            target.parent.mkdir(parents=True,exist_ok=True)
            f=t.extractfile(m);need(f is not None,"oci-selected-open")
            h=hashlib.sha256();count=0
            with f,target.open("xb") as dst:
                for chunk in iter(lambda:f.read(1024*1024),b""):
                    count+=len(chunk);need(count<=m.size,"oci-selected-size")
                    h.update(chunk);dst.write(chunk)
            need(count==m.size,"oci-selected-short")
            selected_files[name]={"bytes":count,"sha256":h.hexdigest()}
    actual=reader.finish()
    if opened is not source:opened.close()
    if last:need(binary_seen and collector_dir and roles_seen==set(ROLE_FILES),"oci-final-evidence-roster")
    return actual

def verify_extract(archive_root,archive_name,metadata_bytes,spec,projection_bytes,out,saved_identity=None):
    # No global state: output is caller's exclusive private directory,
    # checked again before extraction. Source archive stays on same FD.
    need(out.is_absolute() and out.parent.resolve(strict=True)==out.parent and
         not out.exists() and not out.is_symlink(),"oci-output-boundary")
    f,p,b,ident=safe_regular_handle(archive_root,archive_name,MAX_EXPORT)
    with f:
        metadata=strict_json(metadata_bytes)
        with tarfile.open(fileobj=f,mode="r:") as tf:
            blobs,index_bytes,index,small=outer_index(tf,saved=saved_identity is not None)
            proof,layers=select_manifest(tf,blobs,index_bytes,index,metadata,saved_identity)
            if saved_identity is not None:check_saved_tag(small,proof,saved_identity,layers)
            out.mkdir(mode=0o700)
            files={};private=[0]
            for i,d in enumerate(layers):
                member=descriptor(tf,blobs,d)
                src=tf.extractfile(member);need(src is not None,"oci-layer-open")
                with src:
                    actual=layer_scan(src,d["mediaType"],i==len(layers)-1,out,files,private)
                need(actual==proof["orderedDiffIDs"][i],"oci-uncompressed-layer-identity")
        same_after(f,p,b,ident)
    static=verify_static_file(out,"scanner-private",spec["expectedBinarySHA256"])
    candidate,roster,module_patch=validate_collector_directory(out/"candidate",projection_bytes,spec)
    return {"oci":proof,"staticBinary":static,"candidate":candidate,
            "selectedFileInventorySHA256":digest(canon(files)),
            "copiedPrivateRoleFileCount":len(ROLE_FILES),
            "actualFullStageScanReviewed":False,"toolPublicationAllowed":False},files,roster,module_patch

