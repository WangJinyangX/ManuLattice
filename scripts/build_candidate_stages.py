"""Build one candidate graph that exports each installed stage, including the finished image.

Intermediate targets are local evidence only. The existing candidate gates still own
publication and must scan the exact IDs recorded here. Never publish intermediate images.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
COMPONENTS = {"api": "backend", "web": "web", "agent": "agent", "db": "deploy/docker/postgres"}
DIGEST = r"sha256:[0-9a-f]{64}"


def stages(dockerfile):
    """Every FROM must be pinned or reference an earlier declared stage."""
    found = []
    stage_bases = {}
    for line in dockerfile.splitlines():
        if not re.match(r"^\s*FROM\s", line, re.I):
            continue
        m = re.fullmatch(r"FROM\s+(\S+)(?:\s+AS\s+([a-z0-9-]+))?", line.strip(), re.I)
        if not m:
            raise ValueError(f"Unrecognized FROM: {line}")
        origin, name = m.groups()
        base = stage_bases.get(origin, origin)
        if not re.fullmatch(r"[a-z0-9./:_-]+@"+DIGEST, base):
            raise ValueError(f"Unpinned build input: {origin}")
        if found and found[-1][0] is None:
            raise ValueError("Intermediate stages must be named before candidate construction")
        if name in stage_bases:
            raise ValueError(f"Duplicate stage: {name}")
        if name:
            stage_bases[name] = base
        found.append((name, base))
    if not found:
        raise ValueError("No build stages found")
    return found


def maintained_context_path(value):
    # A normal local BuildKit context within this project's ignored release
    # materials. It cannot be an arbitrary URL, source directory or host path.
    if not isinstance(value,str) or not re.fullmatch(r'\.local/release/maintained-native/[a-z0-9][a-z0-9-]{0,59}',value):
        raise ValueError("Require exact project-local maintained native source context")
    if PurePosixPath(value).as_posix()!=value:raise ValueError("Unexpected maintained native context")
    return value

def verified_maintained_context(value, root=ROOT):
    from python_wheel_evidence import MAINTAINED_CORE
    rel=maintained_context_path(value);p=root/rel
    def ordinary(q,dir=False):
        for x in (*reversed(q.parents),q):
            st=x.lstat()
            if x.is_symlink() or getattr(st,"st_file_attributes",0)&0x400 or (not stat.S_ISDIR(st.st_mode) if x!=q or dir else not stat.S_ISREG(st.st_mode) or st.st_nlink!=1):
                raise ValueError("Unexpected maintained native filesystem type")
        return st
    ordinary(p,True)
    sources=(MAINTAINED_CORE,MAINTAINED_CORE["companion"])
    if {x.name for x in p.iterdir()}!={x["filename"] for x in sources}:raise ValueError("Require exactly the two maintained dependency source artifacts")
    def key(st):return (st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    for row in sources:
        q=p/row["filename"];old=ordinary(q)
        with q.open("rb") as stream:
            fd=os.fstat(stream.fileno())
            if key(old)[:6]!=key(fd)[:6] or fd.st_size!=row["size"] or hashlib.file_digest(stream,"sha256").hexdigest()!=row["sha256"] or key(q.lstat())!=key(old) or key(os.fstat(stream.fileno()))!=key(fd):
                raise ValueError("Maintained native input identity differs")
    return rel

def make_graph(components, source, version, namespace, refs, root=ROOT, maintained_context=None):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,59}", namespace):
        raise ValueError("Invalid local evidence namespace")
    native=maintained_context_path(maintained_context) if 'agent' in components else None
    if native is None and maintained_context is not None:raise ValueError('Unexpected maintained native context for unrelated build')
    targets, ledger = {}, {}
    for component in components:
        folder = COMPONENTS[component]
        dockerfile = (root / folder / "Dockerfile").read_bytes()
        recipe = hashlib.sha256(dockerfile).hexdigest()
        parsed = stages(dockerfile.decode("utf8"))
        for idx, (stage, base) in enumerate(parsed):
            final = idx == len(parsed) - 1
            target = component+("-final" if final else "-"+stage)
            ref = refs[component] if final else f"manulattice-build-evidence:{namespace}-{target}"
            spec = {"context": folder, "dockerfile": "Dockerfile", "tags": [ref],
                    "platforms": ["linux/amd64"], "output": ["type=docker"]}
            if stage:
                spec["target"] = stage
            if component != "db":
                spec["contexts"] = {"project_legal": "."}
                if component=="agent":spec["contexts"]["maintained_native"]=native
                if final:
                    spec["labels"] = {"org.opencontainers.image.revision": source,
                                      "org.opencontainers.image.version": version}
            targets[target] = spec
            ledger[target] = {"component": component, "stage": stage or "final", "final": final,
                              "base": base, "ref": ref, "recipeSha256": recipe}
    return {"group": {"default": {"targets": list(targets)}}, "target": targets}, ledger


def call(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, encoding="utf8")


def write(path, value):
    with path.open("x", encoding="utf8") as f:
        json.dump(value, f, indent=2, sort_keys=True)


def image_identity(ref):
    data = json.loads(call("docker", "image", "inspect", ref))[0]
    layers = data.get("RootFS", {}).get("Layers", [])
    if ((data["Os"],data["Architecture"]) != ("linux", "amd64") or not re.fullmatch(DIGEST,data["Id"])
        or not layers or not all(re.fullmatch(DIGEST,l) for l in layers)):
        raise ValueError(f"Missing platform or layer identity: {ref}")
    selected=json.loads(call("docker","image","inspect","--platform","linux/amd64",ref))[0]
    if ((selected["Os"],selected["Architecture"])!=("linux","amd64") or selected.get("RootFS",{}).get("Layers")!=layers
        or not re.fullmatch(DIGEST,selected["Id"])):
        raise ValueError("Docker changed the selected filesystem or platform")
    return {"imageId":data["Id"],"platformEngineId":selected["Id"],"platform":"linux/amd64","orderedDiffIds":layers}


def verify_identity(metadata, target, actual, ref=None, proof=None):
    import oci_output_binding
    entry=metadata.get(target,{})
    recorded=entry.get("containerimage.config.digest")
    exported=entry.get("containerimage.digest")
    if not isinstance(exported,str) or not re.fullmatch(DIGEST,exported):
        raise ValueError(f"Build output identity missing for {target}")
    if "containerimage.config.digest" not in entry:
        descriptor=entry.get("containerimage.descriptor")
        if not isinstance(descriptor,dict) or descriptor.get("digest")!=exported:
            raise ValueError("Missing attributed build output descriptor")
        if proof is not None:return oci_output_binding.restored(proof,descriptor,actual)
        if not ref:raise ValueError("Require actual exported OCI bytes to establish the config")
        return oci_output_binding.capture(ref,descriptor,actual)
    if not isinstance(recorded,str) or not re.fullmatch(DIGEST,recorded) or actual["imageId"] not in {recorded,exported}:
        raise ValueError(f"Build output identity mismatch for {target}: {recorded}")
    return {"configDigest":recorded,"buildOutputDigest":exported}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("group", choices=("apps","db"))
    p.add_argument("--db-ref")
    p.add_argument("--print", action="store_true", help="Only render the build plan; no writes or build")
    args = p.parse_args()
    source = os.environ["GITHUB_SHA"]
    version = os.environ["RELEASE_VERSION"]
    if not re.fullmatch(r"[0-9a-f]{40}",source) or not re.fullmatch(r"v\d+\.\d+\.\d+",version):
        p.error("An exact candidate SHA and vMAJOR.MINOR.PATCH are required")
    namespace = os.environ["MANULATTICE_BUILD_RUN"]
    if args.group == "db":
        if not re.fullmatch(r"manulattice-db:verify-[a-z0-9-]+",args.db_ref or ""):
            p.error("Expected project-local DB acceptance ref")
        refs={"db":args.db_ref}
    else:
        refs={c:os.environ[f"MANULATTICE_{c.upper()}_IMAGE"] for c in ("api","web","agent")}
        for component,ref in refs.items():
            if ref != f"ghcr.io/wangjinyangx/manulattice-{component}:{version}":
                p.error(f"Unexpected release image for {component}")
    # The local or hosted caller must already have obtained the exact two
    # authorized owner artifacts, never re-download or silently fall back.
    context=verified_maintained_context(os.environ.get('MANULATTICE_MAINTAINED_NATIVE_CONTEXT')) if args.group=='apps' else None
    graph, ledger = make_graph(refs, source, version, namespace, refs, maintained_context=context)
    if args.print:
        print(json.dumps(graph,indent=2))
        return
    if call("git","rev-parse","HEAD").strip() != source or call("git","status","--porcelain","--untracked-files=normal").strip():
        raise ValueError("A clean checkout of the exact candidate source is required")
    if args.group == "apps":
        subprocess.run([sys.executable,"-B","scripts/prepare_api_runtime_apk.py","--official-fetch-if-absent"],cwd=ROOT,check=True)
        subprocess.run(["node","web/npm-materials.mjs","prepare"],cwd=ROOT,check=True)
    output = ROOT / ".local" / "release" / "stages" / namespace / args.group
    output.mkdir(parents=True, exist_ok=False)
    definition, metadata = output/"bake.json", output/"buildkit.json"
    write(definition,graph)
    write(output/"expected.json",{"source":source,"version":version,"stages":ledger})
    subprocess.run(["docker","buildx","bake","--file",str(definition),"--metadata-file",str(metadata),
                    "--progress","plain"],cwd=ROOT,check=True)
    notes=json.loads(metadata.read_text("utf8"))
    for target,entry in ledger.items():
        identity=image_identity(entry["ref"])
        identity.update(verify_identity(notes,target,identity,entry["ref"]))
        entry.update(identity)
    write(output/"built.json",{"source":source,"version":version,"stages":ledger})


if __name__ == "__main__":
    main()
