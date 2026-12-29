"""Immutable, non-published helper images actually used by the application acceptance chain."""
import json
import subprocess

# The default Ryuk tag was observed in the genuine isolated Spring/Testcontainers run.
# index -> linux/amd64 manifest -> config, resolved from the official repositories.
HELPERS = {
    "helper-ryuk": ("testcontainers/ryuk:0.14.0",
                    "7c1a8a9a47c780ed0f983770a662f80deb115d95cce3e2daa3d12115b8cd28f0",
                    "f0456560ea5b4acdbed0da0efc33b5f9dd6bc1e59f2337106826dcb5b0b0e981",
                    "9a5f93e8f9300530b91866bcf41c0b8a5d72f0e5a7b4365167a48df9816cd36e", "/bin/ryuk"),
    "helper-trivy": ("aquasec/trivy:0.77.0",
                     "6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36",
                     "2549d88efbca87517ad102cbd43e741624b5ecd04cb86fa17798774f5a80844c",
                     "88680d327125f9f581ab267f8a03047ade36124fa9007baee910cab639405c54", "/usr/local/bin/trivy"),
}

def ref(name):
    prefix, top, *_ = HELPERS[name]
    return prefix + "@sha256:" + top

def bind(name, engine_id, digests):
    prefix, top, manifest, config, exe = HELPERS[name]
    ids = ["sha256:" + x for x in (top,manifest,config)]
    repo = prefix.rsplit(":",1)[0]
    if engine_id not in ids or not any(d in {repo+"@"+ids[0],repo+"@"+ids[1]} for d in digests):
        raise ValueError("Actually used helper does not match pinned official image: " + name)
    return dict(indexDigest=ids[0],platformManifestDigest=ids[1],configDigest=ids[2],executable=exe)

def verify(name, image):
    info=json.loads(subprocess.check_output(["docker","image","inspect",image],text=True))[0]
    return bind(name,info["Id"],info.get("RepoDigests") or [])
