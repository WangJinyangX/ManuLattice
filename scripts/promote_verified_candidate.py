"""Promote one immutable, already accepted ManuLattice v0.4.2 candidate.
No building, arbitrary dispatch targets, or writes outside the three version tags.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

REPO = "WangJinyangX/ManuLattice"
VERSION = "v0.4.2"
SOURCE = "62f22679489edef7c428bca9796433170d938bc0"
TREE = "4e127b43a65e9b6b771c3d998f35670d3398ce5b"
SOURCE_CI = 51516575828
CANDIDATE_SHA = "2101b8e3d387ad7f18a20d63b702ecd1e0d3ed3aaa24838afb1e6a8dfa301589"
CANDIDATE_SIZE = 160594432
CANDIDATE_NAME = "manulattice-v0.4.2-verified-candidate.oci.tar"
MANIFEST_PATH = ".github/release/manulattice-v0.4.2-promotion.json"
ALLOWED_DIFF = {
    ".github/workflows/promote-verified-candidate.yml",
    "scripts/promote_verified_candidate.py",
    "scripts/test_promote_verified_candidate.py",
    MANIFEST_PATH,
}
COMPONENTS = ("api", "web", "agent")
CHECK_NAMES = {
    "backend", "source-and-browser", "agent-contract",
    "Analyze (python)", "Analyze (actions)", "Analyze (java-kotlin)",
    "Analyze (javascript-typescript)",
}
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
MAX_SOURCE_BYTES = 2 * 1024**3
OFFICIAL_PUBLIC_DOWNLOAD_HOSTS = {
    "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
}

def require(condition, detail):
    if not condition:
        raise ValueError(detail)

def exact_keys(value, keys, label):
    require(isinstance(value, dict) and set(value) == set(keys), f"Unexpected {label} fields")

def positive_int(value):
    return type(value) is int and value > 0

def validate_asset(asset, *, candidate=False):
    exact_keys(asset, {"id", "name", "size", "sha256", "kind"}, "asset")
    require(positive_int(asset["id"]) and positive_int(asset["size"]), "Invalid release asset ID or size")
    require(isinstance(asset["name"], str) and NAME.fullmatch(asset["name"]) and ".." not in asset["name"], "Invalid release asset name")
    require(isinstance(asset["sha256"], str) and HEX64.fullmatch(asset["sha256"]), "Invalid asset SHA")
    if candidate:
        require((asset["name"], asset["size"], asset["sha256"], asset["kind"]) ==
                (CANDIDATE_NAME, CANDIDATE_SIZE, CANDIDATE_SHA, "candidate-oci"), "Candidate is not the reviewed exact private OCI")
    else:
        require(asset["kind"] in {"project-source", "third-party-source-notices", "source-checksums"}, "Unexpected source asset kind")
        require(asset["size"] <= MAX_SOURCE_BYTES, "Source asset exceeds reviewed bounded size")

def validate_manifest(data):
    exact_keys(data, {"schema", "version", "sourceCommit", "sourceTree", "sourceCiRun", "releaseId",
                      "candidateAsset", "sourceAssets", "images", "approvedEvidence", "promotionAllowed"}, "manifest")
    require(type(data["schema"]) is int and data["schema"] == 1, "Unsupported manifest schema")
    require((data["version"], data["sourceCommit"], data["sourceTree"], data["sourceCiRun"]) ==
            (VERSION, SOURCE, TREE, SOURCE_CI), "Unexpected reviewed source identity")
    require(data["promotionAllowed"] is True and positive_int(data["releaseId"]), "No fixed promotion approval")
    evidence_keys = {"originalSecurityReceiptSha256", "actualRealBusinessReceiptSha256",
                     "materialReviewReceiptSha256", "independentReviewReceiptSha256"}
    exact_keys(data["approvedEvidence"], evidence_keys, "approval evidence")
    require(all(isinstance(v, str) and HEX64.fullmatch(v) for v in data["approvedEvidence"].values()), "Missing evidence digest")
    validate_asset(data["candidateAsset"], candidate=True)
    assets = data["sourceAssets"]
    require(isinstance(assets, list) and 3 <= len(assets) <= 20, "Incomplete/beyond-scope source assets")
    for a in assets:
        validate_asset(a)
    require({"project-source", "third-party-source-notices", "source-checksums"} <= {a["kind"] for a in assets}, "Missing source/notice/checksum material")
    require(sum(a["size"] for a in assets) <= MAX_SOURCE_BYTES, "Source materials exceed reviewed bounded size")
    all_assets = assets + [data["candidateAsset"]]
    require(len({a["id"] for a in all_assets}) == len(all_assets), "Duplicate release asset ID")
    require(len({a["name"] for a in all_assets}) == len(all_assets), "Duplicate release asset name")
    images = data["images"]
    require(isinstance(images, list) and len(images) == len(COMPONENTS), "Expected exactly three images")
    for c, image in zip(COMPONENTS, images, strict=True):
        exact_keys(image, {"component", "localRef", "registryRef", "indexDigest", "configDigest",
                           "orderedDiffIDs", "platform"}, "image")
        require(image["component"] == c and image["platform"] == "linux/amd64", "Unexpected image component/platform")
        require(image["localRef"] == f"manulattice-private-{c}:v0.4.2-62f2267-01", "Unexpected candidate image reference")
        require(image["registryRef"] == f"ghcr.io/wangjinyangx/manulattice-{c}:{VERSION}", "Unexpected registry target")
        require(all(isinstance(image[k], str) and DIGEST.fullmatch(image[k]) for k in ("indexDigest", "configDigest")), "Invalid image descriptor digest")
        expected_layers = {"api": 9, "web": 15, "agent": 9}[c]
        layers = image["orderedDiffIDs"]
        require(isinstance(layers, list) and len(layers) == expected_layers and
                all(isinstance(x, str) and DIGEST.fullmatch(x) for x in layers), "Invalid audited ordered layer set")
    require(len({i["indexDigest"] for i in images}) == 3 and len({i["configDigest"] for i in images}) == 3, "Duplicate image identity")
    return data

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

class PublicDownloadRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        require(parsed.scheme == "https" and parsed.hostname in OFFICIAL_PUBLIC_DOWNLOAD_HOSTS
                and parsed.username is None and parsed.password is None
                and parsed.port in (None, 443), "Unexpected download redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def api(path):
    require(path.startswith("/") and not path.startswith("//"), "Invalid GitHub API path")
    token = os.environ["GITHUB_TOKEN"]
    req = urllib.request.Request("https://api.github.com/repos/" + REPO + path, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ManuLattice-verified-promotion",
    })
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=45) as response:
        raw = response.read(4 * 1024**2 + 1)
    require(len(raw) <= 4 * 1024**2, "Oversized API response")
    return json.loads(raw)

def run(args, *, env=None, data=None, check=True):
    result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    if check:
        # Do not include subprocess raw logs or credentials in errors.
        require(result.returncode == 0, f"{args[0]} {args[1]} failed with exit {result.returncode}")
    return result

def git(*args):
    return run(["git", *args]).stdout.decode("utf-8").strip()

def verify_checked_source():
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == "refs/heads/main", "Unexpected workflow repository/ref")
    p = os.environ.get("GITHUB_SHA", "")
    require(HEX40.fullmatch(p) and p != SOURCE and git("rev-parse", "HEAD") == p, "Promotion commit is not the checked-out P")
    require(api("/branches/main")["commit"]["sha"] == p, "Current main is not the reviewed P")
    require(git("rev-parse", SOURCE + "^{tree}") == TREE, "Source S tree differs")
    run(["git", "merge-base", "--is-ancestor", SOURCE, p])
    changed = set(git("diff", "--name-only", SOURCE, p).splitlines())
    require(changed == ALLOWED_DIFF, "Promotion commit includes unreviewed path changes")
    require(not git("status", "--porcelain"), "Promotion workspace is not clean")
    require(run(["git", "show", p + ":" + MANIFEST_PATH]).stdout == Path(MANIFEST_PATH).read_bytes(), "Manifest differs from reviewed Git blob")
    return p

def verify_checks(sha, run_id=None):
    if run_id is None:
        d = api(f"/actions/runs?head_sha={sha}&event=push&per_page=100")
        require(d["total_count"] <= 100, "Too many workflow runs")
        applicable = [x for x in d["workflow_runs"] if x["name"] == "ManuLattice checks"]
        require(len(applicable) == 1, "Expected the original exact-main workflow")
        w = applicable[0]
    else:
        w = api(f"/actions/runs/{run_id}")
    require(w["head_sha"] == sha and w["name"] == "ManuLattice checks" and
            w["event"] == "push" and w["status"] == "completed" and w["conclusion"] == "success", "Original exact-main CI did not pass")
    d = api(f"/commits/{sha}/check-runs?per_page=100")
    require(d["total_count"] <= 100, "Too many check runs")
    applicable = [x for x in d["check_runs"] if x["name"] in CHECK_NAMES]
    require({x["name"] for x in applicable} == CHECK_NAMES and all(x["status"] == "completed" and x["conclusion"] == "success" for x in applicable), "Required source, backend, Agent and CodeQL checks incomplete")

def verify_release(manifest):
    tag = api("/git/ref/tags/" + VERSION)["object"]
    for _ in range(3):
        if tag["type"] == "commit":
            break
        require(tag["type"] == "tag" and HEX40.fullmatch(tag["sha"]), "Invalid tag reference")
        tag = api("/git/tags/" + tag["sha"])["object"]
    require(tag["type"] == "commit" and tag["sha"] == SOURCE, "Published tag does not resolve to S")
    release = api("/releases/" + str(manifest["releaseId"]))
    require(release["id"] == manifest["releaseId"] and release["draft"] is False and
            release["tag_name"] == VERSION and release["prerelease"] is True, "Exact public source-only prerelease is unavailable")
    all_assets = {x["id"]: x for x in release["assets"]}
    for asset in manifest["sourceAssets"] + [manifest["candidateAsset"]]:
        actual = all_assets.get(asset["id"])
        expected_url = f"https://github.com/{REPO}/releases/download/{VERSION}/{asset['name']}"
        require(actual and actual["name"] == asset["name"] and actual["size"] == asset["size"] and
                actual.get("digest") == "sha256:" + asset["sha256"] and actual["browser_download_url"] == expected_url
                and actual["state"] == "uploaded", "Fixed release asset identity/digest mismatch")

def download_public(asset, target=None):
    # No token or GITHUB_TOKEN is sent with these anonymous full-byte requests.
    url = f"https://github.com/{REPO}/releases/download/{VERSION}/{asset['name']}"
    request = urllib.request.Request(url, headers={"User-Agent": "ManuLattice-public-asset-verification", "Accept-Encoding": "identity"})
    digest = hashlib.sha256()
    total = 0
    file = target.open("xb") if target is not None else None
    try:
        with urllib.request.build_opener(PublicDownloadRedirect()).open(request, timeout=120) as response:
            require(response.status == 200, "Anonymous asset retrieval was not successful")
            while block := response.read(1024 * 1024):
                total += len(block)
                require(total <= asset["size"], "Public asset bytes exceed fixed manifest")
                digest.update(block)
                if file is not None:
                    file.write(block)
        require(total == asset["size"] and digest.hexdigest() == asset["sha256"], "Anonymous public asset full SHA mismatch")
    finally:
        if file is not None:
            file.close()

def verify_archive_graph(path, images):
    with tarfile.open(path, "r:") as outer:
        members = outer.getmembers()
        require(len(members) <= 100 and len({m.name for m in members}) == len(members), "Invalid OCI membership")
        blobs = {}
        for m in members:
            if m.isdir():
                require(m.name in {"blobs", "blobs/sha256"}, "Unexpected directory in OCI archive")
                continue
            require(m.isfile(), "Unexpected non-regular OCI member")
            if m.name.startswith("blobs/sha256/"):
                digest = m.name.split("/")[-1]
                require(HEX64.fullmatch(digest) and m.name == "blobs/sha256/" + digest, "Invalid blob member name")
                h = hashlib.sha256()
                with outer.extractfile(m) as file:
                    while block := file.read(1024 * 1024):
                        h.update(block)
                require(h.hexdigest() == digest, "OCI blob digest mismatch")
                blobs["sha256:" + digest] = m
            else:
                require(m.name in {"index.json", "manifest.json", "oci-layout"}, "Unexpected OCI archive member")
        def read_json_member(member):
            require(member.isfile() and member.size <= 4 * 1024**2, "OCI descriptor JSON exceeds bounded size")
            return json.load(outer.extractfile(member))
        def verify_desc(desc):
            require(isinstance(desc, dict) and isinstance(desc.get("digest"), str) and desc["digest"] in blobs and
                    type(desc.get("size")) is int and desc["size"] == blobs[desc["digest"]].size, "OCI descriptor reference or size mismatch")
            return blobs[desc["digest"]]
        def doc(desc):
            return read_json_member(verify_desc(desc))
        json_types = {"application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json"}
        leaf_types = {"application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json",
                      "application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.oci.image.layer.v1.tar",
                      "application/vnd.docker.image.rootfs.diff.tar.gzip", "application/vnd.in-toto+json"}
        visited = set()
        def walk(desc, ancestry=frozenset()):
            verify_desc(desc)
            require(desc["digest"] not in ancestry, "Cyclic OCI graph")
            if desc["digest"] in visited:
                return
            visited.add(desc["digest"])
            typ = desc.get("mediaType")
            if typ in json_types:
                child_doc = doc(desc)
                descendants = child_doc["manifests"] if "manifests" in child_doc else [child_doc["config"], *child_doc["layers"]]
                if "subject" in child_doc:
                    descendants.append(child_doc["subject"])
                for child in descendants:
                    walk(child, ancestry | {desc["digest"]})
            elif typ == "application/vnd.oci.empty.v1+json":
                require(doc(desc) == {}, "Nonempty OCI empty descriptor")
            else:
                require(typ in leaf_types, "Unexpected OCI descriptor media type")
        require(read_json_member(outer.getmember("oci-layout")) == {"imageLayoutVersion": "1.0.0"}, "Unexpected OCI format")
        top = read_json_member(outer.getmember("index.json"))
        legacy = read_json_member(outer.getmember("manifest.json"))
        require(len(top["manifests"]) == len(legacy) == 3, "Unexpected image count in candidate OCI")
        for d in top["manifests"]:
            walk(d)
        require(visited == set(blobs), "Unexpected unreferenced OCI blobs")
        for image in images:
            roots = [d for d in top["manifests"] if d["digest"] == image["indexDigest"]]
            require(len(roots) == 1, "Missing reviewed image index")
            idx = doc(roots[0])
            platform = [d for d in idx["manifests"] if d.get("platform", {}).get("architecture") == "amd64" and d.get("platform", {}).get("os") == "linux"]
            require(len(platform) == 1 and len(idx["manifests"]) == 2, "Unexpected candidate image platform set")
            attest = [d for d in idx["manifests"] if d.get("platform") == {"architecture": "unknown", "os": "unknown"}]
            require(len(attest) == 1 and attest[0].get("annotations") == {
                "vnd.docker.reference.digest": platform[0]["digest"],
                "vnd.docker.reference.type": "attestation-manifest",
            }, "Unexpected OCI attestation descriptor")
            manifest = doc(platform[0])
            require(manifest["config"]["digest"] == image["configDigest"], "Platform config digest mismatch")
            config = doc(manifest["config"])
            require(config["os"] == "linux" and config["architecture"] == "amd64" and config["rootfs"]["diff_ids"] == image["orderedDiffIDs"], "OCI platform/diff IDs mismatch")
            labels = config["config"]["Labels"]
            require(labels["org.opencontainers.image.source"] == "https://github.com/" + REPO and
                    labels["org.opencontainers.image.revision"] == SOURCE and labels["org.opencontainers.image.version"] == VERSION, "Candidate source/version mismatch")
            require(len(manifest["layers"]) == len(image["orderedDiffIDs"]), "Candidate layer count differs")
            docker_entries = [x for x in legacy if x["RepoTags"] == [image["localRef"]]]
            require(len(docker_entries) == 1, "Unexpected legacy Docker tag")
            require(docker_entries[0]["Config"] == blobs[manifest["config"]["digest"]].name and
                    docker_entries[0]["Layers"] == [blobs[d["digest"]].name for d in manifest["layers"]], "Docker load representation differs from verified OCI")

def preflight(manifest, candidate_path):
    p = verify_checked_source()
    verify_checks(SOURCE, SOURCE_CI)
    verify_checks(p)
    verify_release(manifest)
    # Public source/notice is checked *before* the candidate download.
    for asset in manifest["sourceAssets"]:
        download_public(asset)
    download_public(manifest["candidateAsset"], candidate_path)
    verify_archive_graph(candidate_path, manifest["images"])

def check_local_image(image, ref, env):
    value = json.loads(run(["docker", "image", "inspect", ref], env=env).stdout)
    require(len(value) == 1, "Ambiguous local image")
    actual = value[0]
    require(actual["Os"] == "linux" and actual["Architecture"] == "amd64" and
            actual["RootFS"]["Layers"] == image["orderedDiffIDs"], "Loaded platform or ordered layers differ")
    # Classic Docker is config-addressed; containerd Docker may report the exact reviewed index.
    require(actual["Id"] == image["configDigest"] or
            (actual["Id"] == image["indexDigest"] and actual.get("Descriptor", {}).get("digest") == image["indexDigest"]), "Loaded exact config/index identity differs")
    labels = actual["Config"]["Labels"]
    require(labels["org.opencontainers.image.revision"] == SOURCE and labels["org.opencontainers.image.version"] == VERSION, "Loaded source/version differs")

def registry_manifest(repository, reference, env):
    # Only the three fixed project repositories, known version or reviewed immutable digests.
    require(repository in {f"ghcr.io/wangjinyangx/manulattice-{c}" for c in COMPONENTS}, "Unexpected registry repository")
    require(reference == VERSION or DIGEST.fullmatch(reference), "Unexpected manifest reference")
    actor = env["GITHUB_ACTOR"]
    require(actor.casefold() == "wangjinyangx", "Unexpected publishing account")
    token = env["GITHUB_TOKEN"]
    path = repository.removeprefix("ghcr.io/")
    query = urllib.parse.urlencode({"service": "ghcr.io", "scope": f"repository:{path}:pull,push"})
    request = urllib.request.Request("https://ghcr.io/token?" + query, headers={
        "Authorization": "Basic " + base64.b64encode((actor + ":" + token).encode("utf-8")).decode("ascii"),
        "Accept": "application/json",
    })
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(request, timeout=45) as response:
        require(response.status == 200, "Registry scoped token not available")
        payload = response.read(65537)
    require(len(payload) <= 65536, "Oversized registry token response")
    issued = json.loads(payload)
    bearer = issued.get("token") or issued.get("access_token")
    require(isinstance(bearer, str) and 0 < len(bearer) <= 32768, "Registry token not issued")
    request = urllib.request.Request("https://ghcr.io/v2/" + path + "/manifests/" + reference,
        headers={"Authorization": "Bearer " + bearer, "Accept": ", ".join((
            "application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.docker.distribution.manifest.v2+json"))})
    try:
        with opener.open(request, timeout=45) as response:
            status = response.status
            content_digest = response.headers.get("Docker-Content-Digest")
            raw = response.read(4 * 1024**2 + 1)
    except urllib.error.HTTPError as error:
        # 401/403/network/redirect are not registry absence. Only specific genuine V2 404s qualify.
        if error.code != 404:
            raise
        status = 404
        content_digest = None
        raw = error.read(65537)
        require(len(raw) <= 65536, "Oversized registry error")
    require(len(raw) <= 4 * 1024**2, "Registry manifest exceeds bounded size")
    return status, content_digest, raw

def ensure_absent(ref, env):
    repository, version = ref.rsplit(":", 1)
    require(version == VERSION, "Unexpected version tag")
    status, _, raw = registry_manifest(repository, version, env)
    require(status == 404, "A target tag exists or its absence was not confirmed")
    error = json.loads(raw)
    codes = [x.get("code") for x in error.get("errors", [])]
    require(bool(codes) and all(code in ("MANIFEST_UNKNOWN", "NAME_UNKNOWN") for code in codes),
            "Registry 404 did not identify a genuinely absent manifest/repository")

def remote_manifest(repository, digest, env):
    require(DIGEST.fullmatch(digest), "Bad pushed digest")
    def get_exact(reference):
        status, content_digest, raw = registry_manifest(repository, reference, env)
        require(status == 200 and content_digest == reference and
                "sha256:" + hashlib.sha256(raw).hexdigest() == reference, "Registry immutable manifest digest differs")
        return json.loads(raw)
    value = get_exact(digest)
    if "manifests" in value:
        children = [d for d in value["manifests"] if d.get("platform", {}).get("architecture") == "amd64" and d.get("platform", {}).get("os") == "linux"]
        require(len(children) == 1 and DIGEST.fullmatch(children[0]["digest"]), "Registry platform index differs")
        value = get_exact(children[0]["digest"])
    return value

def promote(manifest, candidate_path, temporary):
    env = dict(os.environ)
    auth = temporary / "docker-auth"
    auth.mkdir()
    env["DOCKER_CONFIG"] = str(auth)
    run(["docker", "login", "ghcr.io", "-u", os.environ["GITHUB_ACTOR"], "--password-stdin"],
        env=env, data=os.environ["GITHUB_TOKEN"].encode("utf-8"))
    for image in manifest["images"]:
        ensure_absent(image["registryRef"], env)
    # Load the fixed audited bytes only; never invoke a Dockerfile or build.
    run(["docker", "image", "load", "--platform", "linux/amd64", "-i", str(candidate_path)], env=env)
    for image in manifest["images"]:
        check_local_image(image, image["localRef"], env)
    published = []
    for image in manifest["images"]:
        ref = image["registryRef"]
        ensure_absent(ref, env)
        run(["docker", "tag", image["localRef"], ref], env=env)
        check_local_image(image, ref, env)
        push = run(["docker", "push", ref], env=env)
        matches = re.findall(rb"\bdigest:\s*(sha256:[0-9a-f]{64})\b", push.stdout + push.stderr)
        require(len(set(matches)) == 1, "Cannot confirm exact pushed registry digest")
        digest = matches[0].decode("ascii")
        repository = ref.rsplit(":", 1)[0]
        remote = remote_manifest(repository, digest, env)
        require(remote.get("config", {}).get("digest") == image["configDigest"] and len(remote.get("layers", [])) == len(image["orderedDiffIDs"]), "Pushed registry config or layer count differs")
        published.append({"image": ref, "immutableRef": repository + "@" + digest, "configDigest": image["configDigest"]})
        print(repository + "@" + digest, flush=True)
    # Runtime registry verification does not replace the owner's later anonymous pull and data acceptance.
    summary = Path(os.environ["GITHUB_STEP_SUMMARY"])
    with summary.open("a", encoding="utf-8") as file:
        file.write("Verified registry image manifests:\n\n")
        for item in published:
            file.write("- `" + item["immutableRef"] + "`\n")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("preflight", "promote"))
    args = parser.parse_args()
    manifest = validate_manifest(json.loads(Path(MANIFEST_PATH).read_text(encoding="utf-8")))
    with tempfile.TemporaryDirectory(prefix="manulattice-verified-promotion-") as temp:
        temporary = Path(temp)
        archive = temporary / CANDIDATE_NAME
        preflight(manifest, archive)
        if args.operation == "promote":
            promote(manifest, archive, temporary)
        else:
            print("Exact reviewed source, public materials and immutable candidate pass read-only preflight.")

if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Exception details can contain signed redirect URLs; deliberately fail closed without echoing them.
        print("Verified promotion failed; inspect step state and immutable inputs before any retry.", file=sys.stderr)
        sys.exit(1)
