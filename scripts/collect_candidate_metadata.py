"""Collect explicitly selected public candidate facts, not raw scanner or SBOM documents."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

COMPONENTS = ("api", "web", "agent")
SBOMS = (
    "api-maven.cdx.json", "api-os.spdx.json", "web-production.spdx.json",
    "web.spdx.json", "agent.spdx.json",
)
SCANS = {
    "api-archive-scan.json": ("api", "filesystem", "archive-secret", ("secret",)),
    "api-os-scan.json": ("api", "container_image", "image-os", ("vuln", "secret")),
    "api-maven-scan.json": ("api", "cyclonedx", "maven-sbom", ("vuln",)),
    "web-scan.json": ("web", "container_image", "image-runtime", ("vuln", "secret")),
    "agent-scan.json": ("agent", "container_image", "image-runtime", ("vuln", "secret")),
}
METADATA_NAMES = frozenset(("inventory.json", "scan-summary.json", "sbom-summary.json"))
SCANNER_VERSION = "0.77.0"
INPUTS = (
    ".github/actions/prepare-candidate/action.yml",
    ".github/workflows/candidate-inspection.yml",
    ".dockerignore", "compose.yaml", "deploy/compose/compose.source.yaml",
    "deploy/compose/compose.agent.yaml", "deploy/compose/compose.agent.source.yaml",
    "backend/Dockerfile", "backend/.dockerignore", "backend/pom.xml", "backend/.mvn/wrapper/maven-wrapper.properties",
    "web/Dockerfile", "web/.dockerignore", "web/package.json", "web/package-lock.json",
    "agent/Dockerfile", "agent/.dockerignore", "agent/requirements.txt", "LICENSE", "THIRD_PARTY.md",
)
IMAGE_FIELDS = (
    '{"id":{{json .Id}},"os":{{json .Os}},"architecture":{{json .Architecture}},'
    '"layers":{{json .RootFS.Layers}},'
    '"source":{{json (index .Config.Labels "org.opencontainers.image.source")}},'
    '"revision":{{json (index .Config.Labels "org.opencontainers.image.revision")}},'
    '"version":{{json (index .Config.Labels "org.opencontainers.image.version")}}}'
)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
NAME = re.compile(r"(?:@[A-Za-z0-9_.+-]{1,80}/)?[A-Za-z0-9][A-Za-z0-9_.+~-]{0,180}")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~!:-]{0,127}")


def sha256_stream(stream):
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(block)
    return digest.hexdigest()


def sha256_file(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular metadata input")
    with path.open("rb") as stream:
        return sha256_stream(stream)


def write_json(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, indent=2)
        stream.write("\n")


def read_json(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular metadata input")
    return json.loads(path.read_text(encoding="utf-8"))


def archive_tree_digest(path):
    entries = []
    for member in sorted(path.rglob("*")):
        if member.is_symlink():
            raise ValueError("Unexpected link in extracted application")
        if member.is_file():
            entries.append((member.relative_to(path).as_posix(), sha256_file(member)))
    if not entries:
        raise ValueError("Missing extracted application contents")
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def public_token(value, pattern):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError("Unexpected public component identifier")
    return value


def license_digest(value):
    # Arbitrary upstream License fields may contain long or free-form content.
    return hashlib.sha256(value.encode()).hexdigest() if isinstance(value, str) and value else None


def command(*args):
    return subprocess.run(args, check=True, capture_output=True).stdout


def image_command(ref, executable, *args):
    return command("docker", "run", "--rm", "--network", "none", "--pull", "never",
                   "--entrypoint", executable, ref, *args)


def image_version(ref, executable, flag, pattern):
    output = subprocess.run(("docker", "run", "--rm", "--network", "none", "--pull", "never",
                             "--entrypoint", executable, ref, flag), check=True, capture_output=True)
    match = re.search(pattern, (output.stdout + output.stderr).decode("utf-8"), re.MULTILINE)
    if not match:
        raise ValueError("Missing expected public runtime version")
    return public_token(match.group(1), VERSION)


def apk_token(item, field, component, pattern):
    value = item.get(field)
    if not isinstance(value, str) or not pattern.fullmatch(value):
        reason = "missing" if not value else "pattern"
        raise ValueError(f"APK inventory rejected (scope={component}, field={field}, reason={reason})")
    return value


def read_apk_inventory(raw, component):
    if component not in COMPONENTS:
        raise ValueError("Unexpected APK inventory scope")
    result = []
    fields = {"P": "name", "V": "version", "o": "origin", "L": "license", "c": "recipeCommit",
              "A": "architecture", "T": "description"}
    for block in raw.decode("utf-8").split("\n\n"):
        item = {}
        for line in block.splitlines():
            code, separator, value = line.partition(":")
            if separator and code in fields:
                field = fields[code]
                if field in item:
                    raise ValueError(f"APK inventory rejected (scope={component}, field={field}, reason=duplicate)")
                item[field] = value
        if not item:
            continue
        # The official Python Alpine image retains this apk virtual meta package.
        # Do not relax the shared public identifier grammar or accept other dot names.
        if item.get("name") == ".python-rundeps":
            if (component != "agent" or item.get("description") != "virtual meta package"
                    or item.get("architecture") != "noarch"):
                raise ValueError(f"APK inventory rejected (scope={component}, field=name, reason=virtual-identity)")
            name = ".python-rundeps"
        else:
            name = apk_token(item, "name", component, NAME)
        clean = {"name": name, "version": apk_token(item, "version", component, VERSION)}
        for field in ("origin", "architecture"):
            if item.get(field):
                clean[field] = apk_token(item, field, component, NAME)
        if item.get("recipeCommit"):
            commit = item["recipeCommit"]
            if re.fullmatch(r"[0-9a-f]{40}", commit):
                clean["recipeCommit"] = commit
            else:
                clean["unclassifiedRecipeCommitSha256"] = license_digest(commit)
        clean["declaredLicenseSha256"] = license_digest(item.get("license"))
        result.append(clean)
    if not result or len({item["name"] for item in result}) != len(result):
        raise ValueError("Installed APK inventory is empty or ambiguous")
    return sorted(result, key=lambda item: item["name"])


def inspect_identity(ref, source, version):
    identity = json.loads(command("docker", "image", "inspect", "--format", IMAGE_FIELDS, ref))
    if identity["os"] != "linux" or identity["architecture"] != "amd64":
        raise ValueError("Unexpected candidate platform")
    if (identity["source"] != "https://github.com/WangJinyangX/ManuLattice"
            or identity["revision"] != source or identity["version"] != version):
        raise ValueError("Candidate OCI labels do not identify the expected source/version")
    if (not DIGEST.fullmatch(identity["id"]) or not isinstance(identity["layers"], list)
            or not identity["layers"] or not all(DIGEST.fullmatch(layer) for layer in identity["layers"])):
        raise ValueError("Candidate image identity missing")
    return identity


def scan_inputs(root):
    source = os.environ.get("EXPECTED_SOURCE", os.environ["GITHUB_SHA"])
    version = os.environ["RELEASE_VERSION"]
    if not re.fullmatch(r"[0-9a-f]{40}", source) or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Unexpected source or version")
    if command("git", "rev-parse", "HEAD").decode().strip() != source or source != os.environ["GITHUB_SHA"]:
        raise ValueError("Metadata source mismatch")
    run_id, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
    if not re.fullmatch(r"[1-9][0-9]*", run_id) or not re.fullmatch(r"[1-9][0-9]*", attempt):
        raise ValueError("Unexpected workflow run identity")
    images = {}
    for component in COMPONENTS:
        ref = os.environ[f"MANULATTICE_{component.upper()}_IMAGE"]
        if ref != f"ghcr.io/wangjinyangx/manulattice-{component}:{version}":
            raise ValueError("Unexpected local candidate reference")
        images[component] = {"ref": ref, **inspect_identity(ref, source, version)}
    reports = root / ".local/release"
    return {
        "source": source, "version": version, "runId": run_id,
        "runAttempt": attempt, "images": images,
        "apiJarSha256": sha256_file(reports / "manulattice.jar"),
        "apiArchiveTreeSha256": archive_tree_digest(reports / "api-archive"),
        "apiMavenSbomSha256": sha256_file(reports / "api-maven.cdx.json"),
        "webProductionSbomSha256": sha256_file(reports / "web-production.spdx.json"),
    }


def record_scan_inputs(root):
    write_json(root / ".local/release/scan-inputs.json", scan_inputs(root))


def record_scan_receipt(root):
    # Called only after every original Trivy invocation succeeded under set -e.
    reports = root / ".local/release"
    before = read_json(reports / "scan-inputs.json")
    if scan_inputs(root) != before:
        raise ValueError("Candidate or embedded scan input changed")
    write_json(reports / "scan-receipt.json", {
        "execution": "all-original-scans-exited-zero",
        "inputs": before,
        "reports": {name: sha256_file(reports / name) for name in SCANS},
        "sboms": {name: sha256_file(reports / name) for name in SBOMS},
    })


# Trivy v0.77.0 pkg/fanal/types/const.go defines these TargetType values.
_FS_PACKAGE_TYPES = {
    "os-pkgs": set("activestate alma alpine amazon azurelinux bottlerocket cbl-mariner centos centos-stream "
                   "chainguard coreos debian echo fedora minimos opensuse opensuse-leap opensuse-tumbleweed "
                   "oracle photon redhat rocky slem sles ubuntu wolfi".split()),
    "lang-pkgs": set("bundler gemspec cargo composer composer-vendor npm bun nuget dotnet-core packages-props "
                     "pip pipenv poetry uv pylock conda-pkg conda-environment python-pkg node-pkg yarn pnpm "
                     "jar pom gradle sbt gobinary gomod javascript rustbinary conan cocoapods swift pub hex "
                     "bitnami julia kubernetes eks gke aks rke ocp".split()),
}


def validate_fs_inventory(result):
    # JSON list-all-pkgs defaults to true, so even --scanners secret enables
    # the SBOM package inventory (Trivy v0.77.0 flag/options.go and scan/local/service.go).
    # Inventory is not proof of a vulnerability scan. Only the known result
    # shapes are permitted; packages and target names never enter the summary.
    if "MisconfSummary" in result:
        raise ValueError("Unexpected filesystem misconfiguration summary")
    for key in ("CryptoAssets", "CustomResources"):
        if key in result and (not isinstance(result[key], list) or result[key]):
            raise ValueError("Unexpected filesystem scanner payload")
    result_class = result["Class"]
    if result_class == "secret":
        if "Packages" in result or "Type" in result:
            raise ValueError("Unexpected packages or type in secret result")
        return
    types = _FS_PACKAGE_TYPES.get(result_class)
    target_type = result.get("Type")
    if types is None or not isinstance(target_type, str) or target_type not in types:
        raise ValueError("Unexpected secret-only filesystem result class or type")
    packages = result.get("Packages", [] if result_class == "os-pkgs" else None)
    if (not isinstance(packages, list) or (result_class == "lang-pkgs" and not packages)
            or any(not isinstance(pkg, dict) or not isinstance(pkg.get("Name"), str) or not pkg["Name"]
                   or ("Version" in pkg and not isinstance(pkg["Version"], str)) for pkg in packages)):
        raise ValueError("Malformed filesystem package inventory")


def validate_scan_report(report, name, inputs, report_sha):
    component, artifact_type, scope, scanners = SCANS[name]
    image = inputs["images"][component]
    expected_name = {"filesystem": "/reports/api-archive", "cyclonedx": "/reports/api-maven.cdx.json"}.get(artifact_type, image["ref"])
    if (not isinstance(report, dict) or report.get("SchemaVersion") != 2
            or not isinstance(report.get("Trivy"), dict) or report["Trivy"].get("Version") != SCANNER_VERSION
            or report.get("ArtifactType") != artifact_type or report.get("ArtifactName") != expected_name):
        raise ValueError("Trivy report identity or schema mismatch")
    if artifact_type == "container_image":
        metadata = report.get("Metadata")
        if (not isinstance(metadata, dict) or metadata.get("ImageID") != image["id"]
                or metadata.get("DiffIDs") != image["layers"]):
            raise ValueError("Trivy image identity mismatch")
    # Trivy v0.77.0 Report.Results uses json omitempty. An empty secret-only
    # filesystem result may omit Results; a real image/Maven inventory must not.
    if "Results" not in report and artifact_type == "filesystem":
        results = []
    else:
        results = report.get("Results")
        if not isinstance(results, list) or (not results and artifact_type != "filesystem"):
            raise ValueError("Missing or malformed Trivy results")
    classes = set()
    for result in results:
        if (not isinstance(result, dict) or not isinstance(result.get("Target"), str)
                or not result["Target"] or not isinstance(result.get("Class"), str)):
            raise ValueError("Malformed Trivy result")
        classes.add(result["Class"])
        for key in ("Secrets", "Vulnerabilities", "Misconfigurations", "Licenses", "CryptoFindings", "ExperimentalModifiedFindings"):
            if key in result and (not isinstance(result[key], list) or result[key]):
                raise ValueError("Candidate scan contains findings or malformed finding records")
    if artifact_type == "container_image" and "os-pkgs" not in classes:
        raise ValueError("Missing OS package scan result")
    if artifact_type == "cyclonedx" and "lang-pkgs" not in classes:
        raise ValueError("Missing Maven package scan result")
    if artifact_type == "filesystem":
        for result in results:
            validate_fs_inventory(result)
    if not re.fullmatch(r"[0-9a-f]{64}", report_sha):
        raise ValueError("Missing scan report digest")
    summary = {
        "component": component, "scope": scope, "artifactType": artifact_type,
        "scannerVersion": SCANNER_VERSION, "scanners": list(scanners),
        "reportSha256": report_sha, "source": inputs["source"], "imageId": image["id"],
        "resultCount": len(results), "vulnerabilities": 0, "secrets": 0,
    }
    if artifact_type == "container_image":
        summary["orderedDiffIds"] = image["layers"]
    elif artifact_type == "cyclonedx":
        summary["scannedSbomSha256"] = inputs["apiMavenSbomSha256"]
        summary["embeddedJarSha256"] = inputs["apiJarSha256"]
    else:
        summary["scannedArchiveTreeSha256"] = inputs["apiArchiveTreeSha256"]
        summary["embeddedJarSha256"] = inputs["apiJarSha256"]
    return summary


def verified_scan_summaries(root, inputs):
    reports = root / ".local/release"
    receipt = read_json(reports / "scan-receipt.json")
    if (receipt.get("execution") != "all-original-scans-exited-zero" or receipt.get("inputs") != inputs
            or set(receipt.get("reports", {})) != set(SCANS)):
        raise ValueError("Missing exact successful scanner execution receipt")
    summaries = {}
    for name in SCANS:
        report_sha = sha256_file(reports / name)
        if receipt["reports"][name] != report_sha:
            raise ValueError("Scan report digest mismatch")
        summaries[name] = validate_scan_report(read_json(reports / name), name, inputs, report_sha)
    return {"executionReceiptSha256": sha256_file(reports / "scan-receipt.json"), "reports": summaries}


def sbom_summary(document, name, sha):
    if not isinstance(document, dict):
        raise ValueError("Missing SBOM document")
    summary = {"sha256": sha}
    if name == "api-maven.cdx.json":
        components = document.get("components")
        if document.get("bomFormat") != "CycloneDX" or not isinstance(components, list) or not components:
            raise ValueError("Missing Maven SBOM components")
        summary["format"] = "CycloneDX"
        summary["components"] = [
            {"group": public_token(c.get("group"), NAME), "name": public_token(c.get("name"), NAME),
             "version": public_token(c.get("version"), VERSION)} for c in components
        ]
        summary["componentCount"] = len(components)
    else:
        packages = document.get("packages")
        if document.get("spdxVersion") != "SPDX-2.3" or not isinstance(packages, list) or not packages:
            raise ValueError("Missing SPDX package inventory")
        summary.update({"format": "SPDX-2.3", "packageCount": len(packages)})
        if name == "web-production.spdx.json":
            summary["packages"] = [
                {"name": public_token(p.get("name"), NAME), "version": public_token(p.get("versionInfo"), VERSION)}
                for p in packages
            ]
    # Deliberately never copy unclassified metadata, URLs, configs, supplier/free-form fields or raw documents.
    return summary


def verified_sbom_summaries(root):
    reports = root / ".local/release"
    receipt = read_json(reports / "scan-receipt.json")
    if set(receipt.get("sboms", {})) != set(SBOMS):
        raise ValueError("Missing exact SBOM receipt")
    summaries = {}
    for name in SBOMS:
        digest = sha256_file(reports / name)
        if receipt["sboms"][name] != digest:
            raise ValueError("SBOM digest mismatch")
        summaries[name] = sbom_summary(read_json(reports / name), name, digest)
    return summaries


def validate_metadata_names(names):
    if set(names) != METADATA_NAMES:
        raise ValueError("Unexpected candidate metadata files")


def jar_inventory(path):
    with zipfile.ZipFile(path) as jar:
        names = [name for name in jar.namelist() if name.startswith("BOOT-INF/lib/") and name.endswith(".jar")]
        if not names or len(names) != len(set(names)):
            raise ValueError("Candidate runtime JAR inventory is empty or ambiguous")
        result = []
        for name in sorted(names):
            filename = public_token(name.removeprefix("BOOT-INF/lib/"), NAME)
            with jar.open(name) as stream:
                result.append({"name": filename, "sha256": sha256_stream(stream)})
    return {"sha256": sha256_file(path), "nestedLibraries": result}


def collect(root):
    inputs = scan_inputs(root)
    source, version, images = inputs["source"], inputs["version"], inputs["images"]
    reports = root / ".local/release"
    output = root / ".local/candidate-inspection"
    if output.exists():
        raise ValueError("Metadata output already exists")
    scans = verified_scan_summaries(root, inputs)
    sboms = verified_sbom_summaries(root)

    for component, image in images.items():
        raw = image_command(image["ref"], "cat", "/lib/apk/db/installed")
        image["alpineRelease"] = public_token(image_command(image["ref"], "cat", "/etc/alpine-release").decode().strip(), VERSION)
        image["apkDatabaseSha256"] = hashlib.sha256(raw).hexdigest()
        image["apkPackages"] = read_apk_inventory(raw, component)
    images["api"]["application"] = jar_inventory(reports / "manulattice.jar")
    images["api"]["javaVersion"] = image_version(images["api"]["ref"], "java", "-version", r'^openjdk version "([^"]+)"')
    images["web"]["nginxVersion"] = image_version(images["web"]["ref"], "nginx", "-v", r"^nginx version: nginx/(\S+)")
    images["agent"]["pythonVersion"] = image_version(images["agent"]["ref"], "python", "--version", r"^Python (\S+)")
    packages = json.loads(image_command(
        images["agent"]["ref"], "python", "-c",
        "import importlib.metadata as m,json; print(json.dumps(sorted("
        "[{'name':d.metadata['Name'],'version':d.version,'license':d.metadata.get('License-Expression') or d.metadata.get('License')} "
        "for d in m.distributions()],key=lambda p:(p['name'] or '').lower())))",
    ))
    if not packages:
        raise ValueError("Missing Python distribution inventory")
    images["agent"]["pythonDistributions"] = [
        {"name": public_token(p.get("name"), NAME), "version": public_token(p.get("version"), VERSION),
         "declaredLicenseSha256": license_digest(p.get("license"))} for p in packages
    ]
    source_tree = command("git", "rev-parse", "HEAD^{tree}").decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", source_tree):
        raise ValueError("Unexpected source tree identity")
    inventory = {
        "kind": "candidate-inspection-metadata-only", "promotionAllowed": False,
        "source": source, "sourceTree": source_tree,
        "version": version, "runId": inputs["runId"], "runAttempt": inputs["runAttempt"], "images": images,
        "buildInputs": {name: sha256_file(root / name) for name in INPUTS},
    }
    output.mkdir()
    write_json(output / "inventory.json", inventory)
    write_json(output / "scan-summary.json", scans)
    write_json(output / "sbom-summary.json", sboms)
    validate_metadata_names(path.name for path in output.iterdir())
    files = [{"name": name, "bytes": (output / name).stat().st_size, "sha256": sha256_file(output / name)}
             for name in sorted(METADATA_NAMES)]
    write_json(output / "manifest.json", {
        "kind": inventory["kind"], "promotionAllowed": False, "source": source, "version": version,
        "runId": inputs["runId"], "runAttempt": inputs["runAttempt"], "files": files,
    })
    print("Metadata-only inspection: selected public facts, no raw reports or OCI archives; not promotable.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("record-inputs", "record-receipt", "collect"))
    args = parser.parse_args()
    {"record-inputs": record_scan_inputs, "record-receipt": record_scan_receipt, "collect": collect}[args.mode](Path.cwd())


if __name__ == "__main__":
    main()
