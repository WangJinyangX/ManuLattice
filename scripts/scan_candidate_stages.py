"""Keep full scan and SBOM originals for the exact installed stages AND their pinned bases.

Run in the retained candidate environment, before promotion. Reports can contain sensitive
matches: never upload raw reports to a public Release or repository. The index contains
only identity, counts, scanner/database metadata, and hashes.
"""
import hashlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import build_candidate_stages as build
import acceptance_helpers as helpers
import registry_image_evidence as registry
import verify_stage_copies as copies
import stage_package_coverage as coverage
import python_wheel_evidence as python_wheels
import maven_input_evidence as maven
import npm_transport_evidence as npm_transport
import maven_transport_evidence as maven_transport

SCANNER="aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"


def load(path):return json.loads(path.read_text(encoding="utf8"))
def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()


def verify_report(report,ref,identity):
    meta=report.get("Metadata",{})
    if report.get("SchemaVersion") != 2 or report.get("Trivy",{}).get("Version")!="0.77.0":
        raise ValueError("Unexpected scanner or report schema")
    if (report.get("ArtifactName")!=ref or report.get("ArtifactType")!="container_image"
        or meta.get("ImageID") not in {identity["imageId"],identity.get("configDigest",identity["imageId"]),identity.get("platformEngineId",identity["imageId"])}
        or meta.get("DiffIDs")!=identity["orderedDiffIds"]):
        raise ValueError("Scan target does not match the build identity")
    results=report.get("Results",[])
    if not results or not any(r.get("Packages") for r in results):
        raise ValueError("Missing installed package inventory")
    return {k:sum(len(r.get(k) or []) for r in results) for k in ("Vulnerabilities","Secrets")}


def current_database(meta, expected_version, now):
    if not isinstance(meta,dict) or meta.get("Version") != expected_version:return False
    try:
        when=lambda key:datetime.fromisoformat(meta[key].replace("Z","+00:00"))
        return when("UpdatedAt")<=now<when("NextUpdate")
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def scan_targets(directories):
    todo={}
    for d in directories:
        record=load(d/"built.json")
        expected=load(d/"expected.json")
        if (record["source"],record["version"])!=(expected["source"],expected["version"]):
            raise ValueError("Changed candidate identity")
        if set(record["stages"])!=set(expected["stages"]):
            raise ValueError("Incomplete build-stage ledger")
        for name,entry in record["stages"].items():
            target=expected["stages"][name]
            if any(entry.get(k)!=v for k,v in target.items()):
                raise ValueError("Changed stage recipe or ref")
            identity=build.image_identity(entry["ref"])
            identity.update(build.verify_identity(load(d/"buildkit.json"),name,identity,proof=entry.get("ociSelection")))
            if any(entry.get(k)!=v for k,v in identity.items()):
                raise ValueError("Image tag changed after build")
            todo[name]=(entry["ref"],identity)
            # The digest ref is immutable; assert the resolved platform base is a true diff-ID prefix.
            ref=entry["base"];key="base-"+ref.rsplit(":",1)[1]
            if key not in todo:
                subprocess.run(["docker","pull","--platform","linux/amd64",ref],check=True)
                todo[key]=(ref,registry.link(build.image_identity(ref),registry.resolve(ref)))
            layers=todo[key][1]["orderedDiffIds"]
            if identity["orderedDiffIds"][:len(layers)]!=layers:
                raise ValueError("Exported stage does not inherit its declared platform base")
    for name in helpers.HELPERS:
        ref=helpers.ref(name)
        subprocess.run(["docker","pull","--platform","linux/amd64",ref],check=True)
        ident=registry.link(build.image_identity(ref),registry.resolve(ref))
        known=helpers.verify(name,ref)
        if any(ident[k]!=v for k,v in known.items() if k in ident):raise ValueError("Helper registry chain changed")
        ident.update(known)
        todo[name]=(ref,ident)
    return todo


def main():
    root=build.ROOT;run=os.environ["MANULATTICE_BUILD_RUN"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,59}",run):raise ValueError("Invalid evidence namespace")
    here=root/".local/release/stages"/run
    for grp in ("apps","db"):
        ledger=load(here/grp/"built.json")
        if ledger["source"]!=os.environ["GITHUB_SHA"] or ledger["version"]!=os.environ["RELEASE_VERSION"]:
            raise ValueError("This is not the requested commit and release")
    gate=here/"scan";gate.mkdir(exist_ok=False)
    targets=scan_targets([here/"apps",here/"db"])
    copied=copies.record(targets,root)
    build.write(gate/"copied-inputs.json",copied)
    # Bind the exact frontend build lock, not merely packages visible to one analyzer.
    npm_lock=(root/"web/package-lock.json").read_bytes()
    (gate/"web-source-package-lock.json").write_bytes(npm_lock)
    maven_lock=(root/"scripts/maven_distribution_lock.json").read_bytes()
    (gate/"maven-toolchain-lock.json").write_bytes(maven_lock)
    maven_material_lock=(root/"backend/docker/maven-materials.tsv").read_bytes()
    maven_source_pom=(root/"backend/pom.xml").read_bytes()
    (gate/"api-maven-materials.tsv").write_bytes(maven_material_lock)
    (gate/"api-maven-source-pom.xml").write_bytes(maven_source_pom)
    python_lock=(root/"agent/requirements-wheels.json").read_bytes()
    (gate/"agent-wheel-lock.json").write_bytes(python_lock)
    cache=root/".local/trivy-cache";cache.mkdir(parents=True,exist_ok=True)
    cli=["docker","run","--rm","--pull","never","--volume","/var/run/docker.sock:/var/run/docker.sock:ro",
         "--mount",f"type=bind,source={gate},target=/reports","--mount",f"type=bind,source={cache},target=/cache",
         SCANNER,"--cache-dir","/cache"]
    # Freeze the actual DB for this batch: resolve once, then bind scans to the same metadata.
    dbs={}
    for key, version, filename, flag, repo_flag, repository in (
        ("db",2,"trivy.db","--download-db-only","--db-repository","ghcr.io/aquasecurity/trivy-db:2"),
        ("java-db",1,"trivy-java.db","--download-java-db-only","--java-db-repository","ghcr.io/aquasecurity/trivy-java-db:1")):
        meta=cache/key/"metadata.json";raw=cache/key/filename
        if not (raw.is_file() and meta.is_file() and current_database(load(meta),version,datetime.now(timezone.utc))):
            subprocess.run([*cli,"image",repo_flag,repository,flag,"--no-progress"],check=True)
        if not raw.is_file() or not current_database(load(meta),version,datetime.now(timezone.utc)):
            raise ValueError("Missing or stale original "+key)
        dbs[key]={"metadata":load(meta),"file":filename,"sha256":sha(raw)}
    info={"scanner":SCANNER,"copyReceiptSha256":sha(gate/"copied-inputs.json"),"webNpmLockSha256":sha(gate/"web-source-package-lock.json"),"mavenToolchainLockSha256":sha(gate/"maven-toolchain-lock.json"),"pythonWheelLockSha256":sha(gate/"agent-wheel-lock.json"),"apiMavenMaterialLockSHA256":sha(gate/"api-maven-materials.tsv"),"apiMavenSourcePomSHA256":sha(gate/"api-maven-source-pom.xml"),"databases":dbs,"source":os.environ["GITHUB_SHA"],"version":os.environ["RELEASE_VERSION"],"targets":{}}
    build.write(gate/"started.json",info)
    total=0
    for name,(ref,ident) in targets.items():
        raw=gate/(name+".scan.json");sbom=gate/(name+".spdx.json")
        common=[*cli,"image","--image-src","docker","--no-progress","--skip-db-update","--skip-java-db-update"]
        subprocess.run([*common,"--scanners","vuln,secret","--list-all-pkgs","--format","json","-o","/reports/"+raw.name,ref],check=True)
        report=load(raw)
        counts=verify_report(report,ref,ident)
        maven_poms={};npm_rows={};maven_tool_rows={};python_rows={};npm_materials=[];maven_materials={}
        packages=coverage.inventory(name,ident["imageId"],root,targets,maven_poms=maven_poms,npm_rows=npm_rows,maven_tool_rows=maven_tool_rows,python_rows=python_rows,npm_materials=npm_materials,maven_materials=maven_materials)
        proof=coverage.check(report,packages)
        # Use the exact full image scan as the SPDX source, not another tag read or independent re-scan.
        subprocess.run([*cli,"convert","--format","spdx-json","-o","/reports/"+sbom.name,"/reports/"+raw.name],check=True)
        spdx=coverage.spdx_coverage(report,load(sbom))
        if any(ident[k]!=v for k,v in build.image_identity(ref).items()):raise ValueError("Stage changed during scans")
        entry=dict(ref=ref,identity=ident,counts=counts,languageCoverage=proof,spdxCoverage=spdx,reportSha256=sha(raw),sbomSha256=sha(sbom))
        if name in ("web-frontend-build","web-build"):
            # Both stages derive from the pinned Debian/glibc builder. Platform changes require fresh proof.
            if report.get("Metadata",{}).get("OS",{}).get("Family")!="debian":raise ValueError("Actual npm builder distribution is not pinned Debian")
            original=gate/(name+".npm-physical.json")
            build.write(original,npm_rows)
            entry["npmPhysical"]=dict(coverage.npm_physical_proof(npm_lock,npm_rows,name),inventorySha256=sha(original))
            raw_material=gate/(name+".npm-materials.json")
            with raw_material.open("xb") as f:f.write(npm_materials[0])
            entry["npmMaterials"]=npm_transport.proof(npm_lock,npm_materials[0],npm_rows,name)
        if name in ("api-toolchain","api-build"):
            original=gate/(name+".maven-tool-physical.json")
            build.write(original,maven_tool_rows)
            entry["mavenDistribution"]=dict(coverage.maven_distribution_proof(maven_lock,maven_tool_rows),inventorySha256=sha(original))
        if name in ("agent-build","agent-final"):
            if report.get("Metadata",{}).get("OS",{}).get("Family")!="alpine":raise ValueError("Actual Python base is not Alpine")
            original=gate/(name+".python-physical.json")
            build.write(original,python_rows)
            entry["pythonPhysical"]=dict(python_wheels.proof(python_lock,python_rows,name),inventorySha256=sha(original))
            python_scan={p[1] for r in report.get('Results',[]) if r.get('Class')=='lang-pkgs' for x in r.get('Packages',[]) if (p:=coverage.purl_pair(x)) and p[0]=='pypi'}
            if 'pip' in python_scan or (name=='agent-final' and python_scan.intersection(python_wheels.TOOLS)):
                raise ValueError("Retired pip or build-only wheels still active in derivative scan")
        if name=="api-build":
            raw_material=gate/"api-build.maven-transport.tsv"
            with raw_material.open("xb") as f:f.write(maven_materials["receipt"])
            actual_material=gate/"api-build.maven-transport-physical.json"
            build.write(actual_material,maven_materials["rows"])
            entry["mavenMaterials"]=dict(maven_transport.proof(maven_material_lock,maven_source_pom,maven_materials["receipt"],maven_materials["rows"]),inventorySha256=sha(actual_material))
            original=gate/"api-build.poms.json";coords=gate/"api-build.pom-inputs.cdx.json";supp=gate/"api-build.pom-inputs.trivy.json"
            build.write(original,maven_poms);build.write(coords,maven.sbom(maven_poms))
            subprocess.run([*cli,"sbom","--scanners","vuln","--no-progress","--skip-db-update","--skip-java-db-update",
                            "--list-all-pkgs","--format","json","-o","/reports/"+supp.name,"/reports/"+coords.name],check=True)
            extra=maven.verify_report(load(supp),maven_poms)
            entry["resolvedMavenInputs"]=dict(extra, inventorySha256=sha(original),inputSha256=sha(coords),reportSha256=sha(supp))
            counts["MavenInputFindings"]=extra["findings"]
        info["targets"][name]=entry;build.write(gate/(name+".receipt.json"),entry)
        total+=sum(counts.values())
    if info['targets']['web-frontend-build']['npmMaterials']['archiveReceiptSha256']!=info['targets']['web-build']['npmMaterials']['archiveReceiptSha256']:
        raise ValueError("Web stages differ on their actual official archive input")
    if (info['targets']['agent-build']['pythonPhysical']['appFileSHA256']!=info['targets']['agent-final']['pythonPhysical']['appFileSHA256'] or
        info['targets']['agent-build']['pythonPhysical']['maintainedNoticeSHA256']!=info['targets']['agent-final']['pythonPhysical']['maintainedNoticeSHA256']):
        raise ValueError("Actual Agent installed files differ across the build-to-final COPY or maintained source/NOTICE bytes")
    for key,data in dbs.items():
        if load(cache/key/"metadata.json")!=data["metadata"] or sha(cache/key/data["file"])!=data["sha256"]:
            raise ValueError("Scanner database changed mid-batch")
    build.write(gate/"index.json",info)
    if total:raise SystemExit(f"{total} active findings across stages/bases; see locally retained reports. Promotion blocked.")


if __name__=="__main__":main()
