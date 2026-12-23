"""Inventory the exact runtime JARs by matching them against Maven resolution."""

import argparse
import json
from pathlib import Path
import re
import zipfile


def dependencies(path):
    resolved = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        coordinates = line.strip().split(" ", 1)[0].split(":")
        if len(coordinates) not in (5, 6) or coordinates[2] != "jar":
            continue
        group, artifact, *_ = coordinates
        version = coordinates[-2]
        classifier = coordinates[3] if len(coordinates) == 6 else ""
        filename = "-".join(part for part in (artifact, version, classifier) if part) + ".jar"
        item = (group, artifact, version, classifier)
        if filename in resolved and resolved[filename] != item:
            raise ValueError(f"Ambiguous Maven resolution for {filename}")
        resolved[filename] = item
    return resolved


def component(group, artifact, version, classifier):
    purl = f"pkg:maven/{group}/{artifact}@{version}"
    if classifier:
        purl += f"?classifier={classifier}"
    return {"type": "library", "group": group, "name": artifact, "version": version, "purl": purl, "bom-ref": purl}


def inventory(archive, resolved):
    with zipfile.ZipFile(archive) as package:
        manifest = package.read("META-INF/MANIFEST.MF").decode("utf-8")
        boot = re.search(r"^Spring-Boot-Version: ([^\r\n]+)", manifest, flags=re.MULTILINE).group(1)
        resolved[f"spring-boot-jarmode-tools-{boot}.jar"] = ("org.springframework.boot", "spring-boot-jarmode-tools", boot, "")
        components = []
        for entry in package.namelist():
            if entry.startswith("BOOT-INF/lib/") and entry.endswith(".jar"):
                filename = Path(entry).name
                if filename not in resolved:
                    raise ValueError(f"No resolved Maven coordinates for {filename}")
                components.append(component(*resolved[filename]))
        return sorted(components, key=lambda item: item["purl"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    parser.add_argument("dependencies", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    actual = inventory(args.archive, dependencies(args.dependencies))
    if not actual:
        raise ValueError("The candidate has no nested libraries")
    document = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": actual}
    args.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(f"Inventoried {len(actual)} application libraries")


if __name__ == "__main__":
    main()
