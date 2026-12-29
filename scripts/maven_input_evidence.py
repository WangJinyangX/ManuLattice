"""Tie Maven's resolved parent/BOM input bytes to an additional local advisory query."""
import hashlib
import re
from urllib.parse import quote

import stage_package_coverage as packages


def observe(parts, stream, evidence):
    if not parts[-1].endswith('.pom'):
        return
    if len(parts) < 4:
        raise ValueError('Invalid local Maven descriptor path')
    artifact, version, filename = parts[-3:]
    if filename != artifact + '-' + version + '.pom':
        raise ValueError('Unmapped Maven descriptor: ' + '/'.join(parts))
    path = '/'.join(parts)
    if path in evidence:
        raise ValueError('Duplicate actual Maven descriptor: ' + path)
    evidence[path] = {'group': '.'.join(parts[:-3]), 'artifact': artifact, 'version': version,
                      'sha256': hashlib.file_digest(stream, 'sha256').hexdigest()}


def sbom(observed):
    if not observed:
        raise ValueError('No resolved Maven descriptor inputs')
    components = {}
    for path, item in sorted(observed.items()):
        group, artifact, version = (item[k] for k in ('group', 'artifact', 'version'))
        if not all((group, artifact, version)) or not re.fullmatch(r'[0-9a-f]{64}', item['sha256']):
            raise ValueError('Unbound Maven input: ' + path)
        expected = group.replace('.', '/') + '/' + artifact + '/' + version + '/' + artifact + '-' + version + '.pom'
        if path != expected:
            raise ValueError('Descriptor identity and repository path disagree')
        purl = 'pkg:maven/' + quote(group, safe='') + '/' + quote(artifact, safe='') + '@' + quote(version, safe='')
        if purl in components:
            raise ValueError('Duplicate Maven input coordinate')
        components[purl] = {'type': 'library', 'bom-ref': purl, 'group': group,
                            'name': artifact, 'version': version, 'purl': purl}
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
            'components': list(components.values())}


def verify_report(raw, observed):
    if raw.get('SchemaVersion') != 2 or (raw.get('Trivy') or {}).get('Version') != '0.77.0':
        raise ValueError('Unexpected component scan identity')
    if not raw.get('Results'):
        raise ValueError('Missing component scan results')
    wanted = {('maven', i['group']+':'+i['artifact'], i['version']) for i in observed.values()}
    proof = packages.check(raw, wanted, required_os=False)
    proof['findings'] = sum(len(row.get('Vulnerabilities') or []) for row in raw['Results'])
    return proof
