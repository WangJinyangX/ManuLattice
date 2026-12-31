"""Seal directly attributable local stage scan evidence and verify it again from the stored archive."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile
import acceptance_helpers as helpers

def digest_file(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def secured(path):
    if not path.is_file() or path.is_symlink():raise ValueError('Missing original evidence file: '+str(path))
    return digest_file(path)

def collect(root, source, version):
    h=root/'scan';index=json.loads((h/'index.json').read_text('utf8'))
    if (index.get('source'),index.get('version'))!=(source,version):raise ValueError('Incorrect stage-index identity')
    if not re.fullmatch(r'[0-9a-f]{40}',source) or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+',version):raise ValueError('Expected full source identity')
    records={}
    def note(relative):
        p=root/relative;value=secured(p);records[relative]={'bytes':p.stat().st_size,'sha256':value};return value
    for rel in ('scan/index.json','scan/started.json'):note(rel)
    if note('scan/copied-inputs.json')!=index.get('copyReceiptSha256'):raise ValueError('Missing or changed COPY receipt')
    if note('scan/web-source-package-lock.json')!=index.get('webNpmLockSha256'):raise ValueError('Missing exact frontend source lock')
    npm_lock=(h/'web-source-package-lock.json').read_bytes()
    if note('scan/maven-toolchain-lock.json')!=index.get('mavenToolchainLockSha256'):raise ValueError('Missing exact Maven tool lock')
    maven_lock=(h/'maven-toolchain-lock.json').read_bytes()
    if note('scan/api-maven-materials.tsv')!=index.get('apiMavenMaterialLockSHA256'):raise ValueError('Missing exact API Maven archive lock')
    if note('scan/api-maven-source-pom.xml')!=index.get('apiMavenSourcePomSHA256'):raise ValueError('Missing exact source Maven POM')
    maven_material_lock=(h/'api-maven-materials.tsv').read_bytes()
    maven_source_pom=(h/'api-maven-source-pom.xml').read_bytes()
    if note('scan/agent-wheel-lock.json')!=index.get('pythonWheelLockSha256'):raise ValueError('Missing exact Agent wheel source lock')
    python_lock=(h/'agent-wheel-lock.json').read_bytes()
    import verify_stage_copies as copies
    lock_inventory={'.':('file',len(npm_lock),hashlib.sha256(npm_lock).hexdigest())}
    matching=[row for row in json.loads((h/'copied-inputs.json').read_bytes()) if (row.get('source'),row.get('targetStage'),row.get('target'))==('web/package-lock.json','web-frontend-build','/build/package-lock.json')]
    if len(matching)!=1 or any(matching[0].get(k)!=v for k,v in copies.summary(lock_inventory,lock_inventory).items()):
        raise ValueError('Frontend physical lock not bound to actual build COPY')
    for original,source_name,target_stage,target in (
        (maven_material_lock,'backend/docker/maven-materials.tsv','api-build','/build/maven-materials.tsv'),
        (maven_source_pom,'backend/pom.xml','api-toolchain','/build/pom.xml')):
        observed={'.':('file',len(original),hashlib.sha256(original).hexdigest())}
        found=[row for row in json.loads((h/'copied-inputs.json').read_bytes()) if (row.get('source'),row.get('targetStage'),row.get('target'))==(source_name,target_stage,target)]
        if len(found)!=1 or any(found[0].get(k)!=v for k,v in copies.summary(observed,observed).items()):
            raise ValueError('Original Maven material input not bound to actual COPY')
    wheel_inventory={'.':('file',len(python_lock),hashlib.sha256(python_lock).hexdigest())}
    wheel_matching=[row for row in json.loads((h/'copied-inputs.json').read_bytes()) if (row.get('source'),row.get('targetStage'),row.get('target'))==('agent/requirements-wheels.json','agent-build','/opt/agent/requirements-wheels.json')]
    if len(wheel_matching)!=1 or any(wheel_matching[0].get(k)!=v for k,v in copies.summary(wheel_inventory,wheel_inventory).items()):
        raise ValueError('Python wheel lock not bound to actual build COPY')
    need=set();stage_ids={}
    for group in ('apps','db'):
        for name in ('expected','built','bake','buildkit'):note(f'{group}/{name}.json')
        actual=json.loads((root/group/'built.json').read_text('utf8'))
        recipe=json.loads((root/group/'expected.json').read_text('utf8'))
        if (actual['source'],actual['version'])!=(source,version) or (recipe['source'],recipe['version'])!=(source,version):
            raise ValueError('Build identity changed')
        if set(actual['stages'])!=set(recipe['stages']):raise ValueError('Stage set changed')
        for stage,info in actual['stages'].items():
            if any(info.get(k)!=v for k,v in recipe['stages'][stage].items()):raise ValueError('Stage input changed')
            need.update((stage,'base-'+info['base'].rsplit(':',1)[1]))
            stage_ids[stage]=info
    need.update(helpers.HELPERS)
    if need!=set(index['targets']):raise ValueError('A stage/base report is missing')
    for name,result in index['targets'].items():
        if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,96}',name):raise ValueError('Invalid stage name')
        if name in helpers.HELPERS and (result['ref']!=helpers.ref(name) or result['identity'].get('configDigest')!='sha256:'+helpers.HELPERS[name][3]):
            raise ValueError('Wrong auxiliary image identity')
        actual=stage_ids.get(name)
        if actual and (result['ref']!=actual['ref'] or any(result['identity'][k]!=actual[k] for k in ('imageId','platformEngineId','orderedDiffIds','platform','buildOutputDigest','configDigest'))):
            raise ValueError('Scan target differs from built target')
        if name=='api-build':
            import maven_transport_evidence as maven_transport
            entry=result['mavenMaterials']
            raw_rel='scan/api-build.maven-transport.tsv';observed_rel='scan/api-build.maven-transport-physical.json'
            if note(raw_rel)!=entry['receiptSha256'] or note(observed_rel)!=entry['inventorySha256']:
                raise ValueError('Original Maven archive transport evidence changed')
            reopened=maven_transport.proof(maven_material_lock,maven_source_pom,(root/raw_rel).read_bytes(),json.loads((root/observed_rel).read_bytes()))
            if any(entry.get(k)!=v for k,v in reopened.items()):raise ValueError('Reopened actual Maven archive transport differs')
            import maven_input_evidence as maven
            extra=result['resolvedMavenInputs']
            for artifact,field in [('api-build.poms.json','inventorySha256'),('api-build.pom-inputs.cdx.json','inputSha256'),('api-build.pom-inputs.trivy.json','reportSha256')]:
                if note('scan/'+artifact)!=extra[field]:raise ValueError('Resolved Maven input evidence changed')
            observed=json.loads((h/'api-build.poms.json').read_text('utf8'))
            if json.loads((h/'api-build.pom-inputs.cdx.json').read_text('utf8'))!=maven.sbom(observed):raise ValueError('Wrong submitted Maven inputs')
            proof=maven.verify_report(json.loads((h/'api-build.pom-inputs.trivy.json').read_text('utf8')),observed)
            if any(extra.get(k)!=v for k,v in proof.items()) or result['counts'].get('MavenInputFindings')!=proof['findings']:
                raise ValueError('Incorrect resolved Maven inputs or findings')
        for suff,key in (('scan','reportSha256'),('spdx','sbomSha256')):
            if note(f'scan/{name}.{suff}.json')!=result[key]:raise ValueError('Stage report bytes changed')
        import stage_package_coverage as coverage
        raw_report=json.loads((h/(name+'.scan.json')).read_text('utf8'))
        if name in ('web-frontend-build','web-build'):
            entry=result['npmPhysical'];rel=f'scan/{name}.npm-physical.json'
            if note(rel)!=entry['inventorySha256'] or raw_report.get('Metadata',{}).get('OS',{}).get('Family')!='debian':
                raise ValueError('Actual npm physical inventory or builder platform changed')
            rows=json.loads((root/rel).read_bytes());proof=coverage.npm_physical_proof(npm_lock,rows,name)
            import npm_transport_evidence as npm_transport
            material_rel=f'scan/{name}.npm-materials.json'
            if note(material_rel)!=result['npmMaterials']['archiveReceiptSha256'] or npm_transport.proof(npm_lock,(root/material_rel).read_bytes(),rows,name)!=result['npmMaterials']:
                raise ValueError('Reopened original npm archive transport and installed manifest mismatch')
            if any(entry.get(k)!=v for k,v in proof.items()) or coverage.check(raw_report,{('npm',row['name'],row['version']) for row in rows.values()})!=result['languageCoverage']:
                raise ValueError('Reopened npm physical and scanned package proof differs')
        if name in ('api-toolchain','api-build'):
            entry=result['mavenDistribution'];rel=f'scan/{name}.maven-tool-physical.json'
            if note(rel)!=entry['inventorySha256']:raise ValueError('Changed Maven distribution original inventory')
            rows=json.loads((root/rel).read_bytes());proof=coverage.maven_distribution_proof(maven_lock,rows)
            if any(entry.get(k)!=v for k,v in proof.items()):raise ValueError('Reopened Maven tool identity mismatch')
            actual_coverage=coverage.check(raw_report,{('maven',row['package'],row['version']) for row in rows.values()})
            if name=='api-toolchain' and actual_coverage!=result['languageCoverage']:raise ValueError('Maven tool language proof changed')
        if name in ('agent-build','agent-final'):
            import python_wheel_evidence as python_wheels
            entry=result['pythonPhysical'];rel=f'scan/{name}.python-physical.json'
            if note(rel)!=entry['inventorySha256'] or raw_report.get('Metadata',{}).get('OS',{}).get('Family')!='alpine':
                raise ValueError('Changed actual Python wheel/material inventory')
            rows=json.loads((root/rel).read_bytes());proof=python_wheels.proof(python_lock,rows,name)
            if any(entry.get(k)!=v for k,v in proof.items()) or coverage.check(raw_report,python_wheels.expected_coordinates(rows))!=result['languageCoverage']:
                raise ValueError('Reopened Python wheel/installed/scanned package identity differs')
            python_scan={p[1] for r in raw_report.get('Results',[]) if r.get('Class')=='lang-pkgs' for x in r.get('Packages',[]) if (p:=coverage.purl_pair(x)) and p[0]=='pypi'}
            if 'pip' in python_scan or (name=='agent-final' and python_scan.intersection(python_wheels.TOOLS)):
                raise ValueError('Retired pip or build-only wheels still in derivative scan')
        if coverage.spdx_coverage(raw_report,json.loads((h/(name+'.spdx.json')).read_text('utf8')))!=result['spdxCoverage']:
            raise ValueError('Reopened SPDX inventory does not cover the scanned packages')
        rel=f'scan/{name}.receipt.json';note(rel)
        if json.loads((root/rel).read_text('utf8'))!=result:raise ValueError('Stage receipt does not match index')
        if sum(result['counts'].values())!=0:raise ValueError('Known active finding in the candidate')
    if index['targets']['web-frontend-build']['npmMaterials']['archiveReceiptSha256']!=index['targets']['web-build']['npmMaterials']['archiveReceiptSha256']:
        raise ValueError('Reopened Web stages differ on their actual original public archive inputs')
    if (index['targets']['agent-build']['pythonPhysical']['appFileSHA256']!=index['targets']['agent-final']['pythonPhysical']['appFileSHA256'] or
        index['targets']['agent-build']['pythonPhysical']['maintainedNoticeSHA256']!=index['targets']['agent-final']['pythonPhysical']['maintainedNoticeSHA256']):
        raise ValueError('Reopened Agent build-to-final application bytes differ or maintained source/NOTICE bytes')
    return {'source':source,'version':version,'targets':len(need),'privateFiles':records,'stageIndexSha256':records['scan/index.json']['sha256']}

def verify_archive(path,receipt):
    wanted=receipt['privateFiles'];seen=set()
    with tarfile.open(path,'r|gz') as a:
        for member in a:
            if member.name not in wanted or member.name in seen or not member.isfile():raise ValueError('Unexpected archive member')
            desc=wanted[member.name]
            with a.extractfile(member) as f:raw=hashlib.file_digest(f,'sha256').hexdigest()
            if (member.size,raw)!=(desc['bytes'],desc['sha256']):raise ValueError('Stored original mismatch')
            seen.add(member.name)
    if seen!=set(wanted):raise ValueError('Original evidence archive incomplete')

def main():
    p=argparse.ArgumentParser();p.add_argument('stage_directory',type=Path);p.add_argument('source');p.add_argument('version')
    args=p.parse_args();root=args.stage_directory.resolve();receipt=collect(root,args.source,args.version)
    archive=root/'private-originals.tar.gz'
    with tarfile.open(archive,'x:gz',compresslevel=1) as t:
        for rel in sorted(receipt['privateFiles']):t.add(root/rel,arcname=rel,recursive=False)
    verify_archive(archive,receipt)
    receipt['archiveSha256']=digest_file(archive)
    with (root/'private-originals.receipt.json').open('x',encoding='utf8') as f:json.dump(receipt,f,sort_keys=True,indent=2)
    print('Verified original bundle:',receipt['archiveSha256'],len(receipt['privateFiles']),'files')
if __name__=='__main__':main()
