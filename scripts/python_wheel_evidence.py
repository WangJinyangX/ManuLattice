"""Bind actual exported Agent packages, files and raw wheels to the exact lock."""
import base64
import hashlib
import json
from pathlib import PurePosixPath
import re
from urllib.parse import urlsplit


TOOLS={'installer':'1.1.0','packaging':'26.3'}
MAINTAINED_CORE={'name': 'pydantic-core', 'version': '2.50.5+jy10.1', 'origin': 'owner-maintained-source', 'filename': 'pydantic_core-2.50.5+jy10.1-cp313-cp313-musllinux_1_2_x86_64.whl', 'sha256': '900b7c6f3b59766fd2c9920c386d26d93eac8c23815515693c52f9007bac7988', 'size': 2377340, 'companion': {'filename': 'pydantic_core-2.50.5+jy10.1-source-notices.zip', 'size': 111085004, 'sha256': 'be09264a557053e81cbd886d079709dd61cc2c2ab5459ea03d14e8a99c3f8ced', 'manifestSha256': 'a57498f1a9347b47d60dbe256d7d525c80d9c2c57ee1a7de6a8ddb11384676d8', 'noticeRolesSha256': '04eff3368d3fd2032930aa78984841697838af86355a1c1e90bee9e41741dd3e', 'rebuildSha256': 'f1c8096af10daa13b6a6b5455c3ee036cfc73137a5bde61315459776b11f9fb7', 'nativeSBOMSha256': '0138f36675baf74ccdabb08a7ee633bea30af94f2951f93d8e1bb85f8e34d576'}}


def norm(name):return re.sub(r'[-_.]+','-',name).lower()

def digest(raw):return hashlib.sha256(raw).hexdigest()


def lock_sets(raw):
    doc=json.loads(raw);expected={'schema':2,'python':'3.13','os':'linux','cpu':'x86_64','abi':'musllinux'}
    if any(doc.get(k)!=v for k,v in expected.items()):raise ValueError('Wrong Python wheel build lock environment')
    def rows(group):
        out={};paths=set()
        for item in doc[group]:
            if item==MAINTAINED_CORE and group=='packages':
                name=item['filename'];package=item['name']
                if package in out or name in paths:raise ValueError('Duplicate maintained wheel identity')
                out[package]=dict(item);paths.add(name);continue
            if item.get('name')=='pydantic-core' or set(item)!={'name','version','url','sha256','size'}:raise ValueError('Incomplete official wheel identity')
            address=urlsplit(item['url']);name=PurePosixPath(address.path).name;package=item['name']
            if (address.scheme!='https' or address.netloc!='files.pythonhosted.org' or address.query or address.fragment or not address.path.startswith('/packages/') or
                not re.fullmatch(r'[A-Za-z0-9_.+-]+\.whl',name) or package!=norm(package) or package in out or name in paths or
                not re.fullmatch(r'[0-9a-f]{64}',item['sha256']) or type(item['size']) is not int or item['size']<=0):raise ValueError('Invalid locked wheel source identity')
            out[package]={**item,'filename':name};paths.add(name)
        return out
    apps,tools=rows('packages'),rows('tools')
    if len(apps)!=17 or apps.get('pydantic-core')!=MAINTAINED_CORE or {n:v['version'] for n,v in tools.items()}!=TOOLS or set(apps)&set(tools):raise ValueError('Incorrect application or build-tool lock')
    return apps,tools


def pairs(rows,expected):
    observed={}
    for path,row in rows.items():
        if not re.fullmatch(r'[^/]+\.dist-info/METADATA',path) or set(row)!={'name','version','sha256'} or row['name']!=norm(row['name']) or row['name'] in observed or not re.fullmatch(r'[0-9a-f]{64}',row['sha256']):raise ValueError('Unexpected physical Python metadata path or identity')
        observed[row['name']]=row['version']
    if observed!={name:x['version'] for name,x in expected.items()}:raise ValueError('Physical Python distributions differ from exact locked set')
    return observed


def maintained_notice_files(notices):
    co=MAINTAINED_CORE['companion'];fixed={'manifest.json':co['manifestSha256'],'NOTICE-ROLES.json':co['noticeRolesSha256'],'REBUILD.md':co['rebuildSha256'],'sbom/native-graft.cdx.json':co['nativeSBOMSha256'],
        'pydantic/LICENSE':'2afdd30d54b4d62b6f488a6bcc1546e84ec5061f13f4209c03d012348783795a',
        'gcc/licenses/COPYING.RUNTIME':'9d6b43ce4d8de0c878bf16b54d8e7a10d9bd42b75178153e3af6a815bdc90f74',
        'gcc/licenses/COPYING3':'8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903',
        'gcc/licenses/COPYING':'231f7edcc7352d7734a96eef0b8030f77982678c516876fcb81e25b32d68564c',
        'gcc/licenses/COPYING.LIB':'a9bdde5616ecdd1e980b44f360600ee8783b1f99b8cc83a2beb163a0a390e861'}
    if not isinstance(notices,dict):raise ValueError('Missing actual maintained notice tree')
    bodies={k for k in notices if re.fullmatch(r'notices/bodies/[0-9a-f]{64}',k)}
    if len(bodies)!=59 or set(notices)!=set(fixed)|bodies or any(notices.get(k)!=v for k,v in fixed.items()) or any(notices[k]!=k.rsplit('/',1)[-1] for k in bodies):
        raise ValueError('Actual maintained notice roster or content differs')
    return digest(json.dumps(notices,sort_keys=True,separators=(',',':')).encode())

def proof(raw,actual,stage):
    apps,tools=lock_sets(raw)
    if stage not in ('agent-build','agent-final') or set(actual)!={'appRows','appFiles','toolRows','wheels','installerReport','maintainedNoticeFiles'}:
        raise ValueError('Missing actual Python physical evidence')
    versions=pairs(actual['appRows'],apps)
    files=actual['appFiles']
    if not isinstance(files,dict) or not files:raise ValueError('Missing real Python installed files')
    for path,d in files.items():
        if not path or '\\' in path or '..' in PurePosixPath(path).parts or PurePosixPath(path).is_absolute() or not re.fullmatch(r'sha256:[0-9a-f]{64}',d):raise ValueError('Invalid installed application file inventory')
    if any(files.get(path)!='sha256:'+r['sha256'] for path,r in actual['appRows'].items()):raise ValueError('App metadata not bound to installed files')
    notice_sha=maintained_notice_files(actual['maintainedNoticeFiles'])
    build=stage=='agent-build';tool_versions={}
    if build:
        tool_versions=pairs(actual['toolRows'],tools)
        originals={r['filename']:{'size':r['size'],'sha256':r['sha256']} for r in list(apps.values())+list(tools.values())}
        if len(originals)!=19 or actual['wheels']!=originals:raise ValueError('Missing, substituted or extra original official wheel bytes')
        envelope=actual['installerReport']
        if not isinstance(envelope,dict) or set(envelope)!={'base64','sha256'}:raise ValueError('Missing exact installer output')
        encoded=base64.b64decode(envelope['base64'],validate=True)
        if digest(encoded)!=envelope['sha256']:raise ValueError('Changed original installer output')
        report=json.loads(encoded);env=report['environment']
        companion=report.get('maintainedSourceCompanion',{});co=MAINTAINED_CORE['companion']
        if (companion.get('wheelSHA256'),companion.get('sourceCompanionSHA256'),companion.get('sourceCompanionBytes'),companion.get('sourceCompanionFilename'),companion.get('manifestSHA256'),companion.get('nativeSBOMSHA256'),companion.get('noticeRoles'),companion.get('noticeBodyFiles'))!=(MAINTAINED_CORE['sha256'],co['sha256'],co['size'],co['filename'],co['manifestSha256'],co['nativeSBOMSha256'],157,59):raise ValueError('Missing actual verified maintained source companion')
        notices=companion.get('files',{});required={'manifest.json':co['manifestSha256'],'NOTICE-ROLES.json':co['noticeRolesSha256'],'REBUILD.md':co['rebuildSha256'],'sbom/native-graft.cdx.json':co['nativeSBOMSha256']}
        if notices!=actual['maintainedNoticeFiles'] or maintained_notice_files(notices)!=notice_sha:raise ValueError('Actual build notice tree differs from verified companion installer receipt')
        if report['sourceLockSha256']!='sha256:'+digest(raw) or (env.get('sys_platform'),env.get('python_version'),env.get('platform_machine'))!=('linux','3.13','x86_64') or report['installed']!={'versions':versions,'files':files}:
            raise ValueError('Actual installer evidence differs from exported installed files')
        for group,expected in [('wheels',apps),('tools',tools)]:
            observed=report[group]
            if set(observed)!=set(expected):raise ValueError('Installer group differs from exact lock')
            for name,row in observed.items():
                r=expected[name]
                if (row.get('name'),row.get('version'),row.get('file'),row.get('sha256'),row.get('size'))!=(name,r['version'],r['filename'],r['sha256'],r['size']) or not row.get('licenseFiles'):
                    raise ValueError('Actual wheel identity or retained license proof changed')
    elif actual['toolRows'] or actual['wheels'] or actual['installerReport'] is not None:
        raise ValueError('Build-only material unexpectedly present in final proof')
    return {'lockSha256':digest(raw),'appDistributions':len(versions),'toolDistributions':len(tool_versions),'actualFiles':len(files),
            'wheelOriginals':len(actual['wheels']),'maintainedNoticeFiles':len(actual['maintainedNoticeFiles']),'maintainedNoticeSHA256':notice_sha,'appFileSHA256':digest(json.dumps(files,sort_keys=True,separators=(',',':')).encode())}


def expected_coordinates(actual):
    return {('pypi',r['name'],r['version']) for group in ('appRows','toolRows') for r in actual[group].values()}
