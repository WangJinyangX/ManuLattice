"""Bind actual exported Agent packages, files and raw wheels to the exact lock."""
import base64
import hashlib
import json
from pathlib import PurePosixPath
import re
from urllib.parse import urlsplit


TOOLS={'installer':'1.1.0','packaging':'26.3'}


def norm(name):return re.sub(r'[-_.]+','-',name).lower()

def digest(raw):return hashlib.sha256(raw).hexdigest()


def lock_sets(raw):
    doc=json.loads(raw);expected={'schema':1,'python':'3.13','os':'linux','cpu':'x86_64','abi':'musllinux'}
    if any(doc.get(k)!=v for k,v in expected.items()):raise ValueError('Wrong Python wheel build lock environment')
    def rows(group):
        out={};paths=set()
        for item in doc[group]:
            if set(item)!={'name','version','url','sha256','size'}:raise ValueError('Incomplete official wheel identity')
            address=urlsplit(item['url']);name=PurePosixPath(address.path).name;package=item['name']
            if (address.scheme!='https' or address.netloc!='files.pythonhosted.org' or address.query or address.fragment or not address.path.startswith('/packages/') or
                not re.fullmatch(r'[A-Za-z0-9_.+-]+\.whl',name) or package!=norm(package) or package in out or name in paths or
                not re.fullmatch(r'[0-9a-f]{64}',item['sha256']) or type(item['size']) is not int or item['size']<=0):raise ValueError('Invalid locked wheel source identity')
            out[package]={**item,'filename':name};paths.add(name)
        return out
    apps,tools=rows('packages'),rows('tools')
    if len(apps)!=17 or {n:v['version'] for n,v in tools.items()}!=TOOLS or set(apps)&set(tools):raise ValueError('Incorrect application or build-tool lock')
    return apps,tools


def pairs(rows,expected):
    observed={}
    for path,row in rows.items():
        if not re.fullmatch(r'[^/]+\.dist-info/METADATA',path) or set(row)!={'name','version','sha256'} or row['name']!=norm(row['name']) or row['name'] in observed or not re.fullmatch(r'[0-9a-f]{64}',row['sha256']):raise ValueError('Unexpected physical Python metadata path or identity')
        observed[row['name']]=row['version']
    if observed!={name:x['version'] for name,x in expected.items()}:raise ValueError('Physical Python distributions differ from exact locked set')
    return observed


def proof(raw,actual,stage):
    apps,tools=lock_sets(raw)
    if stage not in ('agent-build','agent-final') or set(actual)!={'appRows','appFiles','toolRows','wheels','installerReport'}:
        raise ValueError('Missing actual Python physical evidence')
    versions=pairs(actual['appRows'],apps)
    files=actual['appFiles']
    if not isinstance(files,dict) or not files:raise ValueError('Missing real Python installed files')
    for path,d in files.items():
        if not path or '\\' in path or '..' in PurePosixPath(path).parts or PurePosixPath(path).is_absolute() or not re.fullmatch(r'sha256:[0-9a-f]{64}',d):raise ValueError('Invalid installed application file inventory')
    if any(files.get(path)!='sha256:'+r['sha256'] for path,r in actual['appRows'].items()):raise ValueError('App metadata not bound to installed files')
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
            'wheelOriginals':len(actual['wheels']),'appFileSHA256':digest(json.dumps(files,sort_keys=True,separators=(',',':')).encode())}


def expected_coordinates(actual):
    return {('pypi',r['name'],r['version']) for group in ('appRows','toolRows') for r in actual[group].values()}
