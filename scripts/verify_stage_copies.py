"""Verify actual COPY inputs against sealed stage and runtime image bytes, without starting them."""
from __future__ import annotations
from contextlib import ExitStack
import hashlib
import json
from pathlib import PurePosixPath
import re
import subprocess
import tarfile

# (component stage, source, component final, destination). The Nginx base also has its own files.
EDGES = (
    ('api-build','/build/target/manulattice.jar','api-final','/opt/app/manulattice.jar'),
    ('api-build','/build/HttpHealthProbe.class','api-final','/opt/app/HttpHealthProbe.class'),
    ('web-build','/build/dist','web-final','/usr/share/nginx/html'),
    ('web-build','/third-party','web-final','/usr/share/licenses/manulattice/npm'),
    ('web-build','/web-production.spdx.json','web-final','/usr/share/licenses/manulattice/web-production.spdx.json'),
    ('agent-build','/opt/requirements','agent-final','/opt/requirements'),
    ('db-compiler','/out/gosu','db-final','/usr/local/bin/gosu'),
)
SOURCE_EDGES = (
    ('backend/.mvn/wrapper/maven-wrapper.properties','api-toolchain','/build/.mvn/wrapper/maven-wrapper.properties'),
    ('backend/pom.xml','api-toolchain','/build/pom.xml'),
    ('backend/docker/maven-materials.sh','api-build','/build/maven-materials.sh'),
    ('backend/docker/maven-materials.tsv','api-build','/build/maven-materials.tsv'),
    *((f'backend/docker/{name}','api-final',f'/usr/share/licenses/manulattice/sqlite-r2/{name}') for name in ('api-runtime-sqlite-lock.json','api-runtime-sqlite-NOTICE.md','api-runtime-sqlite-LICENSE.md')),
    *((f'agent/{name}','agent-build',f'/opt/agent/{name}') for name in ('requirements.txt','requirements.in','requirements-wheels.json','install-locked.py','remove-bundled-pip.py','upgrade-apk.sh','apk-retry-classifier.awk')),
    *((f'agent/{name}','agent-final',f'/opt/agent/{name}') for name in ('app.py','contracts.py','provider.py')),
    ('web/package-lock.json','web-frontend-build','/build/package-lock.json'),
    ('web/npm-materials.mjs','web-frontend-build','/build/npm-materials.mjs'),
    ('web/package.json','web-frontend-build','/build/package.json'),
    ('web/nginx.conf','web-final','/etc/nginx/conf.d/default.conf'),
    ('web/licenses/vue-devtools-api-6.6.4.LICENSE','web-final','/usr/share/licenses/manulattice/npm/@vue/devtools-api/LICENSE'),
    *((name,component,'/usr/share/licenses/manulattice/'+name) for name in ('LICENSE','THIRD_PARTY.md') for component in ('api-final','agent-final','web-final')),
    ('deploy/docker/postgres/inputs.lock.tsv','db-fetch','/maintenance/inputs.lock.tsv'),
    ('deploy/docker/postgres/fetch-inputs.sh','db-fetch','/maintenance/fetch-inputs.sh'),
    ('deploy/docker/postgres/expected-selected.go.sum','db-compiler','/maintenance/expected-selected.go.sum'),
)


def inventory(fileobj):
    items={};base=None
    with tarfile.open(fileobj=fileobj,mode='r|*') as tf:
        for member in tf:
            path=PurePosixPath(member.name)
            if path.is_absolute() or '..' in path.parts or not path.parts:
                raise ValueError('Unexpected tar member')
            if base is None:base=path.parts[0]
            if path.parts[0]!=base:raise ValueError('Multiple archive roots')
            name='/'.join(path.parts[1:]) or '.'
            if name in items:raise ValueError('Duplicate archive member')
            if member.isfile():
                h=hashlib.sha256()
                with tf.extractfile(member) as f:
                    for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
                item=('file',member.size,h.hexdigest())
            elif member.isdir():item=('dir',)
            elif member.issym():item=('symlink',member.linkname)
            elif member.islnk():
                target=PurePosixPath(member.linkname)
                if target.is_absolute() or not target.parts or target.parts[0]!=base or '..' in target.parts:raise ValueError('Invalid hardlink')
                item=('hardlink','/'.join(target.parts[1:]))
            else:raise ValueError('Unexpected non-file type')
            items[name]=item
    if not any(v[0]=='file' for v in items.values()):raise ValueError('Copied artifact empty')
    return items


def copy_inventory(cid,path):
    with subprocess.Popen(['docker','cp',f'{cid}:{path}','-'],stdout=subprocess.PIPE) as cp:
        try:result=inventory(cp.stdout)
        finally:cp.stdout.close()
        if cp.wait()!=0:raise ValueError('Docker copy failed')
    return result


def summary(expected,received):
    if any(received.get(k)!=v for k,v in expected.items()):raise ValueError('Copied artifact bytes or target structure differ')
    files=[v for v in expected.values() if v[0]=='file']
    return {'entries':len(expected),'regularFiles':len(files),'bytes':sum(x[1] for x in files),
            'inventorySha256':hashlib.sha256(json.dumps(expected,sort_keys=True,separators=(',',':')).encode()).hexdigest()}


def record(targets, root):
    evidence=[]
    with ExitStack() as cleanup:
        containers={}
        def read(component,path):
            if component not in containers:
                cid=subprocess.check_output(['docker','create','--network','none','--entrypoint','/bin/true',
                                               targets[component][1]['imageId']],text=True).strip()
                if not re.fullmatch(r'[0-9a-f]{64}',cid):raise ValueError('Invalid inspection container ID')
                cleanup.callback(subprocess.run,['docker','rm','-v',cid],check=True)
                containers[component]=cid
            return copy_inventory(containers[component],path)
        for stage,src,final,dst in EDGES:
            details=summary(read(stage,src),read(final,dst))
            evidence.append(dict(sourceStage=stage,source=src,targetStage=final,target=dst,**details))
        # Project source files are the clean candidate checkout used by the build.
        for src,stage,dst in SOURCE_EDGES:
            path=root/src
            if path.is_symlink() or not path.is_file():raise ValueError('Missing source COPY input')
            data=path.read_bytes()
            info=summary({'.':('file',len(data),hashlib.sha256(data).hexdigest())},read(stage,dst))
            evidence.append(dict(source=src,targetStage=stage,target=dst,**info))
    return evidence
