"""Prepare the one locked public API runtime APK. No runtime installation."""
import argparse,hashlib,json,os,pathlib,ssl,stat,urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[1]
LOCK=ROOT/'backend/docker/api-runtime-sqlite-lock.json'
DEST=ROOT/'backend/.runtime-apk-materials'
NAME='sqlite-libs-3.54.1-r2.apk'
URL='https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/'+NAME
SIZE=892013
SHA='93d16d4a173b7aedc8942e3601a097ecab66968d51ab6b7155e9e5052836f64e'
def need(x,tag):
    if not x:raise ValueError(tag)
def ordinary(p,d=False):
    for q in (*reversed(p.parents),p):
        s=q.lstat()
        need(not stat.S_ISLNK(s.st_mode) and not getattr(s,'st_file_attributes',0)&0x400,'ordinary-material-path')
        need(stat.S_ISDIR(s.st_mode) if q!=p or d else stat.S_ISREG(s.st_mode) and s.st_nlink==1,'ordinary-material-type')
    need(os.path.normcase(str(p.resolve(strict=True)))==os.path.normcase(str(p.absolute())),'canonical-material-path')
    return p.lstat()
def k(s):return s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns
def checked(p):
    a=ordinary(p);need(a.st_size==SIZE,'material-size')
    with p.open('rb') as f:
        b=os.fstat(f.fileno());raw=f.read(SIZE+1);z=os.fstat(f.fileno())
    need(k(a)[:-1]==k(b)[:-1] and k(b)==k(z) and k(ordinary(p))==k(a),'same-fd-material')
    return validated(raw)
def validated(b):
    need(len(b)==SIZE and hashlib.sha256(b).hexdigest()==SHA,'material-sha256')
    return b
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
def fresh_official():
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req=urllib.request.Request(URL,headers={'Accept-Encoding':'identity','User-Agent':'ManuLattice-locked-API-runtime-material/1'})
    with opener.open(req,timeout=60) as f:
        need(f.status==200 and f.geturl()==URL and f.headers.get('Content-Encoding','identity')=='identity','exact-official-material-response')
        if f.headers.get('Content-Length') is not None:need(f.headers.get('Content-Length')==str(SIZE),'official-declared-size')
        return validated(f.read(SIZE+1))
def main():
    p=argparse.ArgumentParser();g=p.add_mutually_exclusive_group()
    g.add_argument('--from-local',type=pathlib.Path);g.add_argument('--official-fetch-if-absent',action='store_true')
    a=p.parse_args()
    s=ordinary(LOCK);need(s.st_size<16384,'small-tracked-lock')
    with LOCK.open('rb') as f:
        a0=os.fstat(f.fileno());raw=f.read(s.st_size+1);a1=os.fstat(f.fileno())
    need(k(s)[:-1]==k(a0)[:-1] and k(a0)==k(a1) and k(ordinary(LOCK))==k(s) and len(raw)==s.st_size,'same-fd-tracked-lock')
    lock=json.loads(raw)
    need((lock['filename'],lock['bytes'],lock['sha256'],lock['officialURL'],lock['branch'],lock['arch'],lock['package'],lock['version'])==(NAME,SIZE,SHA,URL,'3.24','x86_64','sqlite-libs','3.54.1-r2'),'exact-tracked-runtime-lock')
    ordinary(DEST,True);out=DEST/NAME
    try:out.lstat()
    except FileNotFoundError:pass
    else:checked(out);print('Exact API runtime public APK already present; no download.');return
    if a.from_local is not None:payload=checked(a.from_local.absolute())
    elif a.official_fetch_if_absent:payload=fresh_official()
    else:raise ValueError('Exact local API runtime APK required; explicit official fetch only in a fresh context.')
    # Never overwrite or fetch if a preexisting file mismatches.
    ordinary(DEST,True)
    with out.open('xb') as f:f.write(payload);f.flush();os.fsync(f.fileno())
    checked(out)
    print('Exact API runtime public APK verified.')
if __name__=='__main__':main()
