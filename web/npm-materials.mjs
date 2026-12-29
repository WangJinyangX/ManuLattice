// Verified transport only: the standard npm CLI still owns installation, scripts and SBOMs.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { copyFileSync, constants, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { execFileSync } from 'node:child_process'
import { setTimeout as sleep } from 'node:timers/promises'

const web = dirname(fileURLToPath(import.meta.url))
const hostMaterials = join(web, '.npm-materials')
const hostCache = join(web, '..', '.local', 'npm-transport-host-cache')
const marker = '*\n!.gitignore\n'
const hash = (b, algorithm='sha256') => createHash(algorithm).update(b).digest('hex')
export function plan(raw) {
  const lock=JSON.parse(raw), rows=lock.packages, selected=[], excluded=new Set(), archives=new Set()
  assert.equal(lock.lockfileVersion,3); assert(rows && Object.hasOwn(rows,''))
  function match(values,actual) {
    if (values===undefined) return true
    assert(Array.isArray(values) && values.length && values.every(x=>typeof x==='string' && /^!?[a-z0-9_-]+$/.test(x)))
    const included=values.filter(x=>!x.startsWith('!'))
    return !values.includes('!'+actual) && (!included.length || included.includes(actual))
  }
  const names=Object.keys(rows).filter(Boolean).sort((a,b)=>a.split('/node_modules/').length-b.split('/node_modules/').length||a.localeCompare(b))
  for (const path of names) {
    assert(path.startsWith('node_modules/'))
    const parts=path.slice(13).split('/node_modules/')
    assert(parts.every(n=>/^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/.test(n)))
    const name=parts.at(-1), parent=parts.length>1?'node_modules/'+parts.slice(0,-1).join('/node_modules/'):null
    const row=rows[path]; assert(!row.link && (!row.name||row.name===name) && /^[A-Za-z0-9.+-]+$/.test(row.version))
    assert(!parent||rows[parent], 'Missing locked parent')
    assert(typeof row.integrity==='string'&&row.integrity.startsWith('sha512-'))
    const b=Buffer.from(row.integrity.slice(7),'base64');assert(b.length===64&&b.toString('base64')===row.integrity.slice(7),'Invalid lock SRI')
    const official=`https://registry.npmjs.org/${name}/-/${name.split('/').at(-1)}-${row.version}.tgz`
    assert.equal(row.resolved,official,'Only the exact official registry archive is supported')
    if ((parent&&excluded.has(parent)) || !match(row.os,'linux') || !match(row.cpu,'x64') || !match(row.libc,'glibc')) {
      assert((parent&&excluded.has(parent)) || row.optional===true,'Required locked package inapplicable to target')
      excluded.add(path);continue
    }
    const archive=b.toString('hex')+'.tgz';assert(!archives.has(archive),'Review duplicate archive identities in the physical lock');archives.add(archive)
    selected.push({path,name,version:row.version,resolved:official,integrity:row.integrity,archive})
  }
  assert(selected.length>0&&selected.length+excluded.size===names.length,'Incomplete physical plan')
  return {lockSha256:hash(raw),declaredPaths:names.length,platform:'linux/amd64/glibc',selected,excludedPaths:[...excluded].sort()}
}

function archiveIdentity(dir,item) {
  const file=join(dir,item.archive);assert(lstatSync(file).isFile(),'Expected regular exact public archive')
  const raw=readFileSync(file), digest=hash(raw,'sha512');assert.equal(digest+'.tgz',item.archive,'Archive SHA512 does not match locked SRI')
  // Read only the unique root package manifest with the standard tar utility.
  // Most registry archives use `package/`; @types/node uses a versioned root.
  const members=execFileSync('tar',['-tzf',item.archive],{cwd:dir,encoding:'utf8',maxBuffer:16*1024*1024}).split(/\r?\n/)
  const manifests=members.filter(n=>/^[^/\\]+\/package\.json$/.test(n)&&!n.startsWith('.')&&!n.startsWith('-'))
  assert.equal(manifests.length,1,'Expected one root package archive manifest')
  const rawManifest=execFileSync('tar',['-xOzf',item.archive,manifests[0]],{cwd:dir,maxBuffer:1024*1024})
  const meta=JSON.parse(rawManifest);assert.equal(meta.name,item.name,'Archive package name differs');assert.equal(meta.version,item.version,'Archive package version differs')
  return {...item,bytes:raw.length,sha512:digest,manifestSha256:hash(rawManifest)}
}
export function materials(dir,expected,{allowEmpty=false,requireMarker=false}={}) {
  const entries=readdirSync(dir,{withFileTypes:true}), seen=new Set()
  if(requireMarker) assert(entries.some(e=>e.name==='.gitignore'&&e.isFile()),'Missing controlled public-material marker')
  for (const e of entries) {
    assert(e.isFile(),'Material context may contain only regular exact public archives')
    if(e.name==='.gitignore') {assert.equal(readFileSync(join(dir,e.name),'utf8').replace(/\r\n/g,'\n'),marker);continue}
    assert(/^[0-9a-f]{128}\.tgz$/.test(e.name),'Unexpected file in material context');seen.add(e.name)
  }
  if(!seen.size&&allowEmpty)return null
  assert.equal(seen.size,expected.selected.length,'Missing or extra material archives')
  return expected.selected.map(x=>{assert(seen.has(x.archive),'Missing exact archive '+x.path);return archiveIdentity(dir,x)})
}
async function acquire(dir,expected) {
  for(const item of expected.selected) {
    for(let attempt=1;;attempt++) {
      let res,raw
      try {
        res=await fetch(item.resolved,{redirect:'error',signal:AbortSignal.timeout(120000),headers:{'accept-encoding':'identity'}})
        assert.equal(res.status,200,'Official registry HTTP failure; not ignored')
        raw=Buffer.from(await res.arrayBuffer())
      } catch(e) {
        const code=e.cause?.code;const retry=e.name==='TimeoutError'||['ECONNRESET','ETIMEDOUT','UND_ERR_SOCKET','EPIPE','UND_ERR_CONNECT_TIMEOUT','UND_ERR_BODY_TIMEOUT'].includes(code)
        if(!retry||attempt>=3)throw e
        console.error('Same official archive temporary transport failure',item.name,attempt,code||e.name); await sleep(attempt*1000);continue
      }
      const length=res.headers.get('content-length');if (length!==null)assert.equal(raw.length,Number(length),'Incomplete official archive response')
      assert.equal(hash(raw,'sha512')+'.tgz',item.archive,'Incorrect official archive SHA512')
      writeFileSync(join(dir,item.archive),raw,{flag:'wx'});break
    }
  }
  return materials(dir,expected)
}
function temporary() { return mkdtempSync(join(tmpdir(),'manulattice-npm-raw-')) }
function removeTemporary(dir) {
  const root=resolve(tmpdir()), full=resolve(dir)
  assert(full.startsWith(root+sep)&&basename(full).startsWith('manulattice-npm-raw-'),'Refusing non-owned temporary cleanup')
  rmSync(full,{recursive:true,force:true})
}
export async function prepare(expected,dir=hostMaterials,from=null) {
  const complete=materials(dir,expected,{allowEmpty:true,requireMarker:true});if(complete)return complete
  const tmp=from?resolve(from):temporary()
  try {
    const rows=from?materials(tmp,expected):await acquire(tmp,expected)
    for(const row of rows)copyFileSync(join(tmp,row.archive),join(dir,row.archive),constants.COPYFILE_EXCL)
    return materials(dir,expected,{requireMarker:true})
  } finally { if(!from)removeTemporary(tmp) }
}
function seedCache(dir,rows,home) {
  assert.equal(process.versions.node,'24.24.0','Require pinned Node toolchain')
  assert(process.platform==='linux'&&process.arch==='x64'&&process.report.getReport().header.glibcVersionRuntime,'Require actual Debian-compatible Linux/amd64/glibc ABI')
  const version=execFileSync('npm',['--version'],{encoding:'utf8'}).trim();assert.equal(version,'11.21.3','Review changed npm CLI')
  // Content addressing retrieves the exact lock SRI even when the cache add
  // was supplied local verified tar paths rather than their original URLs.
  for(let i=0;i<rows.length;i+=8)execFileSync('npm',['cache','add','--offline','--no-audit','--no-fund',`--cache=${home}`,...rows.slice(i,i+8).map(r=>join(dir,r.archive))],{stdio:'inherit'})
  return version
}
async function seed(expected,dir,destination,cache) {
  let rows=materials(dir,expected,{allowEmpty:true,requireMarker:true}),tmp=null
  try {
    if(!rows){tmp=temporary();rows=await acquire(tmp,expected);dir=tmp}
    const version=seedCache(dir,rows,cache)
    const receipt={schema:1,scope:'verified public locked input transport; standard npm lifecycle installation remains separate',source:tmp?'official-direct-fallback':'verified-readonly-context',lockSha256:expected.lockSha256,platform:expected.platform,declaredPaths:expected.declaredPaths,node:process.versions.node,npm:version,rows}
    writeFileSync(destination,JSON.stringify(receipt,null,2)+'\n',{flag:'wx'})
    console.log('Verified official npm archive inputs',rows.length,'; standard offline cache seeded')
  } finally {if(tmp)removeTemporary(tmp)}
}
async function main() {
  const mode=process.argv[2],expected=plan(readFileSync(join(web,'package-lock.json')))
  if(mode==='prepare') {
    const arg=process.argv.slice(3);assert(!arg.length||(arg.length===2&&arg[0]==='--from'))
    const rows=await prepare(expected,hostMaterials,arg[1]||null)
    console.log('Verified public archive materials',rows.length,'lock',expected.lockSha256)
  } else if(mode==='seed') {
    assert.equal(process.argv.length,5);await seed(expected,process.argv[3],process.argv[4],'/root/.npm')
  } else if(mode==='seed-host') {
    assert.equal(process.argv.length,3);mkdirSync(hostCache,{recursive:true});await seed(expected,hostMaterials,join(hostCache,'material-evidence.json'),hostCache)
  } else throw new Error('Expected prepare, seed or seed-host')
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url))main().catch(e=>{console.error(e.message);process.exitCode=1})
