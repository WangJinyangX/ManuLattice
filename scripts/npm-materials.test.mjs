import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve, sep } from 'node:path'
import { execFileSync } from 'node:child_process'
import { plan, materials, prepare } from '../web/npm-materials.mjs'

const raw=readFileSync(new URL('../web/package-lock.json',import.meta.url))
test('current official source lock selects the exact 57 linux glibc archives',()=>{
  const p=plan(raw)
  assert.equal(p.selected.length,57);assert.equal(p.declaredPaths,84);assert.equal(p.excludedPaths.length,27)
  assert(p.selected.some(x=>x.name==='@rolldown/binding-linux-x64-gnu'))
  assert(!p.selected.some(x=>x.name==='@rolldown/binding-linux-x64-musl'))
  const changed=JSON.parse(raw);changed.packages['node_modules/vue'].resolved='https://registry.npmjs.org/wrong'
  assert.throws(()=>plan(JSON.stringify(changed)),/official/)
  changed.packages['node_modules/vue'].resolved=JSON.parse(raw).packages['node_modules/vue'].resolved
  changed.packages['node_modules/vue'].integrity='sha512-invalid'
  assert.throws(()=>plan(JSON.stringify(changed)),/SRI/)
})

test('exact ordinary public archive identity and independent package manifest, reject substitutions',async()=>{
  const dir=mkdtempSync(join(tmpdir(),'manulattice-npm-test-'))
  try {
    const input=join(dir,'input'),destination=join(dir,'destination'),source=join(dir,'source')
    mkdirSync(input);mkdirSync(destination);mkdirSync(join(source,'versioned sample'),{recursive:true})
    const meta=JSON.stringify({name:'ordinary-sample',version:'1.2.3'})
    writeFileSync(join(source,'versioned sample','package.json'),meta)
    execFileSync('tar',['-czf',join(dir,'public-sample.tgz'),'-C',source,'versioned sample'])
    const bytes=readFileSync(join(dir,'public-sample.tgz')),digest=createHash('sha512').update(bytes).digest()
    const file=digest.toString('hex')+'.tgz'
    const p=plan(JSON.stringify({lockfileVersion:3,packages:{'':{},'node_modules/ordinary-sample':{
      version:'1.2.3',resolved:'https://registry.npmjs.org/ordinary-sample/-/ordinary-sample-1.2.3.tgz',integrity:'sha512-'+digest.toString('base64')}}}))
    writeFileSync(join(destination,'.gitignore'),'*\n!.gitignore\n')
    writeFileSync(join(input,file),bytes)
    const rows=await prepare(p,destination,input)
    assert.equal(rows[0].manifestSha256,createHash('sha256').update(meta).digest('hex'))
    assert.equal(rows[0].bytes,bytes.length);assert.deepEqual(rows,materials(destination,p,{requireMarker:true}))
    writeFileSync(join(destination,'unrelated.txt'),'unrelated')
    assert.throws(()=>materials(destination,p),/Unexpected/)
    rmSync(join(destination,'unrelated.txt'))
    const wrong=structuredClone(p);wrong.selected[0].version='0.0.0'
    assert.throws(()=>materials(destination,wrong),/version/)
    writeFileSync(join(destination,file),Buffer.from('wrong'))
    assert.throws(()=>materials(destination,p),/SHA512/)
    rmSync(join(destination,file))
    assert.throws(()=>materials(destination,p),/Missing/)
  }finally{
    assert(resolve(dir).startsWith(resolve(tmpdir())+sep))
    rmSync(dir,{recursive:true,force:true})
  }
})
