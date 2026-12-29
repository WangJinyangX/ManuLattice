import assert from 'node:assert/strict'
import test from 'node:test'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { releaseScratch } from '../../scripts/verification-resources.mjs'
import { journalAttempt, validateCoverage, validateReusableBaseline, localSessionReadiness, affectedGuidanceCases, validateSettledLiveJournal } from './agent-eval.mjs'

const expectedProfiles = ['facts-only', 'gpt-5.4-mini-2026-03-17', 'gpt-5.4-2026-03-05']
const run = { corpus: 'manulattice-agent-eval-v2', expectedProfiles }
const rows = []
for (const profile of expectedProfiles) {
  for (const [scenario, count] of [['QUALITY', 6], ['DELIVERY', 11]]) {
    for (let index = 1; index <= count; index++) {
      const caseId = scenario[0] + String(index).padStart(2, '0')
      for (let iteration = 1; iteration <= (profile === 'facts-only' ? 1 : 3); iteration++) {
        rows.push({ caseId, scenario, profile, iteration, reviewId: String(rows.length),
          result: { status: 'COMPLETED', model: profile } })
      }
    }
  }
}

test('distinguishes a complete comparison, a standalone baseline and interrupted runs', () => {
  assert.equal(validateCoverage(run, rows.toReversed()), true)
  assert.equal(validateCoverage({ ...run, expectedProfiles: ['facts-only'] }, rows.slice(0, 17)), true)
  assert.equal(validateCoverage(run, rows.slice(1)), false)
  assert.equal(validateCoverage(run, rows.slice(0, -1)), false)
})

test('v3 requires all prior cases plus the late material case; historical v2 reports remain unchanged', () => {
  const current = { ...run, corpus: 'manulattice-agent-eval-v3' }
  assert.equal(validateCoverage(current, rows), false)
  const extra = expectedProfiles.flatMap(profile => Array.from({length: profile === 'facts-only' ? 1 : 3}, (_, i) => ({
    caseId: 'D12', scenario: 'DELIVERY', profile, iteration: i + 1, reviewId: 'scope-' + profile + '-' + i,
    result: { status: 'COMPLETED', model: profile },
  })))
  assert.equal(validateCoverage(current, [...rows, ...extra]), true)
  assert.throws(() => validateCoverage(run, [...rows, ...extra]), /case/)
})

test('a repeated trial cannot replace a missing trial at the same total count', () => {
  assert.throws(() => validateCoverage(run, rows.with(-1, { ...rows.at(-2), reviewId: 'another' })), /case/)
  assert.throws(() => validateCoverage(run, rows.with(-1, { ...rows.at(-1), iteration: 4 })), /case/)
  assert.throws(() => validateCoverage(run, rows.with(-1, { ...rows.at(-1), scenario: 'QUALITY' })), /case/)
})

test('binds each review and model to its intended trial', () => {
  assert.throws(() => validateCoverage(run, rows.with(-1, { ...rows.at(-1), reviewId: '0' })), /review ID/)
  assert.throws(() => validateCoverage(run, rows.with(-1, { ...rows.at(-1), result: rows[17].result })), /model/)
  assert.throws(() => validateCoverage({ ...run, expectedProfiles: expectedProfiles.toReversed() }, rows), /profiles/)
})

test('reports no gain, incomplete reviews, failed calls and interrupted trials through the CLI', t => {
  const root = mkdtempSync(join(tmpdir(), 'manulattice-eval-'))
  t.after(() => releaseScratch(root))
  writeFileSync(join(root, 'run.json'), JSON.stringify(run))
  const labels = Object.fromEntries(rows.slice(17).map(row => [row.reviewId, 'NO_ADDED_VALUE']))
  const data = rows.map(row => ({ ...row, status: 200, failures: [], requestElapsedMs: 12,
    result: { ...row.result, facts: [], sources: [], questions: [], suggestions: [] } }))
  function report(input, reviews, expected) {
    writeFileSync(join(root, 'results.jsonl'), input.map(row => JSON.stringify(row)).join('\n'))
    const file = join(root, 'reviews.json')
    writeFileSync(file, JSON.stringify(reviews))
    const child = spawnSync(process.execPath, [fileURLToPath(new URL('agent-eval.mjs', import.meta.url)), root, file])
    assert.equal(child.status, expected, child.stderr.toString())
    return readFileSync(join(root, 'report.md'), 'utf8')
  }
  assert.match(report(data, labels, 0), /保留基线/)
  assert.match(report(data, {}, 1), /选型待定/)
  assert.match(report(data.slice(0, -1), {}, 1), /评测记录不完整/)
  assert.match(report(data.with(-1, { ...data.at(-1), status: 503 }), labels, 1), /HTTP 503/)
  const timeout = { ...data.at(-1), result: { status: 'TIMEOUT' } }
  assert.match(report(data.with(-1, timeout), labels, 1), /50\/51/)
})

test('settled attempts and uncertain or rejected writes stay distinguishable without replay', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'manulattice-eval-journal-'))
  const journal = join(directory, 'attempts.jsonl')
  try {
    const identity = { caseId: 'D12', scenario: 'DELIVERY', profile: 'm', iteration: 1 }
    let invoked = 0
    await assert.rejects(journalAttempt(journal, identity, async observe => {
      invoked++; observe(200, {investigationId: 'synth', usageState: 'MEASURED', usage: {inputTokens: 19}})
      assert.fail('private transport detail must not enter journal')
    }))
    await assert.rejects(journalAttempt(journal, {...identity, iteration: 2}, async () => {
      invoked++; throw new Error('private transport detail must not enter journal')
    }))
    await journalAttempt(journal, {...identity, iteration: 3}, async observe => {
      invoked++; observe(503, {usageState: 'UNKNOWN'}); return {reviewId:'r', failures:['not settled']}
    })
    assert.equal(invoked, 3)
    const bytes = readFileSync(journal, 'utf8')
    assert.equal(bytes.includes('private transport detail'), false)
    const rows = bytes.trim().split('\n').map(line => JSON.parse(line))
    assert.deepEqual(rows.map(row => row.event), [
      'STARTED','APPLICATION_REPLIED','INTERRUPTED','STARTED','INTERRUPTED','STARTED','APPLICATION_REPLIED','OBSERVED',
    ])
    assert.equal(new Set(rows.map(row => row.attemptId)).size,3)
    assert.equal(rows[1].usage.inputTokens,19)
    assert.equal(rows[2].category,'CONTRACT')
    assert.equal(rows[6].usageState,'UNKNOWN')
    assert.equal(rows[7].assertionsPassed,false)
  } finally { releaseScratch(directory) }
})


test('bounded local GET readiness only retries known connection reset and never retries response/auth or unknown', async () => {
  const reset = code => Object.assign(new Error('transport'), { cause: { code } })
  const pauses = []; let attempts = 0
  const response = await localSessionReadiness('http://127.0.0.1:4567',async () => {
    attempts++; if(attempts < 3) throw reset('ECONNRESET'); return { status:200 }
  }, async ms=>pauses.push(ms))
  assert.equal(response.status,200); assert.equal(attempts,3); assert.deepEqual(pauses,[250,500])
  attempts=0; const auth=await localSessionReadiness('http://127.0.0.1:4567',async()=>{attempts++;return {status:401}},async()=>assert.fail())
  assert.equal(auth.status,401);assert.equal(attempts,1)
  await assert.rejects(localSessionReadiness('https://example.invalid',async()=>assert.fail()),/loopback/)
  attempts=0;await assert.rejects(localSessionReadiness('http://127.0.0.1:4567',async()=>{attempts++;throw reset('ENOTFOUND')},async()=>assert.fail()))
  assert.equal(attempts,1)
  attempts=0;await assert.rejects(localSessionReadiness('http://127.0.0.1:4567',async()=>{attempts++;throw reset('ECONNREFUSED')},async()=>{}))
  assert.equal(attempts,4)
})

test('reuse only exact complete synthetic journal, reject previous live attempt or changed scope', () => {
  const empty='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
  const prior={corpus:'manulattice-agent-eval-v3',expectedProfiles,sourceDiffSha256:empty,fixtureSha256:'a'.repeat(64),images:{api:'a',web:'b',agent:'c'}}
  const current=structuredClone(prior)
  const usage={inputTokens:200,outputTokens:55,cachedInputTokens:null,estimate:{amount:0.00062,kind:'UNCACHED_UPPER_BOUND',tariff:{currency:'USD'}}}
  const baseline=[...rows.filter(row=>row.profile==='facts-only'),{profile:'facts-only',caseId:'D12',scenario:'DELIVERY',iteration:1}].map((row,index)=>({
    ...row,reviewId:'review-'+index,status:200,failures:[],snapshot:'a'.repeat(64),
    result:{status:'COMPLETED',model:'synthetic-model',usageState:'MEASURED',usage,investigationId:'original-'+index}
  }))
  const events=baseline.flatMap((row,index)=>{
    const identity={attemptId:'attempt-'+index,caseId:row.caseId,scenario:row.scenario,profile:'facts-only',iteration:1}
    return [{...identity,event:'STARTED'},{...identity,event:'APPLICATION_REPLIED',status:200,applicationStatus:'COMPLETED',
      investigationId:row.result.investigationId,model:'synthetic-model',usageState:'MEASURED',usage},
    {...identity,event:'OBSERVED',reviewId:row.reviewId,assertionsPassed:true}]
  })
  assert.deepEqual(validateReusableBaseline(prior,current,baseline,events),baseline)
  assert.throws(()=>validateReusableBaseline(prior,current,baseline,[...events,{profile:'gpt-5.4-mini-2026-03-17',event:'STARTED'}]),/Previous model attempt/)
  assert.throws(()=>validateReusableBaseline(prior,{...current,images:{...current.images,api:'different'}},baseline,events),/images/)
  assert.throws(()=>validateReusableBaseline(prior,{...current,fixtureSha256:'other'},baseline,events),/fixture/)
  assert.throws(()=>validateReusableBaseline(prior,current,baseline.slice(1),events))
  assert.throws(()=>validateReusableBaseline(prior,current,baseline,events.with(1,{...events[1],usage:{...usage,inputTokens:199}})))
  assert.throws(()=>validateReusableBaseline(prior,current,baseline,events.with(2,{...events[2],assertionsPassed:false})))
})


test('targeted comparison only accepts every repeat of all guidance-affected facts and never counts as full evaluation',()=>{
  const ids=['D01','D04','D07','D08','D09','Q01','Q03','Q06']
  const completeBaseline=[...rows.filter(row=>row.profile==='facts-only'),{profile:'facts-only',caseId:'D12',scenario:'DELIVERY',iteration:1,reviewId:'baseline-D12'}]
    .map(row=>({...row,result:{...row.result,truncated:false,facts:ids.includes(row.caseId)?
      (row.scenario==='QUALITY'?[{id:'shipment-a',text:'发货有据'}]:[{id:'delivery-state',text:'全部 0 个开放非返工执行批，工序明细取 0/0 个开放批'}]):[]}}))
  const live=rows.filter(row=>row.profile!=='facts-only'&&ids.includes(row.caseId))
  assert.equal(live.length,48)
  const scoped={corpus:'manulattice-agent-eval-v3',expectedProfiles,baselineReuse:{previousProject:'prior'},targetedRegression:{caseIds:ids}}
  assert.deepEqual(affectedGuidanceCases(completeBaseline),ids)
  assert.equal(validateCoverage(scoped,[...completeBaseline,...live]),true)
  assert.equal(validateCoverage({...scoped,targetedRegression:undefined},[...completeBaseline,...live]),false)
  assert.equal(validateCoverage(scoped,[...completeBaseline,...live.slice(0,-1)]),false)
  assert.throws(()=>validateCoverage({...scoped,targetedRegression:{caseIds:ids.slice(1)}},[...completeBaseline,...live]),/scope/)
})

test('prior live journal rejects unresolved, rejected, duplicated or wrong model results',()=>{
  const actual=rows.filter(row=>row.profile!=='facts-only').slice(0,2).map((row,n)=>({
    ...row,status:200,failures:[],result:{status:'COMPLETED',model:row.profile,investigationId:'id-'+n,usageState:'MEASURED',usage:{inputTokens:20}}}))
  const events=actual.flatMap((row,n)=>{
    const key={attemptId:'a-'+n,profile:row.profile,caseId:row.caseId,scenario:row.scenario,iteration:row.iteration}
    return [{...key,event:'STARTED'},{...key,event:'APPLICATION_REPLIED',model:row.profile,status:200,applicationStatus:'COMPLETED',
      investigationId:row.result.investigationId,usageState:'MEASURED',usage:row.result.usage},{...key,event:'OBSERVED',reviewId:row.reviewId,assertionsPassed:true}]
  })
  assert.doesNotThrow(()=>validateSettledLiveJournal(actual,events))
  assert.throws(()=>validateSettledLiveJournal(actual,events.slice(0,-1)))
  assert.throws(()=>validateSettledLiveJournal(actual,events.with(1,{...events[1],model:'wrong'})))
  assert.throws(()=>validateSettledLiveJournal(actual,events.with(1,{...events[1],usageState:'UNKNOWN'})))
  const duplicate=actual.with(1,{...actual[1],result:{...actual[1].result,investigationId:actual[0].result.investigationId}})
  assert.throws(()=>validateSettledLiveJournal(duplicate,events.with(4,{...events[4],investigationId:duplicate[1].result.investigationId})),/duplicate/)
  const missing=actual.with(0,{...actual[0],result:{...actual[0].result,investigationId:''}})
  assert.throws(()=>validateSettledLiveJournal(missing,events.with(1,{...events[1],investigationId:''})),/Missing/)

})
