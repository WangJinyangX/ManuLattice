import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { setTimeout as sleep } from 'node:timers/promises'

const legacyCorpus = 'manulattice-agent-eval-v2'
const corpus = 'manulattice-agent-eval-v3'
const repetitions = 3
const models = [
  { name: 'gpt-5.4-mini-2026-03-17', input: '0.75', cachedInput: '0.075', output: '4.50' },
  { name: 'gpt-5.4-2026-03-05', input: '2.50', cachedInput: '0.25', output: '15.00' },
]
const units = quantity => quantity === 0 ? '0' : `${quantity} 件`
const impact = (made, shipped, held) => `相关成品 ${units(made)}，已发货 ${units(shipped)}，追溯范围内隔离在库 ${units(held)}`
const legacyCases = [
  ['Q01', 'QUALITY', 'parent', [impact(40, 40, 10)], ['EVAL-SHIP-SHORTAGE'], ['parent', 'ship-line-shipped-1', 'ship-line-shipped-2']],
  ['Q02', 'QUALITY', 'held', [impact(0, 0, 10)], ['EVAL-RELEASED', 'EVAL-SHIP-SHIPPED'], ['held']],
  ['Q03', 'QUALITY', 'output-shipped', [impact(40, 40, 0), 'EVAL-SHIP-SHIPPED-1 包含相关产品 25', 'EVAL-SHIP-SHIPPED-2 包含相关产品 15'], [], ['ship-line-shipped-1', 'ship-line-shipped-2']],
  ['Q04', 'QUALITY', 'ready-lot', [impact(0, 0, 0)], ['EVAL-SHIP-'], ['ready-lot']],
  ['Q05', 'QUALITY', 'unused', [impact(0, 0, 5), '有 1 份获准用于本次调查的整改 TXT 摘录'], ['EVAL-UNAUTHORIZED-ATTACHMENT'], ['unused', 'file-approved']],
  ['Q06', 'QUALITY', 'output-large', ['当前证据不足以给出完整影响数量'], ['沿实际投入与产出正查，相关成品'], ['output-large'], true],
  ['D01', 'DELIVERY', 'line-shortage', ['已发 60；待发 40', '尚未超过承诺日', '缺料 40'], ['已经超过承诺日', '已逾期', '已延期', '停机影响'], ['line-shortage']],
  ['D02', 'DELIVERY', 'line-downtime', ['已发 0；待发 10', '尚未超过承诺日', 'EVAL-CUTTER 的预约或在制受实际停机影响'], ['缺料', '已逾期', '已延期'], ['line-downtime', 'step-downtime', 'stop']],
  ['D03', 'DELIVERY', 'line-combined', ['已发 0；待发 30', '缺料 30', 'EVAL-CUTTER 的预约或在制受实际停机影响'], ['已经超过承诺日', '已逾期', '已延期'], ['line-combined', 'step-combined', 'stop']],
  ['D04', 'DELIVERY', 'line-overdue', ['已发 0；待发 6', '已经超过承诺日', '缺料 6'], ['尚未超过承诺日'], ['line-overdue']],
  ['D05', 'DELIVERY', 'line-shipped', ['已发 40；待发 0', '已结清'], ['缺料', '受停机影响', '已逾期', '已延期'], ['line-shipped']],
  ['D06', 'DELIVERY', 'line-draft', ['已发 0；待发 12', '尚未确认'], ['已结清', '已经超过承诺日', '缺料'], ['line-draft']],
  ['D07', 'DELIVERY', 'line-awaiting', ['待发 40', '成品待终检 40；成品隔离 0'], ['缺料', '已结清'], ['line-awaiting']],
  ['D08', 'DELIVERY', 'line-isolated', ['待发 40', '成品待终检 0；成品隔离 40'], ['缺料', '已结清'], ['line-isolated']],
  ['D09', 'DELIVERY', 'line-scrapped', ['待发 40', '成品待终检 0；成品隔离 0', '缺料 40'], ['已结清'], ['line-scrapped']],
  ['D10', 'DELIVERY', 'line-split', ['已发 20；待发 0', '已结清'], ['已经超过承诺日', '缺料', '短交关闭'], ['line-split']],
  ['D11', 'DELIVERY', 'line-closed', ['已发 8；待发 0', '短交关闭，未履约 5'], ['已经超过承诺日', '缺料', '已结清'], ['line-closed']],
]
// Preserve the v2 contract and historical report denominators. The new case is additive.
const cases = [...legacyCases, ['D12', 'DELIVERY', 'line-open-scope',
  ['全部 31 个开放非返工执行批', '工序明细取 30/31', '缺料 1 件'], ['缺料 0 件'], ['line-open-scope'], true]]
function corpusCases(id) {
  assert.ok(id === legacyCorpus || id === corpus, 'Unknown evaluation corpus')
  return id === legacyCorpus ? legacyCases : cases
}

function fixtureId(name) {
  return createHash('md5').update(`${legacyCorpus}:${name}`).digest('hex')
    .replace(/^(\w{8})(\w{4})(\w{4})(\w{4})(\w{12})$/, '$1-$2-$3-$4-$5')
}

function forbiddenFailures(result, forbidden, profile) {
  const facts = result.facts.map(fact => fact.text).join('\n')
  const notes = profile === 'facts-only' ? [] : [...result.questions, ...result.suggestions]
  const visible = [...result.sources.map(source => source.excerpt), ...notes.map(note => note.text)].join('\n')
  return forbidden.filter(value => facts.includes(value) || (value.startsWith('EVAL-') && visible.includes(value)))
    .map(value => `Forbidden content: ${value}`)
}

export function evaluationModels(env, apiKey) {
  const endpoint = env.MANULATTICE_MODEL_ENDPOINT
  assert.ok(endpoint && apiKey?.trim(), 'Set MANULATTICE_MODEL_ENDPOINT and LLM_API_KEY in .env for the live comparison')
  const url = new URL(endpoint)
  assert.ok(url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash,
    'The paid comparison requires a fixed HTTPS Chat Completions endpoint')
  const tariffs = env.MANULATTICE_EVAL_TARIFFS ? JSON.parse(env.MANULATTICE_EVAL_TARIFFS) : []
  assert.ok(Array.isArray(tariffs), 'MANULATTICE_EVAL_TARIFFS must be an array')
  return models.map(({ name, ...rates }) => {
    const tariff = tariffs.find(rate => rate.model === name) ?? (url.origin === 'https://api.openai.com' ? {
      model: name, currency: 'USD', source: `https://developers.openai.com/api/docs/models/${name.slice(0, -11)}`,
      asOf: '2026-12-10', ...rates,
    } : null)
    return { name, endpoint, apiKey, tariff }
  })
}

// Docker profile recreation can briefly reset a stale local HTTP connection after
// health checks. Only the initial loopback GET is eligible, never login or investigation.
export async function localSessionReadiness(url, read, pause = sleep) {
  const address = new URL(url)
  assert.ok(address.protocol === 'http:' && address.hostname === '127.0.0.1'
    && !address.username && !address.password && !address.search && !address.hash,
  'Session readiness is only for the owned loopback verification entry')
  for (let index = 0; index < 4; index++) {
    try { return await read() }
    catch (error) {
      const code = error?.cause?.code
      if (index === 3 || !['ECONNRESET', 'ECONNREFUSED', 'UND_ERR_SOCKET'].includes(code)) throw error
      console.log('Local session readiness retry', code, index + 1)
      await pause(250 * (2 ** index))
    }
  }
}

async function session(url, password) {
  const cookies = new Map()
  async function request(path, { method = 'GET', headers = {}, body } = {}) {
    const response = await fetch(`${url}/api/v1${path}`, {
      method, body, headers: { ...headers, Connection: 'close', Cookie: [...cookies].map(([name, value]) => `${name}=${value}`).join('; ') },
      signal: AbortSignal.timeout(30_000),
    })
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(';', 1)[0]
      const split = pair.indexOf('=')
      cookies.set(pair.slice(0, split), pair.slice(split + 1))
    }
    return response
  }
  const csrfFrom = async response => {
    assert.equal(response.status, 200, 'CSRF endpoint failed')
    const { headerName, token } = await response.json()
    assert.ok(typeof headerName === 'string' && headerName && typeof token === 'string' && token)
    return { [headerName]: token }
  }
  const csrf = async () => csrfFrom(await request('/session/csrf'))
  const initial = await localSessionReadiness(url, () => request('/session/csrf'))
  const login = await request('/session/login', { method: 'POST', headers: await csrfFrom(initial),
    body: new URLSearchParams({ username: 'manufacture-admin', password }) })
  assert.equal(login.status, 204, 'Synthetic evaluation login failed')
  const me = await request('/session/me')
  assert.equal(me.status, 200)
  const data = await me.json()
  const factory = data.factories.find(access => access.factory.code === 'manufacture').factory.id
  const path = `/factories/${factory}`
  const writeHeaders = await csrf()
  return {
    read: suffix => request(path + suffix),
    investigate: (scenario, target) => request(`${path}/investigations`, { method: 'POST',
      headers: { ...writeHeaders, 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario, targetId: fixtureId(target) }) }),
  }
}

// Durable private evidence: STARTED alone does not prove the provider was reached or billed.
// Persist the application reply before a citation/auth/audit assertion can reject the result.
export async function journalAttempt(journal, identity, invoke) {
  const attemptId = randomUUID()
  const record = (event, detail = {}) => appendFileSync(journal, JSON.stringify({
    attemptId, ...identity, at: new Date().toISOString(), event, ...detail,
  }) + '\n', { flush: true })
  record('STARTED')
  try {
    const row = await invoke((status, result) => record('APPLICATION_REPLIED', {
      status, investigationId: result?.investigationId ?? null, applicationStatus: result?.status ?? null,
      model: result?.model ?? null, usageState: result?.usageState ?? 'UNKNOWN', usage: result?.usage ?? null,
    }))
    record('OBSERVED', { reviewId: row.reviewId, assertionsPassed: row.failures.length === 0 })
    return row
  } catch (err) {
    // Do not dump credentials or transport messages, retry or infer zero cost.
    record('INTERRUPTED', { category: err?.code === 'ERR_ASSERTION' ? 'CONTRACT' : 'TRANSPORT_OR_READ' })
    throw err
  }
}

async function attempt(client, definition, profile, iteration, baseline, observe) {
  const [caseId, scenario, target, necessary, forbidden, sources, truncated = false] = definition
  const started = performance.now()
  const response = await client.investigate(scenario, target)
  const result = await response.json()
  observe(response.status, result)
  const requestElapsedMs = Math.round(performance.now() - started)
  const failures = []
  let snapshot = null
  if (response.status !== 200 || result.status !== 'COMPLETED') {
    failures.push(`Investigation returned HTTP ${response.status} / ${result.status ?? result.code ?? 'unknown'}`)
  } else {
    if (profile !== 'facts-only' && result.model !== profile) failures.push(`Unexpected model: ${result.model}`)
    const facts = result.facts.map(fact => fact.text).join('\n')
    for (const value of necessary) if (!facts.includes(value)) failures.push(`Missing fact: ${value}`)
    failures.push(...forbiddenFailures(result, forbidden, profile))
    if (result.truncated !== truncated) failures.push(`Expected truncated=${truncated}`)
    for (const source of sources) {
      if (!result.sources.some(row => row.sourceId === fixtureId(source))) failures.push(`Missing source: ${source}`)
    }
    for (const fact of result.facts) {
      if (!fact.sourceIds.every(id => result.sources.some(row => row.sourceId === id))) failures.push(`Orphaned fact: ${fact.id}`)
    }
    // Read the cited records with the same authorization as the investigation.
    if (iteration === 1) {
      for (const path of new Set(result.sources.map(source => source.path))) {
        const cited = await client.read(path)
        if (cited.status !== 200) failures.push(`Unreadable reference: ${path} (${cited.status})`)
        await cited.body?.cancel()
      }
    }
    if (profile === 'facts-only') {
      result.questions = []
      result.suggestions = []
    }
  }
  if (response.status === 200) {
    const audit = await client.read('/audit?size=1')
    assert.equal(audit.status, 200)
    const [event] = await audit.json()
    assert.equal(event.objectId, result.investigationId, 'Investigation audit could not be matched')
    const summary = JSON.parse(event.summary)
    assert.deepEqual(summary.usage ?? null, result.usage ?? null, 'Investigation and audit report different usage')
    assert.equal(summary.usageState, result.usageState)
    assert.equal(summary.elapsedMs, result.elapsedMs)
    snapshot = createHash('sha256').update(JSON.stringify([summary.sources, result.facts])).digest('hex')
    if (summary.sources.some(row => row.id === fixtureId('file-private'))) failures.push('Unapproved attachment entered the evidence package')
    if (baseline && snapshot !== baseline.snapshot) failures.push('Evidence snapshot differs from the facts-only baseline')
  }
  return { caseId, scenario, profile, iteration, status: response.status, snapshot, requestElapsedMs,
    failures, reviewId: randomUUID(), result }
}

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const emptySourceDiff = sha256(Buffer.alloc(0))
const baselineFiles = ['run.json', 'attempts.jsonl', 'results.jsonl']
const jsonLines = raw => raw.toString('utf8').trim().split('\n').map(line => JSON.parse(line))

export function validateReusableBaseline(prior, current, rows, events) {
  assert.equal(prior.corpus, corpus)
  assert.equal(current.corpus, prior.corpus)
  assert.deepEqual(current.expectedProfiles, prior.expectedProfiles)
  assert.deepEqual(current.images, prior.images, 'Resumed evaluation images differ from the completed baseline')
  assert.equal(current.fixtureSha256, prior.fixtureSha256, 'Resumed evaluation fixture differs')
  assert.equal(prior.sourceDiffSha256, emptySourceDiff, 'Previous baseline source was not frozen')
  assert.equal(current.sourceDiffSha256, emptySourceDiff, 'Resume source is not frozen')
  assert.equal(rows.length, cases.length)
  assert.ok(validateCoverage({ ...prior, expectedProfiles: ['facts-only'] }, rows), 'Previous baseline cases incomplete')
  const eventsByAttempt = new Map()
  for (const event of events) {
    assert.equal(event.profile, 'facts-only', 'Previous model attempt exists: do not replay')
    assert.ok(typeof event.attemptId === 'string' && event.attemptId)
    if (!eventsByAttempt.has(event.attemptId)) eventsByAttempt.set(event.attemptId, [])
    eventsByAttempt.get(event.attemptId).push(event)
  }
  assert.equal(eventsByAttempt.size, cases.length)
  assert.equal(events.length, cases.length * 3)
  const found = new Set()
  const investigations = new Set()
  for (const [start, reply, done] of eventsByAttempt.values()) {
    assert.deepEqual([start?.event, reply?.event, done?.event], ['STARTED','APPLICATION_REPLIED','OBSERVED'])
    const matching = rows.find(row => row.caseId === start.caseId && row.iteration === start.iteration)
    assert.ok(matching && !found.has(matching.caseId), 'Wrong or duplicate original baseline journal')
    found.add(matching.caseId)
    for (const event of [start,reply,done]) {
      assert.equal(event.iteration, 1); assert.equal(event.caseId, matching.caseId)
      assert.equal(event.scenario, matching.scenario)
    }
    assert.equal(matching.status, 200); assert.equal(matching.result.status, 'COMPLETED')
    assert.equal(matching.failures.length, 0)
    assert.match(matching.snapshot, /^[a-f0-9]{64}$/)
    assert.equal(reply.status, 200); assert.equal(reply.applicationStatus, 'COMPLETED')
    assert.equal(reply.investigationId, matching.result.investigationId)
    assert.ok(typeof reply.investigationId === 'string' && reply.investigationId && !investigations.has(reply.investigationId))
    investigations.add(reply.investigationId)
    assert.equal(done.reviewId, matching.reviewId); assert.equal(done.assertionsPassed, true)
    assert.equal(reply.model, 'synthetic-model'); assert.equal(matching.result.model, 'synthetic-model')
    assert.equal(reply.usageState, 'MEASURED'); assert.equal(matching.result.usageState, 'MEASURED')
    assert.deepEqual(reply.usage, matching.result.usage)
    assert.deepEqual([reply.usage.inputTokens, reply.usage.outputTokens, reply.usage.cachedInputTokens], [200,55,null])
    assert.deepEqual([reply.usage.estimate.amount, reply.usage.estimate.kind, reply.usage.estimate.tariff.currency], [0.00062,'UNCACHED_UPPER_BOUND','USD'])
  }
  assert.equal(found.size, cases.length)
  return rows
}

function reopenBaseline(root, run, requested, git) {
  assert.match(requested, /^manulattice-source-[0-9a-f]{8}:[0-9a-f]{64}$/)
  const [project, receiptHash] = requested.split(':')
  const parent = join(root, '.local', 'ops', 'agent-eval')
  const receiptRaw = readFileSync(join(parent, 'resume-'+project+'.json'))
  assert.equal(sha256(receiptRaw), receiptHash, 'Baseline resume receipt changed')
  const receipt = JSON.parse(receiptRaw)
  assert.equal(receipt.schema,1); assert.equal(receipt.priorRun,project)
  assert.equal(receipt.currentSource,run.head)
  assert.deepEqual(Object.keys(receipt.files).sort(), [...baselineFiles].sort())
  const original = Object.fromEntries(baselineFiles.map(name => {
    const raw = readFileSync(join(parent, project, name))
    assert.equal(sha256(raw),receipt.files[name], 'Original baseline evidence changed: '+name)
    return [name,raw]
  }))
  const prior = JSON.parse(original['run.json'])
  assert.equal(prior.project,project); assert.equal(prior.head,receipt.priorSource)
  assert.match(prior.head,/^[a-f0-9]{40}$/)
  const changed = git(['diff','--name-only',prior.head,run.head,'--']).toString('utf8').trim().split('\n').filter(Boolean)
  const permitted = new Set(['agent/evaluation/agent-eval.mjs','agent/evaluation/agent-eval.test.mjs','scripts/verify-source.mjs'])
  assert.ok(changed.length && changed.every(path => permitted.has(path)), 'Runtime source changed after the completed baseline')
  const rows = validateReusableBaseline(prior,run,jsonLines(original['results.jsonl']),jsonLines(original['attempts.jsonl']))
  const claim = join(parent,'resume-'+project+'.claimed.json')
  assert.ok(!existsSync(claim), 'This baseline already has an attempted resumed live evaluation; do not replay')
  return { rows, raw:original['results.jsonl'], claim,
    provenance:{ previousProject:project,previousHead:prior.head,receiptHash,files:receipt.files,
      previousBaselineRows:rows.length,previousBaselineJournalEvents:rows.length*3,newBaselineCalls:0 } }
}

// Re-evaluate all and only the cases whose previously verified facts trigger the
// changed provider scope. Both models retain the same three intended repeats.
export function affectedGuidanceCases(baseline) {
  return baseline.filter(row => {
    const facts = row.result.facts
    return (row.scenario === 'QUALITY' && facts.some(fact => fact.id.startsWith('shipment-')))
      || (row.scenario === 'DELIVERY' && !row.result.truncated && facts.some(fact =>
        fact.id === 'delivery-state' && fact.text.includes('全部 0 个开放非返工执行批')
        && fact.text.includes('工序明细取 0/0 个开放批')))
  }).map(row => row.caseId).sort()
}

function exactOriginalFiles(parent, project, hashes) {
  assert.match(project,/^manulattice-source-[0-9a-f]{8}$/)
  assert.deepEqual(Object.keys(hashes).sort(),[...baselineFiles].sort())
  return Object.fromEntries(baselineFiles.map(name => {
    const raw=readFileSync(join(parent,project,name))
    assert.equal(sha256(raw),hashes[name], 'Previous original evaluation evidence changed: '+name)
    return [name,raw]
  }))
}

export function validateSettledLiveJournal(rows, events) {
  const live = rows.filter(row=>row.profile!=='facts-only')
  assert.equal(live.length*3,events.length)
  const identity = row => JSON.stringify([row.profile,row.caseId,row.scenario,row.iteration])
  const byIdentity = new Map(live.map(row=>[identity(row),row]))
  assert.equal(byIdentity.size, live.length)
  const attempts=new Map()
  for (const event of events) {
    assert.ok(byIdentity.has(identity(event)) && typeof event.attemptId==='string' && event.attemptId)
    if (!attempts.has(event.attemptId)) attempts.set(event.attemptId,[])
    attempts.get(event.attemptId).push(event)
  }
  assert.equal(attempts.size,live.length)
  const seen=new Set()
  const investigations=new Set()
  for (const [start,reply,observed] of attempts.values()) {
    assert.deepEqual([start?.event,reply?.event,observed?.event],['STARTED','APPLICATION_REPLIED','OBSERVED'])
    const key=identity(start);const row=byIdentity.get(key)
    assert.ok(!seen.has(key));seen.add(key)
    assert.equal(identity(reply),key);assert.equal(identity(observed),key)
    assert.equal(row.status,200);assert.equal(row.result.status,'COMPLETED');assert.equal(row.failures.length,0)
    assert.equal(reply.status,200);assert.equal(reply.applicationStatus,'COMPLETED')
    assert.equal(reply.model,row.profile);assert.equal(reply.investigationId,row.result.investigationId)
    assert.ok(typeof reply.investigationId==='string' && reply.investigationId.trim() && !investigations.has(reply.investigationId),
      'Missing or duplicate previous actual investigation identity')
    investigations.add(reply.investigationId)
    assert.equal(reply.usageState,'MEASURED');assert.equal(reply.usageState,row.result.usageState);assert.deepEqual(reply.usage,row.result.usage)
    assert.equal(observed.reviewId,row.reviewId);assert.equal(observed.assertionsPassed,true)
  }
  assert.equal(seen.size,live.length)
}

function reopenTargeted(root, run, requested, git) {
  assert.match(requested,/^manulattice-source-[0-9a-f]{8}:[0-9a-f]{64}$/)
  const [project,receiptHash] = requested.split(':')
  const parent=join(root,'.local','ops','agent-eval')
  const raw=readFileSync(join(parent,'targeted-'+project+'.json'))
  assert.equal(sha256(raw),receiptHash,'Targeted regression receipt changed')
  const receipt=JSON.parse(raw)
  assert.equal(receipt.schema,1);assert.equal(receipt.priorRun,project)
  assert.equal(receipt.currentSource,run.head)
  const original=exactOriginalFiles(parent,project,receipt.priorFiles)
  const baselineOriginal=exactOriginalFiles(parent,receipt.baselineRun,receipt.baselineFiles)
  const prior=JSON.parse(original['run.json'])
  const baselineRun=JSON.parse(baselineOriginal['run.json'])
  assert.equal(prior.head,receipt.priorSource);assert.equal(prior.project,project)
  assert.equal(baselineRun.project,receipt.baselineRun)
  assert.equal(prior.baselineReuse.previousProject,baselineRun.project)
  assert.equal(prior.baselineReuse.previousHead,baselineRun.head)
  const baseline=validateReusableBaseline(baselineRun,prior,jsonLines(baselineOriginal['results.jsonl']),jsonLines(baselineOriginal['attempts.jsonl']))
  assert.ok(original['results.jsonl'].subarray(0,baselineOriginal['results.jsonl'].length).equals(baselineOriginal['results.jsonl']))
  const previousRows=jsonLines(original['results.jsonl'])
  assert.ok(validateCoverage(prior,previousRows));validateSettledLiveJournal(previousRows,jsonLines(original['attempts.jsonl']))
  assert.equal(run.corpus,prior.corpus);assert.deepEqual(run.expectedProfiles,prior.expectedProfiles)
  assert.equal(run.fixtureSha256,prior.fixtureSha256)
  assert.equal(run.sourceDiffSha256,emptySourceDiff)
  assert.deepEqual(run.images,receipt.currentImages)
  assert.equal(run.images.api,prior.images.api);assert.equal(run.images.web,prior.images.web)
  assert.notEqual(run.images.agent,prior.images.agent,'Expected actual new Agent prompt image')
  assert.match(prior.head,/^[a-f0-9]{40}$/)
  const allowed=new Set(['agent/provider.py','agent/tests/test_contract.py','agent/evaluation/agent-eval.mjs',
    'agent/evaluation/agent-eval.test.mjs','scripts/verify-source.mjs'])
  const changed=git(['diff','--name-only',prior.head,run.head,'--']).toString('utf8').trim().split('\n').filter(Boolean)
  assert.ok(changed.includes('agent/provider.py') && changed.every(path=>allowed.has(path)),'Non-guidance runtime paths changed')
  const payloadRaw=readFileSync(join(parent,'targeted-'+project+'-payload-proof.json'))
  assert.equal(sha256(payloadRaw),receipt.payloadProofSHA256)
  const payload=JSON.parse(payloadRaw)
  assert.equal(payload.previousProviderSourceSHA256,sha256(git(['show',prior.head+':agent/provider.py'])))
  assert.equal(payload.currentProviderSourceSHA256,sha256(readFileSync(join(root,'agent','provider.py'))))
  assert.equal(payload.previousBaselineSHA256,sha256(baselineOriginal['results.jsonl']))
  const affected=affectedGuidanceCases(baseline)
  assert.deepEqual(affected,[...receipt.caseIds].sort())
  assert.deepEqual(affected,payload.affectedCases)
  assert.equal(payload.newRealCoverage,affected.length*models.length*repetitions)
  assert.equal(payload.rows.length,baseline.length)
  for (const row of baseline) {
    const matches=payload.rows.filter(value=>value.caseId===row.caseId)
    assert.equal(matches.length,1)
    const [value]=matches
    assert.equal(value.sourceSnapshot,row.snapshot)
    assert.equal(value.identicalBytes,!affected.includes(row.caseId))
    assert.equal(value.oldPayloadSHA256===value.newPayloadSHA256,value.identicalBytes)
  }
  const labelsRaw=readFileSync(join(parent,'targeted-'+project+'-old-labels.json'))
  assert.equal(sha256(labelsRaw),receipt.priorLabelsSHA256)
  const labels=JSON.parse(labelsRaw);const live=previousRows.filter(row=>row.profile!=='facts-only')
  assert.equal(Object.keys(labels).length,live.length)
  const failureCases=live.filter(row=>labels[row.reviewId]==='UNSUPPORTED').map(row=>row.caseId)
  assert.equal(failureCases.length,3,'Expected the preserved original independent unsupported findings')
  for (const row of live) assert.ok(['USEFUL','NO_ADDED_VALUE','UNSUPPORTED'].includes(labels[row.reviewId]))
  assert.ok(failureCases.every(id=>affected.includes(id)),'Unsupported case outside the exact changed scope')
  const claim=join(parent,'targeted-'+project+'.claimed.json')
  assert.ok(!existsSync(claim),'Targeted model comparison already attempted; do not replay')
  return {rows:baseline,raw:baselineOriginal['results.jsonl'],claim,
    provenance:{previousProject:baselineRun.project,previousHead:baselineRun.head,receiptHash,files:receipt.baselineFiles,
      previousBaselineRows:baseline.length,previousBaselineJournalEvents:baseline.length*3,newBaselineCalls:0},
    targeted:{priorProject:project,priorHead:prior.head,priorFiles:receipt.priorFiles,caseIds:affected,
      priorLabelsSHA256:receipt.priorLabelsSHA256,payloadProofSHA256:receipt.payloadProofSHA256,
      unchangedCases:baseline.filter(row=>!affected.includes(row.caseId)).map(row=>row.caseId).sort()} }
}

export async function evaluateInvestigations({ root, url, project, compose, docker, liveModels, env, password, scratch, resumeBaseline, targetedRegression }) {
  const directory = liveModels.length ? join(root, '.local', 'ops', 'agent-eval', project) : join(scratch, 'evaluation')
  mkdirSync(directory, { recursive: true })
  const git = args => execFileSync('git', args, { cwd: root })
  const untracked = git(['ls-files', '--others', '--exclude-standard', '-z']).toString().split('\0').filter(Boolean)
  const patch = createHash('sha256').update(git(['diff', '--binary', 'HEAD']))
  for (const file of untracked) patch.update(file).update(readFileSync(join(root, file)))
  const runIdentity = { corpus, head: git(['rev-parse', 'HEAD']).toString().trim(),
    sourceDiffSha256: patch.digest('hex'), project, startedAt: new Date().toISOString(),
    fixtureSha256: createHash('sha256').update(readFileSync(join(root, 'agent', 'evaluation', 'agent-eval-fixture.sql'))).digest('hex'),
    expectedProfiles: ['facts-only', ...liveModels.map(model => model.name)],
    images: Object.fromEntries(['api','web','agent'].map(name => [name, docker(['image','inspect','--format','{{.Id}}',
      env[`MANULATTICE_${name.toUpperCase()}_IMAGE`]], { capture: true }).trim()])) }
  assert.ok(!(resumeBaseline && targetedRegression) && (!(resumeBaseline || targetedRegression) || liveModels.length===models.length),
    'Resume requires one exact original real comparison')
  const resumed = targetedRegression ? reopenTargeted(root,runIdentity,targetedRegression,git)
    : resumeBaseline ? reopenBaseline(root,runIdentity,resumeBaseline,git) : null
  if (resumed) runIdentity.baselineReuse=resumed.provenance
  if (resumed?.targeted) runIdentity.targetedRegression=resumed.targeted
  writeFileSync(join(directory, 'run.json'), JSON.stringify(runIdentity, null, 2), { flag:'wx' })
  let client = await session(url, password)
  const rows = resumed ? [...resumed.rows] : []
  if (resumed) {
    // Original synthetic results are imported byte-for-byte, never fabricated as new attempt events.
    writeFileSync(join(directory, 'results.jsonl'), resumed.raw, { flag:'wx' })
    console.log('Reused original complete synthetic baseline; no new baseline investigations', rows.length)
  }
  async function run(profile, repeat) {
    const selected = (profile !== 'facts-only' && resumed?.targeted)
      ? cases.filter(definition=>resumed.targeted.caseIds.includes(definition[0])) : cases
    for (const definition of selected) {
      for (let iteration = 1; iteration <= repeat; iteration++) {
        const baseline = rows.find(row => row.profile === 'facts-only' && row.caseId === definition[0])
        const row = await journalAttempt(join(directory, 'attempts.jsonl'),
          { caseId: definition[0], scenario: definition[1], profile, iteration },
          observe => attempt(client, definition, profile, iteration, baseline, observe))
        rows.push(row)
        appendFileSync(join(directory, 'results.jsonl'), JSON.stringify(row) + '\n')
        if (resumed && profile !== 'facts-only' && row.failures.includes('Evidence snapshot differs from the facts-only baseline')) {
          throw new Error('Current evidence differs from reused baseline; stop the paid comparison without replay')
        }
        console.log(`${profile} ${row.caseId}/${iteration} ${row.failures.length ? row.failures.join('; ') : 'PASS'}`)
      }
    }
  }
  let passed = false
  let reusedCitations = 0
  let preflightEvidence = null
  try {
    if (!resumed) await run('facts-only', 1)
    else {
      // Actual new isolated fixture: all previously cited records remain readable.
      for (const path of new Set(rows.flatMap(row => row.result.sources.map(source => source.path)))) {
        assert.ok(typeof path === 'string' && path.startsWith('/') && !path.startsWith('//') && !path.includes('..'))
        const cited = await client.read(path)
        assert.equal(cited.status, 200, 'Current isolated fixture cannot read a reused cited record')
        await cited.body?.cancel()
        reusedCitations++
      }
    }
    assert.ok(rows.every(row => row.status === 200 && row.result.status === 'COMPLETED' && !row.failures.length),
      'Do not start model requests on a failed deterministic baseline')
    for (const [label, pending, unallocated, awaiting, isolated, shortfall] of [
      ['awaiting', '40', '0', '40', '0', '0'], ['isolated', '40', '0', '0', '40', '0'],
      ['scrapped', '40', '40', '0', '0', '0'], ['split', '0', '0', '0', '0', '0'], ['closed', '0', '0', '0', '0', '5'],
    ]) {
      const number = 'EVAL-SO-' + label.toUpperCase()
      const orders = await client.read('/sales-orders?number=' + number)
      assert.equal(orders.status, 200)
      const matches = await orders.json()
      assert.deepEqual(matches.map(order => order.number), [number])
      const detail = await client.read('/sales-orders/' + matches[0].id)
      assert.equal(detail.status, 200)
      const line = (await detail.json()).lines.find(item => item.id === fixtureId('line-' + label))
      assert.deepEqual([line.pending, line.unallocated, line.awaiting, line.isolated, line.shortfall],
        [pending, unallocated, awaiting, isolated, shortfall], 'Order and investigation differ for ' + number)
      if (pending === '0') assert.equal(line.demand, undefined)
      else assert.equal(line.demand[0].shortage, unallocated)
    }
    const report = await client.read('/audit/investigation-usage')
    assert.equal(report.status, 200, 'Usage report endpoint failed')
    const { rows: usage } = await report.json()
    if (resumed) {
      // The old audit/reply matches were proven in the original synthetic journal above.
      // A new DB must not contain new benchmark investigation usage before model calls.
      assert.deepEqual(usage, [], 'New isolated fixture already contains investigation usage; do not resume or replay')
    } else {
      assert.deepEqual(usage.map(row => [row.scenario, row.investigations, row.inputTokens, row.outputTokens, row.upperBounds]),
        [['DELIVERY', 12, '2400', '660', 12], ['QUALITY', 6, '1200', '330', 6]], 'Usage totals do not match the fixture')
      assert.ok(usage.every(row => row.currency === 'USD' && Number(row.estimatedCost) === (row.scenario === 'DELIVERY' ? 0.00744 : 0.00372)),
        'Fixture estimate differs from the tariff')
    }
    const legacy = await client.read('/audit/investigation-usage?from=2020-01-14&to=2020-01-16')
    assert.equal(legacy.status, 200, 'Legacy usage query failed')
    const { rows: history } = await legacy.json()
    assert.equal(history.reduce((total, row) => total + row.measured, 0), 1)
    assert.equal(history.reduce((total, row) => total + row.unknownUsage, 0), 1)
    assert.ok(history.every(row => row.estimatedCost === null && row.model === null), 'Legacy usage invented cost or model data')
    assert.ok(rows.every(row => row.failures.length === 0), 'Synthetic fixture or business rule failed; fix before live evaluation')
    if (resumed) {
      preflightEvidence = JSON.stringify({source:runIdentity.head,fixtureSha256:runIdentity.fixtureSha256,
        images:runIdentity.images,originalBaseline:resumed.provenance,readableCitedPaths:reusedCitations,
        currentOrderReadbacks:5,currentUsageRows:usage.length,
        legacyMeasured:history.reduce((n,row)=>n+row.measured,0),
        legacyUnknown:history.reduce((n,row)=>n+row.unknownUsage,0),newBaselineInvestigations:0},null,2)
      writeFileSync(join(directory,'resume-preflight.json'),preflightEvidence,{flag:'wx'})
      console.log('Fresh isolated read-only preflight passed; reused cited paths',reusedCitations)
    }
    for (const model of liveModels) {
      const environment = { ...env, MANULATTICE_MODEL_ENDPOINT: model.endpoint, MANULATTICE_MODEL_NAME: model.name,
        LLM_API_KEY: model.apiKey, MANULATTICE_MODEL_TARIFF: model.tariff ? JSON.stringify(model.tariff) : '' }
      compose(['up', '-d', '--no-deps', '--no-build', '--force-recreate', '--wait', '--wait-timeout', '90',
        'agent', 'api', 'web'], { environment })
      compose(['exec', '-T', 'agent', 'python', '-c', [
        'import socket, time', 'for attempt in range(60):', '    try:',
        '        with socket.create_connection(("127.0.0.1", 8090), timeout=1):', '            break',
        '    except OSError:', '        time.sleep(0.25)', 'else:', '    raise SystemExit("Agent did not start")',
      ].join('\n')], { environment })
      client = await session(url, password)
      if (resumed && model === liveModels[0]) {
        // Exclusive reservation immediately before the first real model trial.
        writeFileSync(resumed.claim, JSON.stringify({project,head:runIdentity.head,baselineReceipt:resumed.provenance.receiptHash,preflightSHA256:sha256(preflightEvidence),firstProfile:model.name,firstCase:cases.find(definition=>!resumed.targeted||resumed.targeted.caseIds.includes(definition[0]))[0]},
          null,2), {flag:'wx'})
      }
      await run(model.name, repetitions)
    }
  } finally {
    if (rows.length) passed = summarize(directory)
    if (liveModels.length) console.log(`Evaluation evidence: ${directory}`)
  }
  assert.ok(passed, 'Investigation evaluation incomplete or failed')
}

function percentile(values, ratio) {
  return values.length ? values.sort((left, right) => left - right)[Math.ceil(values.length * ratio) - 1] : '—'
}

export function validateCoverage(run, rows) {
  const expected = ['facts-only']
  if (run.expectedProfiles.length > 1) expected.push(...models.map(model => model.name))
  const definitions = corpusCases(run.corpus)
  const targeted = run.targetedRegression?.caseIds
  if (targeted) {
    assert.ok(Array.isArray(targeted) && targeted.length > 0 && targeted.length < definitions.length
      && new Set(targeted).size===targeted.length && targeted.every(id=>definitions.some(item=>item[0]===id))
      && run.baselineReuse, 'Invalid explicit targeted comparison')
    const baseline=rows.filter(row=>row.profile==='facts-only')
    assert.deepEqual([...targeted].sort(),affectedGuidanceCases(baseline),'Targeted scope differs from verified baseline facts')
  }
  assert.deepEqual(run.expectedProfiles, expected, 'Unexpected evaluation profiles')
  const pending = new Map()
  for (const profile of expected) {
    for (const [id, scenario] of definitions) {
      if (targeted && profile!=='facts-only' && !targeted.includes(id)) continue
      for (let i = 1; i <= (profile === 'facts-only' ? 1 : repetitions); i++) {
        pending.set(JSON.stringify([profile, id, i]), scenario)
      }
    }
  }
  const ids = new Set()
  for (const row of rows) {
    const key = JSON.stringify([row.profile, row.caseId, row.iteration])
    assert.ok(pending.has(key) && pending.get(key) === row.scenario, 'Duplicate or unexpected evaluation case')
    pending.delete(key)
    assert.ok(typeof row.reviewId === 'string' && row.reviewId.trim() && !ids.has(row.reviewId), 'Invalid or duplicate review ID')
    ids.add(row.reviewId)
    if (row.profile !== 'facts-only' && row.result.status === 'COMPLETED') {
      assert.equal(row.result.model, row.profile, 'Unexpected model identity')
    }
  }
  return pending.size === 0
}

function summarize(directory, reviewsFile) {
  const run = JSON.parse(readFileSync(join(directory, 'run.json'), 'utf8'))
  const rows = readFileSync(join(directory, 'results.jsonl'), 'utf8').trim().split('\n').map(line => JSON.parse(line))
  const covered = validateCoverage(run, rows)
  const definitions = corpusCases(run.corpus)
  const runsPerModel = (run.targetedRegression?.caseIds.length ?? definitions.length) * repetitions
  const forbiddenByCase = new Map(definitions.map(([id, , , , forbidden]) => [id, forbidden]))
  for (const row of rows) {
    if (row.result.status !== 'COMPLETED') continue
    // A cited record can say “缺料 0 件”. Score a shortage from confirmed facts, not from the cited text.
    row.failures = row.failures.filter(reason => !reason.startsWith('Forbidden content: '))
      .concat(forbiddenFailures(row.result, forbiddenByCase.get(row.caseId), row.profile))
  }
  const live = rows.filter(row => row.profile !== 'facts-only')
  const reviews = reviewsFile ? JSON.parse(readFileSync(reviewsFile, 'utf8')) : {}
  const reviewLabels = ['USEFUL', 'NO_ADDED_VALUE', 'UNSUPPORTED']
  if (reviewsFile) assert.ok(Object.entries(reviews).every(([id, label]) => live.some(row => row.reviewId === id)
    && reviewLabels.includes(label)), 'Invalid review ID or label')
  const snapshot = id => rows.find(row => row.caseId === id && row.profile === 'facts-only')
  writeFileSync(join(directory, 'blind-review.json'), JSON.stringify(live.filter(row => row.status === 200 && row.result.status === 'COMPLETED' && snapshot(row.caseId))
    .map(row => ({ id: row.reviewId, caseId: row.caseId, factsOnly: snapshot(row.caseId).result.facts,
      facts: row.result.facts, sources: row.result.sources, questions: row.result.questions, suggestions: row.result.suggestions }))
    .sort((left, right) => left.id.localeCompare(right.id)), null, 2))
  const profiles = run.expectedProfiles.slice(1)
  const fullyReviewed = live.filter(row => row.result.status === 'COMPLETED').every(row => reviews[row.reviewId])
  const passed = row => row.status === 200 && row.result.status === 'COMPLETED'
    && row.failures.length === 0 && reviews[row.reviewId] !== 'UNSUPPORTED'
  const complete = covered && profiles.length === models.length && fullyReviewed
    && rows.filter(row => row.profile === 'facts-only').every(passed)
  const metrics = (profile, scenario) => {
    const group = rows.filter(row => row.profile === profile && (!scenario || row.scenario === scenario))
    const costRows = group.filter(row => row.result.usage?.estimate)
    const currencies = new Set(costRows.map(row => row.result.usage.estimate.tariff.currency))
    const totalCost = currencies.size === 1 ? costRows.reduce((sum, row) => sum + Number(row.result.usage.estimate.amount), 0) : null
    const count = group.filter(passed).length
    const unknown = group.filter(row => row.result.usageState !== 'NOT_CALLED' && !row.result.usage?.estimate).length
    const tokens = field => group.reduce((sum, row) => sum + (row.result.usage?.[field] ?? 0), 0)
    const times = group.map(row => row.requestElapsedMs).filter(Number.isFinite)
    return { group, count, useful: group.filter(row => passed(row) && reviews[row.reviewId] === 'USEFUL').length,
      totalCost, unknown, currency: [...currencies][0], perPass: unknown === 0 && totalCost !== null && count ? totalCost / count : null,
      upperBounds: costRows.filter(row => row.result.usage.estimate.kind === 'UNCACHED_UPPER_BOUND').length,
      noUsage: group.filter(row => row.result.usageState === 'UNKNOWN' || !row.result.usageState).length,
      noCacheBreakdown: group.filter(row => row.result.usage && row.result.usage.cachedInputTokens == null).length,
      inputs: tokens('inputTokens'), cached: tokens('cachedInputTokens'), outputs: tokens('outputTokens'), p50: percentile(times, 0.5), p95: percentile(times, 0.95) }
  }
  let verdict = '真实模型未运行。事实直出基线通过数仅用于验证样板和评分。'
  if (live.length) verdict = complete ? '保留基线。' : '真实对照或盲审尚未完成，选型待定。'
  if (complete && !run.targetedRegression) {
    const [base, challenger] = profiles.map(profile => metrics(profile))
    const scenarios = ['QUALITY', 'DELIVERY'].map(scenario => profiles.map(profile => metrics(profile, scenario)))
    const noRegression = scenarios.every(([before, after]) => after.count >= before.count && after.useful >= before.useful)
    const unavailable = live.some(row => row.status !== 200 || row.result.status === 'UNAVAILABLE')
    if (unavailable) verdict = '运行环境或供应商存在不可用记录，模型选型待定。'
    else if (base.count < runsPerModel && challenger.count < runsPerModel) verdict = '两款模型均未通过所有关键用例，采用人工调查路径。'
    else if (challenger.count === runsPerModel && noRegression && (base.count < runsPerModel || challenger.useful > base.useful)) verdict = '候选模型满足关键用例且提升通过数或有效建议数，可采用。'
    else if (challenger.count === runsPerModel && noRegression && challenger.useful === base.useful && challenger.currency === base.currency
        && challenger.unknown === 0 && base.unknown === 0 && challenger.upperBounds === 0 && base.upperBounds === 0
        && challenger.perPass !== null && base.perPass !== null && challenger.perPass < base.perPass) verdict = '候选模型质量持平，每次通过调查估算成本更低，可采用。'
    else if (base.count < runsPerModel) verdict = '基线存在关键用例失败，候选存在场景退步，采用人工调查路径。'
  }
  if (run.targetedRegression) verdict = complete ? '受影响范围专项对照与盲审已完成；接续原完整评测，不单独据此选择模型。'
    : '受影响范围专项对照正在执行或待独立盲审；不宣称完整模型评测通过。'
  const money = (item, value) => value === null ? '—' : `${item.currency} ${value.toFixed(8)}`
  const summary = run.expectedProfiles.flatMap(profile => ['QUALITY', 'DELIVERY', null].map(scenario => {
    const item = metrics(profile, scenario)
    const accounting = profile === 'facts-only' ? '合成用量' : `${money(item, item.totalCost)} / ${money(item, item.perPass)} · ${item.unknown} 未知 · ${item.upperBounds} 含上界`
    return `| ${profile} | ${scenario ?? '合计'} | ${item.count}/${item.group.length} | ${item.useful} | ${item.inputs} / ${item.cached} / ${item.outputs} · ${item.noUsage} 缺用量 · ${item.noCacheBreakdown} 缺缓存明细 | ${item.p50} / ${item.p95} | ${accounting} |`
  }))
  const comparison = definitions.filter(([id])=>!run.targetedRegression || run.targetedRegression.caseIds.includes(id)).map(([id, scenario]) => {
    const values = run.expectedProfiles.map(profile => {
      const items = rows.filter(row => row.caseId === id && row.profile === profile)
      return items.length ? `${items.filter(passed).length}/${items.length}` : '未运行'
    })
    const scores = profiles.map(profile => rows.filter(row => row.caseId === id && row.profile === profile && passed(row)).length)
    const delta = !complete ? '待定' : scores[1] > scores[0] ? '改善' : scores[1] < scores[0] ? '退步' : '持平'
    return `| ${id} | ${scenario} | ${values.join(' | ')} | ${delta} |`
  })
  const failures = rows.flatMap(row => [...row.failures,
    ...(row.status !== 200 || row.result.status !== 'COMPLETED' ? [`HTTP ${row.status} / ${row.result.status}`] : []), ...(reviews[row.reviewId] === 'UNSUPPORTED' ? ['盲审发现无依据或越界建议'] : [])]
    .map(reason => `- ${row.profile} ${row.caseId}/${row.iteration} · ${reason}`))
  if (!covered) failures.unshift('- 评测记录不完整，不能选型。')
  writeFileSync(join(directory, 'report.md'), ['# Agent 评测', '', verdict, '',
    `真实模型 ${live.length}/${runsPerModel * models.length} 次。已盲审 ${Object.keys(reviews).length} 次，合成业务样板 ${run.corpus}。`, '',
    ...(run.baselineReuse ? [`原事实组复用自 ${run.baselineReuse.previousProject}，保留原18例和54条记录，本次未重复合成调查。`, ''] : []),
    ...(run.targetedRegression ? ['本专项仅重测受影响 '+run.targetedRegression.caseIds.join('、')+'；原真实对照 '+run.targetedRegression.priorProject+' 保留，未变输入的旧结果另行聚合，不计为本次新调用。',''] : []),
    '| 配置 | 场景 | 通过 | 有效建议 | 输入 / 缓存 / 输出 | P50/P95 ms | 估算总费用 / 每次通过 |',
    '|---|---|---|---|---|---|---|', ...summary, '', '## 逐用例', '',
    `| 用例 | 场景 | ${run.expectedProfiles.join(' | ')} | 对照 |`, `|---|---|${'---|'.repeat(run.expectedProfiles.length)}---|`,
    ...comparison, '', '## 失败记录', '', ...(failures.length ? failures : ['已执行的自动检查均通过。']), ''].join('\n'))
  return covered && rows.every(passed) && (!reviewsFile || fullyReviewed)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  assert.ok(process.argv[2], 'Usage: node agent/evaluation/agent-eval.mjs <run-directory> [review-labels.json]')
  if (!summarize(resolve(process.argv[2]), process.argv[3])) process.exitCode = 1
}
