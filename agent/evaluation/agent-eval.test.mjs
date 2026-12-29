import assert from 'node:assert/strict'
import test from 'node:test'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'
import { releaseScratch } from '../../scripts/verification-resources.mjs'
import { validateCoverage } from './agent-eval.mjs'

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
