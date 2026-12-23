import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export function verifyWebProductionSbom(sbom, lock) {
  assert.equal(sbom.spdxVersion, 'SPDX-2.3', 'Expected the npm SPDX 2.3 production bill of materials')
  assert.ok(Array.isArray(sbom.packages), 'Missing SPDX package inventory')
  assert.ok(lock.packages && typeof lock.packages === 'object', 'Missing npm lock package inventory')
  let checked = 0
  for (const [path, dep] of Object.entries(lock.packages)) {
    if (!path || dep.dev || dep.optional) continue
    const name = dep.name ?? path.split('node_modules/').at(-1)
    assert.ok(sbom.packages.some(p => p.name === name && p.versionInfo === dep.version),
      `Missing Web dependency: ${name}@${dep.version}`)
    checked++
  }
  assert.ok(checked > 0, 'No required Web production dependencies in the lock')
  return checked
}

export function verifyWebProductionSbomFile(sbomPath, lockPath) {
  return verifyWebProductionSbom(JSON.parse(readFileSync(sbomPath, 'utf8')),
    JSON.parse(readFileSync(lockPath, 'utf8')))
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  assert.equal(process.argv.length, 4, 'Usage: node scripts/verify-web-sbom.mjs <sbom> <lockfile>')
  console.log(`Verified ${verifyWebProductionSbomFile(process.argv[2], process.argv[3])} required Web production lock entries.`)
}
