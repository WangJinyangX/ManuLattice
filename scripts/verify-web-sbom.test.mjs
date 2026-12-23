import test from 'node:test'
import assert from 'node:assert/strict'
import { verifyWebProductionSbom } from './verify-web-sbom.mjs'

const lock = { packages: {
  '': { name: 'web', version: '1' },
  'node_modules/vue': { version: '3' },
  'node_modules/vue/node_modules/shared': { version: '2' },
  'node_modules/alias': { name: 'actual-package', version: '1' },
  'node_modules/dev-only': { version: '5', dev: true },
  'node_modules/platform-only': { version: '6', optional: true },
} }
const production = { spdxVersion: 'SPDX-2.3', packages: [
  { name: 'vue', versionInfo: '3' },
  { name: 'shared', versionInfo: '2' },
  { name: 'actual-package', versionInfo: '1' },
] }

test('checks required installed production packages including nested and aliased entries', () => {
  assert.equal(verifyWebProductionSbom(production, lock), 3)
})

test('rejects a missing or wrong-version production dependency', () => {
  assert.throws(() => verifyWebProductionSbom({ ...production, packages: production.packages.slice(1) }, lock),
    /Missing Web dependency: vue@3/)
  const wrong = [{ name: 'vue', versionInfo: '2' }, ...production.packages.slice(1)]
  assert.throws(() => verifyWebProductionSbom({ ...production, packages: wrong }, lock), /Missing Web dependency: vue@3/)
})

test('rejects missing inventories or an empty required production set', () => {
  assert.throws(() => verifyWebProductionSbom({ spdxVersion: 'SPDX-2.3' }, lock), /Missing SPDX package inventory/)
  assert.throws(() => verifyWebProductionSbom(production, { packages: { '': {} } }), /No required Web production dependencies/)
})
