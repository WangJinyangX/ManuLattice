import test from 'node:test'
import assert from 'node:assert/strict'
import { checkIsolation } from './verification-resources.mjs'

const fresh = () => ({
  volumes: { database_alpine: { name: 'fixture_database_alpine' } },
  networks: { data: { name: 'fixture_data', ipam: { config: [{ subnet: '10.20.10.0/28' }] } } },
  services: { db: { volumes: [{ type: 'volume', source: 'database_alpine', target: '/var/lib/postgresql' }] } },
})

test('accepts isolated IPAM overrides and rejects names already in use, regardless of labels', () => {
  checkIsolation('fixture', fresh(), ['daily_database_alpine'], ['daily_data'])
  assert.throws(() => checkIsolation('fixture', fresh(), ['fixture_database_alpine'], []))
  assert.throws(() => checkIsolation('fixture', fresh(), [], ['fixture_data']))
})

for (const [name, change] of Object.entries({
  'daily volume': c => { c.volumes.database_alpine.name = 'daily_database_alpine' },
  'external network': c => { c.networks.data.external = true },
  'extra volume': c => { c.volumes.extra = { name: 'fixture_extra' } },
  'bind mount': c => { c.services.db.volumes[0].type = 'bind' },
  'host-backed volume': c => { c.volumes.database_alpine.driver_opts = { type: 'none' } },
})) test('rejects ' + name + ' before deployment', () => {
  const config = fresh()
  change(config)
  assert.throws(() => checkIsolation('fixture', config, [], []))
})
