import assert from 'node:assert/strict'
import test from 'node:test'
import { currentDatabaseArchive, validateDatabaseScanReport } from './prepare-db.mjs'

test('only reuse a manually fetched v2 DB inside the published update interval', () => {
  const db = { Version: 2, DownloadedAt: '0001-01-01T00:00:00Z',
    UpdatedAt: '2026-12-27T01:00:00Z', NextUpdate: '2026-12-28T01:00:00Z' }
  const start = Date.parse(db.UpdatedAt)
  assert.equal(currentDatabaseArchive(db, start), true)
  assert.equal(currentDatabaseArchive(db, start - 1), false)
  assert.equal(currentDatabaseArchive(db, Date.parse(db.NextUpdate)), false)
  assert.equal(currentDatabaseArchive(null, start), false)
  assert.equal(currentDatabaseArchive({ ...db, Version: 1 }, start), false)
  assert.equal(currentDatabaseArchive({ ...db, DownloadedAt: db.UpdatedAt }, start), false)
})

const ref = 'manulattice-db:fixture'
const identity = { imageId: `sha256:${'a'.repeat(64)}`, orderedDiffIds: [`sha256:${'b'.repeat(64)}`] }
const fixture = () => ({
  SchemaVersion: 2, Trivy: { Version: '0.77.0' }, ArtifactName: ref, ArtifactType: 'container_image',
  Metadata: { ImageID: identity.imageId, DiffIDs: identity.orderedDiffIds },
  Results: [
    { Target: 'alpine', Class: 'os-pkgs', Type: 'alpine', Packages: [
      { Name: 'busybox', Version: '1.38.0-r13' }, { Name: 'busybox-binsh', Version: '1.38.0-r13' },
      { Name: 'ssl_client', Version: '1.38.0-r13' }, { Name: 'krb5-libs', Version: '1.22.5-r0' },
    ] },
    { Target: 'gosu', Class: 'lang-pkgs', Type: 'gobinary', Packages: [
      { Name: 'stdlib', Version: 'v1.27.5' }, { Name: 'github.com/moby/sys/user', Version: 'v0.4.1' },
      { Name: 'golang.org/x/sys', Version: 'v0.51.0' }, { Name: 'github.com/tianon/gosu' },
    ] },
  ],
})

test('accept only a clean matching runtime report with actual maintained package identities', () => {
  assert.deepEqual(validateDatabaseScanReport(fixture(), ref, identity), { resultCount: 2, vulnerabilities: 0, secrets: 0 })
})
for (const [name, mutate] of Object.entries({
  'wrong scanner': r => { r.Trivy.Version = '0.1.0' },
  'wrong tag': r => { r.ArtifactName = 'other:fixture' },
  'wrong image ID': r => { r.Metadata.ImageID = `sha256:${'c'.repeat(64)}` },
  'wrong ordered layers': r => { r.Metadata.DiffIDs = [] },
  'missing result': r => { r.Results.pop() },
  'empty results are not a successful scan': r => { r.Results = [] },
  'missing maintained package': r => { r.Results[0].Packages.pop() },
  'missing main module': r => { r.Results[1].Packages.pop() },
  'missing unrelated version': r => { delete r.Results[1].Packages[1].Version },
  'wrong package version': r => { r.Results[1].Packages[0].Version = 'v1.0.0' },
  'unknown result class': r => { r.Results[1].Class = 'unrecognized' },
  'vulnerability finding': r => { r.Results[0].Vulnerabilities = [{}] },
  'secret finding': r => { r.Results[1].Secrets = [{}] },
  'malformed finding list': r => { r.Results[0].Vulnerabilities = false },
})) {
  test(`reject ${name}`, () => {
    const value = fixture(); mutate(value)
    assert.throws(() => validateDatabaseScanReport(value, ref, identity))
  })
}
