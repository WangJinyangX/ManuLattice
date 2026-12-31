import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { formatVerifiedImageIdentity } from './report-image-identity.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const recipe = join(root, 'deploy', 'docker', 'postgres')
export const scanner = 'aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36'
const digest = /^sha256:[0-9a-f]{64}$/
const imageRef = /^manulattice-db:[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/
const expectedPackages = {
  busybox: '1.38.0-r13', 'busybox-binsh': '1.38.0-r13', ssl_client: '1.38.0-r13', 'krb5-libs': '1.22.5-r0',
  stdlib: 'v1.27.5', 'github.com/moby/sys/user': 'v0.4.1', 'golang.org/x/sys': 'v0.51.0',
}
const sha256 = data => createHash('sha256').update(data).digest('hex')
const hashFile = path => sha256(readFileSync(path))

function docker(args, capture = false) {
  const result = spawnSync('docker', args, { cwd: root, encoding: 'utf8', stdio: capture ? 'pipe' : 'inherit' })
  if (result.error) throw result.error
  assert.equal(result.status, 0, `Docker ${args[0]} did not finish successfully`)
  return capture ? result.stdout.trim() : ''
}

export function databaseReference() {
  return `manulattice-db:verify-${randomUUID().slice(0, 12)}`
}

function receiptDirectory(ref) {
  assert.match(ref, imageRef, 'Use a project-scoped local database image tag, not a registry reference')
  return join(root, '.local', 'db-acceptance', ref.slice('manulattice-db:'.length))
}

export function databaseRecipeInputs() {
  const files = ['.dockerignore', 'Dockerfile', 'fetch-inputs.sh', 'inputs.lock.tsv', 'expected-selected.go.sum', 'licenses.sha256',
    ...readdirSync(join(recipe, 'licenses')).sort().map(name => `licenses/${name}`)]
  return Object.fromEntries(files.map(name => [name, hashFile(join(recipe, name))]))
}

function inspectDatabase(ref) {
  const [image] = JSON.parse(docker(['image', 'inspect', ref], true))
  assert.ok(image && digest.test(image.Id) && image.Os === 'linux' && image.Architecture === 'amd64', 'Expected local Linux amd64 DB image')
  assert.ok(Array.isArray(image.RootFS?.Layers) && image.RootFS.Layers.length && image.RootFS.Layers.every(x => digest.test(x)))
  assert.equal(image.Config?.Labels?.['io.manulattice.database.distribution'], 'local-build-only')
  return { imageId: image.Id, orderedDiffIds: image.RootFS.Layers, platform: 'linux/amd64' }
}

export function validateDatabaseScanReport(report, ref, identity) {
  assert.match(ref, imageRef)
  assert.ok(report && typeof report === 'object' && report.SchemaVersion === 2 && report.Trivy?.Version === '0.77.0')
  assert.equal(report.ArtifactType, 'container_image')
  assert.equal(report.ArtifactName, ref)
  assert.equal(report.Metadata?.ImageID, identity.imageId)
  assert.deepEqual(report.Metadata?.DiffIDs, identity.orderedDiffIds)
  assert.ok(Array.isArray(report.Results) && report.Results.length, 'Missing DB inventory in the actual scan')
  const classes = new Set()
  const packages = new Map()
  let gosuMainSeen = false
  for (const result of report.Results) {
    assert.ok(result && typeof result.Target === 'string' && result.Target && typeof result.Class === 'string')
    assert.ok(['os-pkgs', 'lang-pkgs', 'secret'].includes(result.Class), 'Unexpected DB scan result class')
    classes.add(result.Class)
    for (const key of ['Secrets', 'Vulnerabilities', 'Misconfigurations', 'Licenses', 'CryptoFindings', 'ExperimentalModifiedFindings']) {
      if (Object.hasOwn(result, key)) assert.ok(Array.isArray(result[key]) && result[key].length === 0, 'DB scan has findings or malformed findings')
    }
    if (result.Class === 'os-pkgs' || result.Class === 'lang-pkgs') {
      assert.ok(Array.isArray(result.Packages) && result.Packages.length, 'Missing actual DB package inventory')
      for (const pkg of result.Packages) {
        assert.ok(pkg && typeof pkg.Name === 'string')
        // The pinned scanner omits Version for the local, archive-built gosu main module.
        // Its exact source and reproducible executable are checked by the build recipe.
        if (result.Class === 'lang-pkgs' && result.Type === 'gobinary' && pkg.Name === 'github.com/tianon/gosu' && !Object.hasOwn(pkg, 'Version')) {
          gosuMainSeen = true
          continue
        }
        assert.equal(typeof pkg.Version, 'string', 'Malformed actual database package version')
        if (Object.hasOwn(expectedPackages, pkg.Name)) {
          assert.equal(pkg.Version, expectedPackages[pkg.Name], 'DB actual maintained package identity differs')
          packages.set(pkg.Name, pkg.Version)
        }
      }
    }
  }
  assert.ok(classes.has('os-pkgs') && classes.has('lang-pkgs') && gosuMainSeen, 'DB must contain OS and exact gosu Go binary inventories')
  assert.deepEqual(Object.fromEntries(Object.keys(expectedPackages).map(name => [name, packages.get(name)])), expectedPackages)
  return { resultCount: report.Results.length, vulnerabilities: 0, secrets: 0 }
}

export function requireDatabase(ref, expectedId) {
  const directory = receiptDirectory(ref)
  const receipt = JSON.parse(readFileSync(join(directory, 'receipt.json'), 'utf8'))
  const identity = inspectDatabase(ref)
  if (expectedId !== undefined) assert.equal(identity.imageId, expectedId, 'Prepared DB image identity changed')
  const reportPath = join(directory, 'scan.json')
  const summary = validateDatabaseScanReport(JSON.parse(readFileSync(reportPath, 'utf8')), ref, identity)
  assert.deepEqual(receipt, {
    kind: 'local-database-runtime-acceptance', image: ref, ...identity, recipeInputs: databaseRecipeInputs(),
    scanner, scannerVersion: '0.77.0', execution: 'original-full-runtime-scan-exited-zero',
    reportSha256: hashFile(reportPath), ...summary, promotionAllowed: false,
  }, 'The current local database, recipe and original scan receipt must match')
  return receipt
}

export function currentDatabaseArchive(db, now) {
  return db?.Version === 2 && db.DownloadedAt === '0001-01-01T00:00:00Z'
    && Date.parse(db.UpdatedAt) <= now && now < Date.parse(db.NextUpdate)
}

export function prepareDatabase(ref = databaseReference(), onReserved) {
  const directory = receiptDirectory(ref)
  mkdirSync(dirname(directory), { recursive: true })
  assert.ok(!existsSync(directory), 'Use a fresh database acceptance tag; retain earlier evidence')
  const tags = docker(['image', 'ls', '--format', '{{.Repository}}:{{.Tag}}'], true).split(/\r?\n/)
  assert.ok(!tags.includes(ref), 'Do not overwrite an existing local database image tag')
  mkdirSync(directory)
  onReserved?.(directory)
  writeFileSync(join(directory, 'attempt.json'), JSON.stringify({ image: ref, recipeInputs: databaseRecipeInputs(), promotionAllowed: false }, null, 2), { flag: 'wx' })
  try {
    if (process.env.MANULATTICE_BUILD_RUN) {
      const out = spawnSync(process.platform === 'win32' ? 'python' : 'python3',
        ['-B', join(root, 'scripts', 'build_candidate_stages.py'), 'db', '--db-ref', ref],
        { cwd: root, stdio: 'inherit' })
      if (out.error) throw out.error
      assert.equal(out.status, 0, 'Could not export the same-build DB stages')
    } else {
      docker(['build', '--platform', 'linux/amd64', '--tag', ref, recipe])
    }
    const identity = inspectDatabase(ref)
    const scannerPresent = spawnSync('docker', ['image', 'inspect', scanner], { cwd: root, stdio: 'ignore' })
    if (scannerPresent.error) throw scannerPresent.error
    if (scannerPresent.status !== 0) docker(['pull', scanner])
    const cache = join(root, '.local', 'trivy-cache')
    mkdirSync(cache, { recursive: true })
    // The official OCI archive has no local download timestamp. Only use a
    // manually populated database during its upstream update window.
    const metadata = join(cache, 'db', 'metadata.json')
    const db = existsSync(metadata) && JSON.parse(readFileSync(metadata, 'utf8'))
    const currentArchive = currentDatabaseArchive(db, Date.now()) && existsSync(join(cache, 'db', 'trivy.db'))
    docker(['run', '--rm', '--pull', 'never', '-v', '/var/run/docker.sock:/var/run/docker.sock',
      '--mount', `type=bind,source=${cache},target=/root/.cache/trivy`,
      '--mount', `type=bind,source=${directory},target=/reports`, scanner,
      'image', ...(currentArchive ? ['--skip-db-update'] : []),
      '--image-src', 'docker', '--no-progress', '--scanners', 'vuln,secret', '--exit-code', '1',
      '--format', 'json', '-o', '/reports/scan.json', ref])
    const reportPath = join(directory, 'scan.json')
    const summary = validateDatabaseScanReport(JSON.parse(readFileSync(reportPath, 'utf8')), ref, identity)
    assert.deepEqual(inspectDatabase(ref), identity, 'DB identity changed during the scan')
    const receipt = {
      kind: 'local-database-runtime-acceptance', image: ref, ...identity, recipeInputs: databaseRecipeInputs(),
      scanner, scannerVersion: '0.77.0', execution: 'original-full-runtime-scan-exited-zero',
      reportSha256: hashFile(reportPath), ...summary, promotionAllowed: false,
    }
    writeFileSync(join(directory, 'receipt.json'), JSON.stringify(receipt, null, 2), { flag: 'wx' })
    return requireDatabase(ref, identity.imageId)
  } catch (error) {
    writeFileSync(join(directory, 'failure.json'), JSON.stringify({ image: ref, completed: false, promotionAllowed: false }), { flag: 'wx' })
    throw error
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const flags = process.argv.slice(2)
  assert.ok(flags.length === 0 || (flags.length === 1 && flags[0] === '--github-env'), 'Unknown DB preparation option')
  const receipt = prepareDatabase(process.env.MANULATTICE_DB_IMAGE || databaseReference())
  if (flags.length) {
    assert.ok(process.env.GITHUB_ENV, 'GitHub environment output is required')
    appendFileSync(process.env.GITHUB_ENV, `MANULATTICE_DB_IMAGE=${receipt.image}\nMANULATTICE_DB_IMAGE_ID=${receipt.imageId}\n`)
  }
  console.log(formatVerifiedImageIdentity('DB', receipt.imageId + ' ' + receipt.platform))
}
