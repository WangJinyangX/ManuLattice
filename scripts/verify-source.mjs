import { randomBytes, randomUUID } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { checkIsolation, releaseScratch } from './verification-resources.mjs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseEnv } from 'node:util'
import assert from 'node:assert/strict'
import { evaluateInvestigations, evaluationModels } from '../agent/evaluation/agent-eval.mjs'
import { verifyWebProductionSbomFile } from './verify-web-sbom.mjs'
import { databaseReference, prepareDatabase, requireDatabase } from './prepare-db.mjs'
import { formatVerifiedImageIdentity } from './report-image-identity.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const flags = process.argv.slice(2)
const imagesMode = flags.includes('--images')
const evaluation = flags.includes('--agent-eval')
const coldReadinessOnly = flags.includes('--cold-start-readiness')
const requestedAgent = flags.find(flag => flag === '--agent-stub' || flag === '--agent-model')
const resumeFlag = flags.find(flag => flag.startsWith('--resume-baseline='))
const resumeBaseline = resumeFlag?.slice('--resume-baseline='.length)
const targetedFlag=flags.find(flag=>flag.startsWith('--targeted-regression='))
const targetedRegression=targetedFlag?.slice('--targeted-regression='.length)
if (targetedFlag) assert.ok(!resumeFlag && imagesMode && evaluation && requestedAgent==='--agent-model'
  && /^manulattice-source-[0-9a-f]{8}:[0-9a-f]{64}$/.test(targetedRegression), 'Invalid exact targeted regression')
if (resumeFlag) assert.ok(imagesMode && evaluation && requestedAgent === '--agent-model'
  && /^manulattice-source-[0-9a-f]{8}:[0-9a-f]{64}$/.test(resumeBaseline), 'Invalid exact live resume baseline')
if (coldReadinessOnly) assert.ok(imagesMode && requestedAgent==='--agent-stub' && !evaluation && !resumeFlag && !targetedFlag, 'Readiness-only verification requires isolated images and synthetic Agent')
assert.equal(flags.length, Number(imagesMode) + Number(evaluation) + Number(Boolean(requestedAgent)) + Number(Boolean(resumeFlag)) + Number(Boolean(targetedFlag)) + Number(coldReadinessOnly), 'Unknown source verification mode')
const dotenv = join(root, '.env')
const localEnv = requestedAgent === '--agent-model' && existsSync(dotenv) ? parseEnv(readFileSync(dotenv, 'utf8')) : {}
const { LLM_API_KEY: modelKey, MANULATTICE_AGENT_TOKEN: _dailyToken, ...baseEnv } = { ...localEnv, ...process.env }
const liveModels = evaluation && requestedAgent === '--agent-model' ? evaluationModels(baseEnv, modelKey) : []
const agentMode = evaluation ? '--agent-stub' : requestedAgent

const project = 'manulattice-source-' + randomUUID().slice(0, 8)
const preparedDatabaseRef = process.env.MANULATTICE_DB_IMAGE
const preparedDatabaseId = process.env.MANULATTICE_DB_IMAGE_ID
assert.ok(!imagesMode || (preparedDatabaseRef && preparedDatabaseId), 'Set the exact previously accepted local DB identity for --images')
assert.equal(Boolean(preparedDatabaseRef), Boolean(preparedDatabaseId), 'Provide both prepared DB reference and image identity')
const port = await new Promise((resolve, reject) => {
  const server = createServer().once('error', reject).listen(0, '127.0.0.1', () => {
    const { port } = server.address()
    server.close(error => error ? reject(error) : resolve(port))
  })
})
mkdirSync(join(root, '.local'), { recursive: true })
const scratch = mkdtempSync(join(root, '.local', project + '-'))
const secrets = join(scratch, 'secrets')
mkdirSync(secrets, { mode: 0o700 })
let stackStarted = false
let buildStarted = false
let ownedDatabase
function cleanup() {
  if (stackStarted) compose(['down', '--volumes'])
  if (buildStarted || ownedDatabase) {
    const tags = docker(['image', 'ls', '--format', '{{.Repository}}:{{.Tag}}'], { capture: true }).split(/\r?\n/)
    for (const tag of [env.MANULATTICE_API_IMAGE, env.MANULATTICE_WEB_IMAGE, env.MANULATTICE_AGENT_IMAGE]) {
      if (buildStarted && tag?.endsWith(':' + project) && tags.includes(tag)) docker(['image', 'rm', tag])
    }
    if (ownedDatabase) {
      if (tags.includes(env.MANULATTICE_DB_IMAGE)) docker(['image', 'rm', env.MANULATTICE_DB_IMAGE])
      releaseScratch(ownedDatabase)
    }
  }
  releaseScratch(scratch)
}
process.once('exit', cleanup)
process.once('SIGINT', () => process.exit(130))
process.once('SIGTERM', () => process.exit(143))
const bad = join(secrets, 'invalid-fixture')
const repeat = join(secrets, 'repeat-fixture')
mkdirSync(bad, { mode: 0o700 })
mkdirSync(repeat, { mode: 0o700 })
const values = Object.fromEntries(['db-ops', 'db-migrate', 'db-app', 'bootstrap-password']
  .map(name => [name, randomBytes(24).toString('base64url')]))
for (const [name, value] of Object.entries(values)) {
  // Docker bind mounts retain the file mode. The private parent protects host access.
  writeFileSync(join(secrets, name), value, { mode: 0o444 })
  const invalid = name === 'db-migrate' || name === 'bootstrap-password'
  writeFileSync(join(bad, name), invalid ? randomBytes(24).toString('base64url') : value, { mode: 0o444 })
  writeFileSync(join(repeat, name), name === 'bootstrap-password' ? randomBytes(24).toString('base64url') : value,
    { mode: 0o444 })
}

const env = {
  ...baseEnv,
  MANULATTICE_SECRET_DIR: secrets,
  MANULATTICE_PORT: String(port),
  MANULATTICE_COOKIE_SECURE: 'false',
  MANULATTICE_DB_IMAGE: preparedDatabaseRef || databaseReference(),
  MANULATTICE_API_IMAGE: imagesMode ? process.env.MANULATTICE_API_IMAGE : `manulattice-api:${project}`,
  MANULATTICE_WEB_IMAGE: imagesMode ? process.env.MANULATTICE_WEB_IMAGE : `manulattice-web:${project}`,
}
assert.ok(env.MANULATTICE_API_IMAGE && env.MANULATTICE_WEB_IMAGE, 'Set API and Web candidate references for --images')
const composeArgs = ['compose', '--project-name', project, '-f', 'compose.yaml', '-f',
  imagesMode ? 'deploy/compose/compose.images.yaml' : 'deploy/compose/compose.source.yaml']
if (agentMode) {
  env.MANULATTICE_AGENT_TOKEN = randomBytes(32).toString('base64url')
  env.MANULATTICE_AGENT_IMAGE = imagesMode ? process.env.MANULATTICE_AGENT_IMAGE : `manulattice-agent:${project}`
  assert.ok(env.MANULATTICE_AGENT_IMAGE, 'Set the Agent candidate reference for --images')
  composeArgs.push('-f', 'deploy/compose/compose.agent.yaml')
  if (!imagesMode) composeArgs.push('-f', 'deploy/compose/compose.agent.source.yaml')
  if (agentMode === '--agent-stub') {
    env.LLM_API_KEY = 'isolated-synthetic-provider-token'
    env.MANULATTICE_MODEL_ENDPOINT = 'http://model-fixture:8001/v1/chat/completions'
    env.MANULATTICE_MODEL_NAME = 'synthetic-model'
    env.MANULATTICE_MODEL_TARIFF = JSON.stringify({ model: 'synthetic-model', currency: 'USD',
      source: 'Synthetic fixture', asOf: '2026-12-10', input: '2', cachedInput: '0.5', output: '4' })
    composeArgs.push('-f', 'deploy/compose/compose.agent.fixture.yaml')
  } else {
    assert.ok(env.MANULATTICE_MODEL_ENDPOINT && env.MANULATTICE_MODEL_NAME && modelKey?.trim(),
      'Configure MANULATTICE_MODEL_ENDPOINT, MANULATTICE_MODEL_NAME and LLM_API_KEY in .env for real acceptance')
    env.LLM_API_KEY = modelKey
  }
}

if (process.env.MANULATTICE_VERIFY_COMPOSE_OVERRIDE) {
  composeArgs.push('-f', process.env.MANULATTICE_VERIFY_COMPOSE_OVERRIDE)
}

function docker(args, { capture = false, environment = env, expectedFailure = false, input, stdoutOnly = false } = {}) {
  const result = spawnSync('docker', args, {
    cwd: root, env: environment, encoding: 'utf8', input, stdio: capture ? 'pipe' : 'inherit',
  })
  if (result.error) throw result.error
  if (expectedFailure) {
    assert.ok(result.status > 0, `Expected failure from docker ${args.join(' ')}`)
  } else {
    assert.equal(result.status, 0, result.stderr || `docker ${args.join(' ')}`)
  }
  return stdoutOnly ? result.stdout.trim() : capture ? result.stdout.trim() + '\n' + result.stderr.trim() : ''
}

function compose(args, options) {
  return docker([...composeArgs, ...args], options)
}

const existing = docker(['ps', '-a', '-q', '--filter', 'label=com.docker.compose.project=' + project], { capture: true })
assert.equal(existing.trim(), '', 'The verification project must start without containers')
const volumes = docker(['volume', 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + project], { capture: true })
assert.equal(volumes.trim(), '', 'The verification project must start without volumes')
const output = { capture: true, stdoutOnly: true }
const config = JSON.parse(compose(['config', '--format', 'json'], output))
checkIsolation(project, config, docker(['volume', 'ls', '-q'], output).split(/\r?\n/),
  docker(['network', 'ls', '--format', '{{.Name}}'], output).split(/\r?\n/))
const existingTags = docker(['image', 'ls', '--format', '{{.Repository}}:{{.Tag}}'], output).split(/\r?\n/)
if (!imagesMode) assert.ok(!existingTags.some(tag => tag.endsWith(':' + project)), 'Verification tag already exists')

const url = 'http://127.0.0.1:' + port
console.log(`Isolated project ${project}; environment ${url}`)
try {
  const database = preparedDatabaseRef
    ? requireDatabase(preparedDatabaseRef, preparedDatabaseId)
    : prepareDatabase(env.MANULATTICE_DB_IMAGE, directory => { ownedDatabase = directory })
  console.log(formatVerifiedImageIdentity('DB', database.imageId + ' ' + database.platform))
  if (imagesMode) {
    // Inspect the exact supplied reference, but do not echo caller-supplied environment values.
    function reportCandidate(role, ref) {
      const identity = docker(['image', 'inspect', '--format', '{{.Id}} {{.Os}}/{{.Architecture}}', ref], { capture: true }).trim()
      console.log(formatVerifiedImageIdentity(role, identity))
    }
    reportCandidate('API', env.MANULATTICE_API_IMAGE)
    reportCandidate('Web', env.MANULATTICE_WEB_IMAGE)
    if (agentMode) reportCandidate('Agent', env.MANULATTICE_AGENT_IMAGE)
  } else {
    const python = process.platform === 'win32' ? 'python' : 'python3'
    const runtimeApk = spawnSync(python, ['-B', 'scripts/prepare_api_runtime_apk.py', '--official-fetch-if-absent'], { cwd: root, stdio: 'inherit', shell: false })
    assert.equal(runtimeApk.status, 0, 'Prepare the exact API runtime public APK before source build')
    buildStarted = true
    compose(['build', 'api', 'web', ...(agentMode ? ['agent'] : [])])
  }
  stackStarted = true
  compose(['up', '-d', '--no-build', '--wait', '--wait-timeout', '180'])
  const web = compose(['ps', '-q', 'web'], { capture: true }).trim()
  assert.equal(docker(['inspect', '-f', '{{index .Config.Labels "com.docker.compose.project"}}', web],
    { capture: true }).trim(), project)
  assert.equal(compose(['port', 'web', '8080'], { capture: true }).trim(), '127.0.0.1:' + port)
  const expectedWebImage = docker(['image', 'inspect', '--format', '{{.Id}}', env.MANULATTICE_WEB_IMAGE],
    { capture: true }).trim()
  assert.equal(docker(['inspect', '--format', '{{.Image}}', web], { capture: true }).trim(), expectedWebImage)
  const verificationDirectory = join(scratch, 'artifacts')
  mkdirSync(verificationDirectory, { recursive: true })
  const webSbom = join(verificationDirectory, 'web-production.spdx.json')
  docker(['cp', `${web}:/usr/share/licenses/manulattice/web-production.spdx.json`, webSbom])
  console.log(`Verified ${verifyWebProductionSbomFile(webSbom, join(root, 'web', 'package-lock.json'))} required Web production lock entries.`)
  const webLock = JSON.parse(readFileSync(join(root, 'web', 'package-lock.json'), 'utf8'))
  const devtoolsApiVersion = webLock.packages['node_modules/@vue/devtools-api']?.version
  assert.ok(devtoolsApiVersion, 'Review the Web license supplement when the dependency changes')
  const upstreamLicense = join(root, 'web', 'licenses', `vue-devtools-api-${devtoolsApiVersion}.LICENSE`)
  const packagedLicense = join(verificationDirectory, 'vue-devtools-api.LICENSE')
  docker(['cp', `${web}:/usr/share/licenses/manulattice/npm/@vue/devtools-api/LICENSE`, packagedLicense])
  assert.deepEqual(readFileSync(packagedLicense), readFileSync(upstreamLicense),
    'The exact upstream Vue Devtools API MIT text must accompany the production image')
  const db = compose(['ps', '-q', 'db'], { capture: true }).trim()
  const dbInit = compose(['ps', '-a', '-q', 'db-init'], { capture: true }).trim()
  assert.ok(db && dbInit, 'The exact DB and completed DB provisioner must be present')
  for (const container of [db, dbInit]) {
    assert.equal(docker(['inspect', '--format', '{{.Image}}', container], { capture: true }).trim(), database.imageId,
      'DB services must use the exact original-scan-passed local image')
  }
  assert.match(docker(['inspect', '-f', '{{range .Mounts}}{{.Name}}:{{.Destination}}{{end}}', db],
    { capture: true }), new RegExp(project + '_database_alpine:/var/lib/postgresql'))
  assert.equal(compose(['exec', '-T', 'db', 'psql', '-X', '-U', 'manulattice_ops', '-d', 'manulattice',
    '-Atqc', 'SELECT count(*) FROM app.factory'], { capture: true }).trim(), '0')

  const init = ['run', '--rm', '--no-deps']
  const east = [...init, 'bootstrap', 'bootstrap', 'east', '东厂', 'Asia/Shanghai', 'east-admin']
  const west = [...init, 'bootstrap', 'bootstrap', 'west', '西厂', 'Asia/Shanghai', 'west-admin']
  const offset = 12 - new Date().getUTCHours()
  const productionZone = offset === 0 ? 'UTC' : 'Etc/GMT' + (offset > 0 ? '-' : '+') + Math.abs(offset)
  const production = [...init, 'bootstrap', 'bootstrap', 'manufacture', '生产样板厂', productionZone, 'manufacture-admin']
  const invalid = { ...env, MANULATTICE_SECRET_DIR: bad }
  assert.match(compose([...init, 'db-init'], { capture: true }), /credentials verified/)
  assert.match(compose([...init, 'db-init'], { capture: true, expectedFailure: true, environment: invalid }),
    /password authentication failed/)
  assert.match(compose([...init, 'migrate'], { capture: true, expectedFailure: true, environment: invalid }),
    /password authentication failed/)
  assert.match(compose(east, { capture: true }), /Initialized: east/)
  assert.match(compose(west, { capture: true }), /Initialized: west/)
  assert.match(compose(production, { capture: true }), /Initialized: manufacture/)

  assert.match(compose(east, { capture: true, environment: { ...env, MANULATTICE_SECRET_DIR: repeat } }),
    /Already initialized: east/)
  assert.match(compose([...init, 'bootstrap', 'bootstrap', 'east', '更名东厂', 'Asia/Shanghai', 'east-admin'],
    { capture: true, expectedFailure: true }), /different initialization parameters/)

  if (coldReadinessOnly) {
    console.log('Free readiness-only verification; browser and model evaluation are not repeated.')
  } else if (evaluation) {
    const fixture = readFileSync(join(root, 'agent', 'evaluation', 'agent-eval-fixture.sql'), 'utf8')
    compose(['exec', '-T', 'db', 'psql', '-X', '-U', 'manulattice_ops', '-d', 'manulattice', '-v', 'ON_ERROR_STOP=1', '-f', '-'],
      { capture: true, input: fixture })
    await evaluateInvestigations({ root, url, project, compose, docker, liveModels, env, scratch,
      password: values['bootstrap-password'], resumeBaseline, targetedRegression })
  } else {
    const results = join(verificationDirectory, 'browser')
    const browser = spawnSync(process.execPath, ['node_modules/@playwright/test/cli.js', 'test', '--output', results], {
      cwd: join(root, 'web'), stdio: 'inherit', env: {
        ...baseEnv,
        MANULATTICE_E2E_URL: url,
        MANULATTICE_E2E_ADMIN_PASSWORD: values['bootstrap-password'],
        MANULATTICE_E2E_AGENT: agentMode === '--agent-model' ? 'real' : agentMode === '--agent-stub' ? 'stub' : '',
      },
    })
    if (browser.error) throw browser.error
    assert.equal(browser.status, 0, 'Browser acceptance failed')
  }

  // Verify the production health gate with a target-owned non-production API
  // interruption, not a CSRF/login probe as a recurring container health check.
  // A runtime stop is deliberate here: Compose dependency restart behavior is
  // separately tested by the explicitly changed synthetic configuration below.
  if (coldReadinessOnly || (imagesMode && requestedAgent === '--agent-stub' && !evaluation)) {
    const api = compose(['ps', '-q', 'api'], { capture: true }).trim()
    const currentWeb = compose(['ps', '-q', 'web'], { capture: true }).trim()
    const state = id => JSON.parse(docker(['inspect','--format','{{json .State}}',id], output))
    for (const id of [api,currentWeb]) assert.equal(docker(['inspect','--format','{{index .Config.Labels "com.docker.compose.project"}}',id],output),project)
    const ports=JSON.parse(docker(['inspect','--format','{{json .NetworkSettings.Ports}}',currentWeb],output))
    assert.ok(!ports?.['8081/tcp']?.length, 'Internal Web readiness must not publish a host port')
    const localReady=()=>docker(['exec',currentWeb,'wget','-q','-O','-','http://127.0.0.1:8081/ready'],output)
    assert.equal(JSON.parse(localReady()).status,'UP')
    const initial=state(currentWeb)
    assert.equal(initial.Health?.Status,'healthy')
    const publicInternal=await fetch(url+'/internal/ready',{signal:AbortSignal.timeout(5000)})
    assert.equal(publicInternal.status,404);await publicInternal.body?.cancel()
    docker(['stop',api])
    const staticDuringDown=await fetch(url+'/',{signal:AbortSignal.timeout(5000)})
    assert.equal(staticDuringDown.status,200,'Static Web must remain independently reachable')
    await staticDuringDown.body?.cancel()
    const unavailable=docker(['exec',currentWeb,'wget','-S','-O','/dev/null','http://127.0.0.1:8081/ready'],{capture:true,expectedFailure:true})
    const dynamicFailure=unavailable.match(/HTTP\/1\.[01]\s+(50[234])\b/)
    assert.ok(dynamicFailure,'Expected an actual gateway/unavailable HTTP response from the live private readiness listener')
    const until=Date.now()+65000
    let unhealthy
    do {
      unhealthy=state(currentWeb).Health
      if(unhealthy?.Status==='unhealthy')break
      await new Promise(resolve=>setTimeout(resolve,1000))
    } while(Date.now()<until)
    assert.equal(unhealthy?.Status,'unhealthy','Web health must observe repeated actual API-readiness failures')
    assert.ok(unhealthy.Log?.some(row=>row.ExitCode!==0),'Expected actual failing health probe')
    console.log('Actual API down: static SPA 200, private dynamic readiness '+dynamicFailure[1]+', Web unhealthy.')
    const alternate={...env,MANULATTICE_MODEL_NAME:'synthetic-cold-recovery-alternate',
      MANULATTICE_MODEL_TARIFF:JSON.stringify({model:'synthetic-cold-recovery-alternate',currency:'USD',source:'Synthetic readiness test',asOf:'2026-12-10',input:'2',cachedInput:'0.5',output:'4'})}
    // A Compose-controlled dependency change must refresh Web's process and
    // upstream connections. The alternate provider remains the same local stub.
    compose(['up','-d','--no-build','--wait','--wait-timeout','90'],{environment:alternate})
    const apiAfter=compose(['ps','-q','api'],{capture:true}).trim()
    const webAfter=compose(['ps','-q','web'],{capture:true}).trim()
    assert.notEqual(apiAfter,api,'Expected actual API replacement after explicit configuration change')
    const healthy=state(webAfter)
    assert.equal(healthy.Health?.Status,'healthy')
    assert.notEqual(healthy.StartedAt,initial.StartedAt,'Compose dependency update must refresh Web process')
    assert.equal(JSON.parse(docker(['exec',webAfter,'wget','-q','-O','-','http://127.0.0.1:8081/ready'],output)).status,'UP')
    const active=await fetch(url+'/api/v1/session/csrf',{signal:AbortSignal.timeout(5000)})
    assert.equal(active.status,200,'Recovered Web must reach real API through public route');await active.body?.cancel()
    console.log('Actual Compose dependency replacement refreshed Web; dynamic readiness and public CSRF succeeded.')
  }

  compose(['up', '-d', '--no-deps', '--force-recreate', '--wait', '--wait-timeout', '90', 'db'])
  compose(['up', '-d', '--wait', '--wait-timeout', '90'])
  assert.equal(compose(['exec', '-T', 'db', 'psql', '-X', '-U', 'manulattice_ops', '-d', 'manulattice',
    '-Atqc', 'SELECT count(*) FROM app.installation'], { capture: true }).trim(), '3')
  const current = await fetch(url + '/api/v1/session/csrf', { signal: AbortSignal.timeout(5000) })
  assert.equal(current.status, 200)
  await current.body?.cancel()
  console.log(`${imagesMode ? 'Image' : 'Source'} installation, cold-start and ${coldReadinessOnly ? 'Web readiness' : evaluation ? 'Agent evaluation' : 'browser acceptance'} passed.`)
} finally {
  process.off('exit', cleanup)
  cleanup()
}
