import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const compose=readFileSync(new URL('../compose.yaml',import.meta.url),'utf8')
const nginx=readFileSync(new URL('../web/nginx.conf',import.meta.url),'utf8')
const verifier=readFileSync(new URL('./verify-source.mjs',import.meta.url),'utf8')

test('Web health checks both SPA and API readiness through a container-only port',()=>{
  const web=compose.split('\n  web:\n')[1].split('\nnetworks:')[0]
  assert.match(web,/127\.0\.0\.1:\$\{MANULATTICE_PORT:-8085\}:8080/)
  const portBlock=web.split('    ports:\n')[1].split('    networks:')[0]
  assert.doesNotMatch(portBlock,/8081/)
  assert.match(web,/healthcheck:[\s\S]*CMD-SHELL.*http:\/\/127\.0\.0\.1:8080\/ && wget -q -O \/dev\/null http:\/\/127\.0\.0\.1:8081\/ready/)
  assert.match(web,/depends_on:[\s\S]*api:[\s\S]*condition: service_healthy[\s\S]*restart: true/)
  assert.doesNotMatch(web,/restart: (?:always|unless-stopped|on-failure)/)
})

test('Nginx public server retains existing internal denial; readiness listener is loopback only',()=>{
  const servers=nginx.split(/\nserver \{/).slice(1)
  assert.equal(servers.length,2)
  const [publicServer,privateServer]=servers
  assert.match(publicServer,/listen 8080;/)
  assert.match(publicServer,/location ~ \^\/\(api\|internal\)\(\/\|\$\) \{ return 404; \}/)
  assert.doesNotMatch(publicServer,/location = \/ready|proxy_pass .*internal\/ready/)
  assert.match(privateServer,/listen 127\.0\.0\.1:8081;/)
  assert.doesNotMatch(privateServer,/listen 8081;|session\/csrf/)
  assert.match(privateServer,/location = \/ready \{[\s\S]*proxy_pass http:\/\/manulattice_api\/internal\/ready;/)
  assert.match(privateServer,/proxy_set_header Host api;/)
  assert.match(privateServer,/location \/ \{ return 404; \}/)
})

test('Readiness-only verifier is limited to existing images and synthetic Agent, preserving ordinary checks',()=>{
  assert.match(verifier,/if \(coldReadinessOnly\) assert\.ok\(imagesMode && requestedAgent==='--agent-stub' && !evaluation && !resumeFlag && !targetedFlag/)
  assert.match(verifier,/if \(coldReadinessOnly\) \{[\s\S]*else if \(evaluation\) \{[\s\S]*await evaluateInvestigations/)
  assert.match(verifier,/assert\.equal\(staticDuringDown.status,200/)
  assert.match(verifier,/assert\.equal\(unhealthy\?\.Status,'unhealthy'/)
  assert.match(verifier,/assert\.notEqual\(healthy.StartedAt,initial.StartedAt/)
  assert.match(verifier,/SELECT count\(\*\) FROM app.installation/)
})
