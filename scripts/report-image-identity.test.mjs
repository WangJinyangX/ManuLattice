import test from 'node:test'
import assert from 'node:assert/strict'
import { formatVerifiedImageIdentity } from './report-image-identity.mjs'

const identity = 'sha256:' + 'a'.repeat(64) + ' linux/amd64'

test('reports the fixed role and actual Docker image identity for every service', () => {
  for (const role of ['DB', 'API', 'Web', 'Agent']) {
    assert.equal(formatVerifiedImageIdentity(role, identity), 'Verified ' + role + ' image: ' + identity)
  }
})

test('does not reflect an image reference, unexpected metadata or role in errors', () => {
  const unwanted = 'untrusted-image-reference:fixture'
  const cases = [
    ['API', unwanted],
    ['API', identity + '\n' + unwanted],
    ['API', identity + '\n'],
    ['API', 'sha256:abc linux/amd64'],
    [unwanted, identity],
    ['API', undefined],
  ]
  for (const args of cases) {
    assert.throws(() => formatVerifiedImageIdentity(...args), error =>
      error.message === 'Unexpected verified image identity' && !error.message.includes(unwanted))
  }
})
