const roles = new Set(['DB', 'API', 'Web', 'Agent'])
const inspectedIdentity = /^sha256:[0-9a-f]{64} linux\/[a-z0-9_]+$/

// Logging is intentionally limited to fixed service roles and Docker's inspected identity;
// image references and other caller-provided configuration are not report fields.
export function formatVerifiedImageIdentity(role, identity) {
  if (!roles.has(role) || typeof identity !== 'string' || identity.trim() !== identity || !inspectedIdentity.test(identity)) {
    throw new Error('Unexpected verified image identity')
  }
  return `Verified ${role} image: ${identity}`
}
