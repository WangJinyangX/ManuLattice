import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, rmSync } from 'node:fs'

export function checkIsolation(project, config, existingVolumes, existingNetworks) {
  assert.deepEqual(Object.keys(config.volumes), ['database_alpine'])
  for (const [kind, existing] of [['volumes', existingVolumes], ['networks', existingNetworks]]) {
    for (const [key, resource] of Object.entries(config[kind])) {
      const name = project + '_' + key
      assert.ok(resource.name === name && !resource.external && !resource.driver_opts,
        'Verification requires project-local resources')
      assert.ok(!existing.includes(name), 'Verification resource already exists')
    }
  }
  const mounts = config.services.db.volumes
  assert.equal(mounts.length, 1)
  assert.equal(mounts[0].type, 'volume')
  assert.equal(mounts[0].source, 'database_alpine')
  assert.equal(mounts[0].target, '/var/lib/postgresql')
}

// Only called for the private directory returned by mkdtemp for this run.
export function releaseScratch(directory) {
  if (process.platform === 'win32') {
    execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
      "$ErrorActionPreference='Stop'; Add-Type -AssemblyName Microsoft.VisualBasic; " +
      '[Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($env:ML_SCRATCH, "OnlyErrorDialogs", "SendToRecycleBin", "ThrowException")'],
    { env: { ...process.env, ML_SCRATCH: directory }, windowsHide: true })
  } else {
    rmSync(directory, { recursive: true })
  }
  assert.ok(!existsSync(directory), 'Verification directory still present')
}
