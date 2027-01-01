// Exercise the worker against the generated bundler bindings. Node supplies
// WebAssembly and structuredClone. Only the worker transport is simulated.
import assert from 'node:assert/strict'

let response
globalThis.self = {
  postMessage(message, transfer = []) {
    response = structuredClone(message, { transfer })
  },
}
await import('../src/fstool.worker.js')

let seq = 0
function call(cmd, args = {}) {
  response = undefined
  const id = ++seq
  self.onmessage({ data: { id, cmd, args } })
  assert.equal(response?.id, id, cmd)
  if (!response.ok) throw new Error(response.error)
  return response.result
}

const size = 8 << 20
const path = '/example'
const bytes = new TextEncoder().encode('from the worker')
assert.equal(call('newFilesystem', { fsType: 'ext4', size }).size, size)
call('wsAddFile', { path, bytes: bytes.buffer })
assert.throws(() => call('wsAddFile', { path, bytes: new Uint8Array(size * 2).fill(0xa5).buffer }))
assert.deepEqual(call('wsRead', { path }), bytes)
const image = call('wsExport')
assert.equal(image.length, size)
call('wsClose')
call('load', { buffer: image.buffer })
call('open')
assert.deepEqual(call('read', { path }), bytes)
const tar = call('convert', { target: 'tar' })
call('load', { buffer: tar.buffer })
assert.equal(call('open').kind, 'tar')
assert.deepEqual(call('read', { path }), bytes)
call('unload')
assert.throws(() => call('open'), /no file loaded/)
console.log('Wasm worker round trip passed')

call('newDisk', { size: 16 << 20, table: 'gpt' })
const { index, info } = call('addPartition', { kind: 'apfs', fsType: 'apfs', name: 'Work' })
assert.equal(index, 1)
assert.equal(info.open_editable, true)
call('wsAddFile', { path, bytes: bytes.buffer })
const disk = call('wsExport')
call('wsClose')
call('load', { buffer: disk.buffer })
call('editLoaded')
call('openPartition', { index })
assert.deepEqual(call('wsRead', { path }), bytes)
call('wsAddFile', { path, bytes: new Uint8Array([1, 2]).buffer })
assert.deepEqual(call('wsRead', { path }), new Uint8Array([1, 2]))
call('wsClose')
call('unload')
console.log('Wasm APFS partition round trip passed')
