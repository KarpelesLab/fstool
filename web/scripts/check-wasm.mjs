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
async function call(cmd, args = {}) {
  response = undefined
  const id = ++seq
  await self.onmessage({ data: { id, cmd, args } })
  assert.equal(response?.id, id, cmd)
  if (!response.ok) throw new Error(response.error)
  return response.result
}

const size = 8 << 20
const path = '/example'
const bytes = new TextEncoder().encode('from the worker')
assert.equal((await call('newFilesystem', { fsType: 'ext4', size })).size, size)
await call('wsAddFile', { path, bytes: bytes.buffer })
await assert.rejects(call('wsAddFile', { path, bytes: new Uint8Array(size * 2).fill(0xa5).buffer }))
assert.deepEqual(await call('wsRead', { path }), bytes)
const image = await call('wsExport')
assert.equal(image.length, size)
await call('wsClose')
await call('load', { buffer: image.buffer })
await call('open')
assert.deepEqual(await call('read', { path }), bytes)
const tar = await call('convert', { target: 'tar' })
await call('load', { buffer: tar.buffer })
assert.equal((await call('open')).kind, 'tar')
assert.deepEqual(await call('read', { path }), bytes)
await call('unload')
await assert.rejects(call('open'), /no file loaded/)
console.log('Wasm worker round trip passed')

await call('newDisk', { size: 16 << 20, table: 'gpt' })
const { index, info } = await call('addPartition', { kind: 'apfs', fsType: 'apfs', name: 'Work' })
assert.equal(index, 1)
assert.equal(info.open_editable, true)
await call('wsAddFile', { path, bytes: bytes.buffer })
const disk = await call('wsExport')
await call('wsClose')
await call('load', { buffer: disk.buffer })
await call('editLoaded')
await call('openPartition', { index })
assert.deepEqual(await call('wsRead', { path }), bytes)
await call('wsAddFile', { path, bytes: new Uint8Array([1, 2]).buffer })
assert.deepEqual(await call('wsRead', { path }), new Uint8Array([1, 2]))
await call('wsClose')
await call('unload')
console.log('Wasm APFS partition round trip passed')

// The file worker receives File objects, never their full byte arrays.
// Supply only slice() so a whole-file load cannot accidentally pass.
const { FileIO, MemoryOutput } = await import('../src/file-io.js')
const { filePartitions, packFiles } = await import('../src/wasm/fstool.js')
const reader = { readAsArrayBuffer: (slice) => slice }
function input(data) {
  return {
    size: data.length,
    slice(start, end) {
      assert.ok(end - start <= 4 * 1024 * 1024)
      return data.slice(start, end).buffer
    },
  }
}
async function pack(files, job) {
  const output = new MemoryOutput()
  const io = new FileIO(files, output, null, reader)
  const size = packFiles(io, JSON.stringify(job))
  io.resize(size)
  return new Uint8Array(await output.blob(size).arrayBuffer())
}
const single = [{ path, size: bytes.length }]
const entries = [{ path: '/dir' }, { path: '/dir/data.txt', size: bytes.length }, { path: '/empty', size: 0 }]
const staged = [null, input(bytes), input(new Uint8Array())]
for (const { id: target } of (await call('targets')).filter((t) => t.streaming)) {
  const flat = target === 'ar'
  const out = flat
    ? await pack([input(bytes)], { target, entries: single })
    : await pack(staged, { target, entries })
  await call('load', { buffer: out.buffer })
  await call('open')
  assert.deepEqual(await call('read', { path: flat ? path : '/dir/data.txt' }), bytes, target)
  await call('unload')
}
for (const target of ['iso', 'zip']) {
  const out = await pack([], { target, entries: [] })
  await call('load', { buffer: out.buffer })
  await call('open')
  assert.deepEqual((await call('list', { path: '/' })).filter((e) => !['.', '..'].includes(e.name)), [])
  await call('unload')
}

const zip = await pack(staged, { target: 'zip', storeZip: true, entries })
assert.equal(zip[8], 0)
const iso = await pack([input(zip)], { target: 'iso', volumeId: 'EXAMPLE', sourceSize: zip.length })
assert.equal(new TextDecoder().decode(iso.subarray(32808, 32815)), 'EXAMPLE')
for (const data of [iso, await pack(staged, { target: 'tar.gz', entries })]) {
  const out = await pack([input(data)], { target: 'zip', sourceSize: data.length })
  await call('load', { buffer: out.buffer })
  await call('open')
  assert.deepEqual(await call('read', { path: '/dir/data.txt' }), bytes)
  await call('unload')
}
const parts = JSON.parse(filePartitions(new FileIO([input(disk)], null, null, reader), disk.length))
assert.equal(parts[0].index, 1)
const partition = await pack([input(disk)], { target: 'tar', sourceSize: disk.length, partition: 1 })
await call('load', { buffer: partition.buffer })
await call('open')
assert.deepEqual(await call('read', { path }), bytes)
await call('unload')
await assert.rejects(pack([input(disk)], { target: 'zip', sourceSize: disk.length }), /partition/)
await assert.rejects(pack([input(bytes)], { target: 'zip', entries: [{ path, size: 99 }] }), /Short read/)
await assert.rejects(pack([null], { target: 'iso', entries: [{ path, size: 2 ** 32 }] }), /UDF/)

// A ZIP64 writer must emit its local header before it starts consuming
// the file. Stop at the first slice so CI need not copy several GiB.
const large = 2 ** 32 + 17
const streaming = new FileIO([{
  slice() { throw new Error('first ZIP64 read') },
}], new MemoryOutput(), null, reader)
assert.throws(() => packFiles(streaming, JSON.stringify({
  target: 'zip', entries: [{ path, size: large }],
})), /first ZIP64 read/)
assert.ok(streaming.written > 0, 'ZIP must start writing before reading the whole file')
const header = new Uint8Array(streaming.written)
streaming.readAt(-1, 0, header)
assert.equal(new DataView(header.buffer).getUint32(22, true), 0xffffffff)
console.log('File-backed creation and repack round trips passed')
