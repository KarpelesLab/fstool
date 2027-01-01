import { test } from 'node:test'
import assert from 'node:assert/strict'
import { addEntries, removeEntry, manifest, droppedEntries, runWorker } from '../src/pack.js'
import { FileIO, MemoryOutput, MEMORY_LIMIT } from '../src/file-io.js'

test('folder imports preserve relative paths, empty files and timestamps', () => {
  const file = { size: 0, lastModified: 1_689_123_456_123 }
  const items = addEntries(new Map(), '', [
    { path: 'samples/day1/zero', file },
    { path: 'samples/empty', file: null },
    { path: 'samples2', file },
  ])
  const nested = addEntries(items, '/samples', [{ path: 'a.txt', file }])
  assert.deepEqual(manifest(nested), [
    { path: '/samples' },
    { path: '/samples/day1' },
    { path: '/samples/day1/zero', size: 0, mtime: 1689123456 },
    { path: '/samples/empty' },
    { path: '/samples2', size: 0, mtime: 1689123456 },
    { path: '/samples/a.txt', size: 0, mtime: 1689123456 },
  ])
  assert.deepEqual([...removeEntry(nested, '/samples').keys()], ['/samples2'])
  assert.equal(items.size, 5)
})

test('a conflicting batch leaves the previous selection intact', () => {
  const file = new File(['first'], 'example')
  const current = addEntries(new Map(), '', [{ path: 'a/b', file }])
  for (const path of ['a', 'a/b', 'a/b/c', 'one/../two', './bad', 'a//b', '/abs', 'a\\b']) {
    assert.throws(() => addEntries(current, '', [{ path: 'new', file }, { path, file }]))
    assert.equal(current.get('/a/b'), file)
    assert.equal(current.size, 2)
  }
})

test('directory drops drain every batch and keep empty directories', async () => {
  const file = new File(['test'], 'last.txt')
  const batches = [[{
    name: 'empty', isDirectory: true, createReader: () => ({ readEntries: (ok) => ok([]) }),
  }], [{ name: file.name, isFile: true, file: (ok) => ok(file) }], []]
  const root = {
    isDirectory: true, name: 'top',
    createReader: () => ({ readEntries: (ok) => ok(batches.shift()) }),
  }
  assert.deepEqual(await droppedEntries({ items: [{ webkitGetAsEntry: () => root }] }), [
    { path: 'top', file: null }, { path: 'top/empty', file: null }, { path: 'top/last.txt', file },
  ])
  assert.equal(batches.length, 0)
})

test('cancelling a folder scan stops before reading the next batch', async () => {
  const controller = new AbortController()
  let batches = 0
  const root = {
    isDirectory: true, name: 'folder',
    createReader: () => ({
      readEntries(ok) {
        batches++
        ok([{ name: 'first', isFile: true, file(done) { controller.abort(); done({}) } }])
      },
    }),
  }
  await assert.rejects(droppedEntries({ items: [{ webkitGetAsEntry: () => root }] }, controller.signal),
    { name: 'AbortError' })
  assert.equal(batches, 1)
})

test('high offsets, small header reads and sequential file slices remain bounded', () => {
  const offset = 2 ** 33 + 7
  const slices = []
  const file = {
    slice(start, end) {
      slices.push([start, end])
      return new Uint8Array(end - start).fill(slices.length).buffer
    },
  }
  const io = new FileIO([file], null, null, { readAsArrayBuffer: (b) => b })
  const buf = new Uint8Array(512)
  io.readAt(0, offset, buf)
  io.readAt(0, offset + 512, buf)
  assert.equal(slices.length, 1)
  assert.equal(buf[0], 1)
  io.readAt(0, slices[0][1], buf)
  assert.equal(buf[0], 2)
  assert.equal(slices[0][0], offset)
  assert.ok(slices.every(([start, end]) => end - start <= 4 * 1024 * 1024))
})

test('output supports patches across pages, sparse gaps and bounded fallback storage', async () => {
  const output = new MemoryOutput()
  const start = (1 << 20) - 1
  const io = new FileIO([], output, null, {})
  io.writeAt(start, Uint8Array.of(1, 2, 3))
  io.writeAt(start + 1, Uint8Array.of(9))
  const buf = new Uint8Array(4)
  io.readAt(-1, start - 1, buf)
  assert.deepEqual(buf, Uint8Array.of(0, 1, 9, 3))
  const blob = output.blob(start + 2)
  assert.deepEqual(new Uint8Array(await blob.slice(-2).arrayBuffer()), Uint8Array.of(1, 9))
  assert.throws(() => io.resize(MEMORY_LIMIT + 1), /exceeds/)
  assert.match(io.failure, /256 MiB/)
})

test('short disk transfers are retried and quota failures cannot publish a partial file', () => {
  const data = new Uint8Array(16)
  const output = {
    write(buf, { at }) {
      if (at >= data.length) throw new DOMException('', 'QuotaExceededError')
      data[at] = buf[0]
      return 1
    },
    read(buf, { at }) { buf[0] = data[at]; return 1 },
  }
  const io = new FileIO([], output, null, {})
  io.writeAt(10, Uint8Array.of(1, 2, 3))
  const dest = new Uint8Array(3)
  io.readAt(-1, 10, dest)
  assert.deepEqual(dest, Uint8Array.of(1, 2, 3))
  io.writeAt(15, dest)
  assert.throws(() => io.resize(18), /storage is full/)
  assert.match(io.failure, /storage is full/)
})

test('cancelling a repack terminates only the job worker', async (t) => {
  const previous = globalThis.Worker
  t.after(() => { globalThis.Worker = previous })
  let terminated = false
  globalThis.Worker = class {
    postMessage() { this.onmessage({ data: { progress: { read: 10 } } }) }
    terminate() { terminated = true }
  }
  const abort = new AbortController()
  const updates = []
  const job = runWorker({}, abort.signal, (p) => updates.push(p))
  abort.abort()
  await assert.rejects(job, { name: 'AbortError' })
  assert.deepEqual(updates, [{ read: 10 }])
  assert.ok(terminated)
})

test('small contiguous output writes and header patches share a disk transfer', () => {
  const batches = []
  const output = {
    write(buf, { at }) { batches.push([at, [...buf]]); return buf.length },
    truncate() {},
  }
  const io = new FileIO([], output, null, {})
  io.writeAt(10, Uint8Array.of(0, 1))
  io.writeAt(12, Uint8Array.of(2, 3))
  io.writeAt(10, Uint8Array.of(4))
  io.writeAt(0, Uint8Array.of(5))
  io.resize(14)
  assert.deepEqual(batches, [[10, [4, 1, 2, 3]], [0, [5]]])
})
