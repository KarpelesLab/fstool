import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Fstool, parseSize, sortEntries, partitionTypes, defaultPartitionType } from '../src/fstool.js'

class WorkerMock {
  messages = []
  terminated = false

  postMessage(message) {
    this.messages.push(message)
  }

  terminate() {
    this.terminated = true
  }

  reply(index, data) {
    this.onmessage({ data: { id: this.messages[index].id, ...data } })
  }
}

function createClient(t, worker = WorkerMock) {
  const previous = globalThis.Worker
  globalThis.Worker = worker
  t.after(() => { globalThis.Worker = previous })
  return new Fstool()
}

test('a constructor error becomes an actionable rejection', async (t) => {
  const client = createClient(t, class {
    constructor() { throw new Error('workers disabled') }
  })
  await assert.rejects(client.targets(), /workers disabled/)
})

for (const event of ['onerror', 'onmessageerror']) {
  test(`${event} rejects pending and future requests`, { timeout: 2000 }, async (t) => {
    const client = createClient(t)
    const pending = [client.targets(), client.list('/')]
    client.worker[event]({ message: 'module import failed' })
    const expected = event === 'onerror' ? /module import failed/ : /decoded/
    await Promise.all(pending.map((p) => assert.rejects(p, expected)))
    await assert.rejects(client.open(), expected)
    assert.equal(client.worker.messages.length, 2)
    assert.equal(client.worker.terminated, true)
    assert.equal(client.pending.size, 0)
  })
}

test('bad transfers and command failures allow later calls', async (t) => {
  const client = createClient(t)
  const worker = client.worker
  worker.postMessage = () => { throw new Error('detached buffer') }
  await assert.rejects(client.load(new ArrayBuffer(0)), /detached/)
  assert.equal(client.pending.size, 0)
  delete worker.postMessage
  const image = client.open()
  const targets = client.targets()
  worker.reply(1, { ok: true, result: ['tar'] })
  worker.reply(0, { ok: false, error: 'no image' })
  await assert.rejects(image, /no image/)
  assert.deepEqual(await targets, ['tar'])
  const clear = client.unload()
  assert.equal(worker.messages[2].cmd, 'unload')
  worker.reply(2, { ok: true })
  await clear
  assert.equal(client.pending.size, 0)
})

test('size fields distinguish decimal units from binary and reject invalid counts', () => {
  for (const s of ['2M', '2MiB', ' 2 mib ']) assert.equal(parseSize(s), 2 << 20)
  assert.equal(parseSize('2MB'), 2000000)
  assert.equal(parseSize('1.5KiB'), 1536)
  assert.equal(parseSize('77'), 77)
  for (const s of ['0', 'bad', '4ib', '-1', '0.01B', '2147483648TiB']) {
    assert.equal(parseSize(s), null, s)
  }
})

test('tree and editor hide directory self and parent links', () => {
  const entries = ['..', '.', 'z', 'a'].map((name) => ({ name, kind: 'dir' }))
  entries.unshift({ name: 'first', kind: 'file' })
  assert.deepEqual(sortEntries(entries).map((e) => e.name), ['a', 'z', 'first'])
  assert.equal(entries.length, 5)
})

test('automatic partition types are available for the selected table', () => {
  assert.equal(defaultPartitionType('gpt', 'apfs'), 'apfs')
  assert.equal(defaultPartitionType('mbr', 'apfs'), null)
  assert.equal(defaultPartitionType('gpt', 'exfat'), 'msdata')
  assert.equal(defaultPartitionType('mbr', 'fat16'), '0x0e')
  assert.equal(defaultPartitionType('gpt', 'fat16'), 'msdata')
  for (const table of ['mbr', 'gpt']) {
    const ids = partitionTypes(table).map((t) => t.id)
    for (const fs of ['fat12', 'fat16', 'fat32', 'exfat', 'ntfs', 'ext4', 'hfs', 'hfs+']) {
      assert.ok(ids.includes(defaultPartitionType(table, fs)))
    }
    assert.equal(ids.includes('bios-boot'), table === 'gpt')
    assert.equal(ids.includes('apfs'), table === 'gpt')
  }
})
