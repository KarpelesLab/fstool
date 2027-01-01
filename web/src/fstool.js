// Thin client over the fstool Web Worker: an id-based request/response
// protocol wrapping postMessage in promises.

export class Fstool {
  #failure = null

  constructor() {
    this.seq = 0
    this.pending = new Map()
    try {
      this.worker = new Worker(new URL('./fstool.worker.js', import.meta.url), {
        type: 'module',
      })
    } catch (error) {
      this.#failure = error
      return
    }
    this.worker.onmessage = (e) => {
      const { id, ok, result, error } = e.data
      const p = this.pending.get(id)
      if (!p) return
      this.pending.delete(id)
      ok ? p.resolve(result) : p.reject(new Error(error))
    }
    // Without these, a worker that dies — or never finishes importing the
    // wasm — leaves every request pending forever and the UI sits on a
    // spinner with no error.
    const failAll = (msg) => {
      if (this.#failure) return
      this.#failure = new Error(msg)
      for (const p of this.pending.values()) p.reject(this.#failure)
      this.pending.clear()
      this.worker.terminate()
    }
    this.worker.onerror = (ev) => {
      ev.preventDefault?.()
      failAll(ev.message || 'the fstool worker failed to start')
    }
    this.worker.onmessageerror = () =>
      failAll('a worker reply could not be decoded')
  }

  #call(cmd, args, transfer = []) {
    if (this.#failure) return Promise.reject(this.#failure)
    const id = ++this.seq
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject })
      try {
        this.worker.postMessage({ id, cmd, args }, transfer)
      } catch (error) {
        // A failed transfer affects only this call. No reply will follow.
        this.pending.delete(id)
        reject(error)
      }
    })
  }

  // Hand the uploaded file to the worker (transferring the buffer) and probe.
  load(buffer) {
    return this.#call('load', { buffer }, [buffer])
  }
  unload() {
    return this.#call('unload')
  }
  targets() {
    return this.#call('targets')
  }
  open(part) {
    return this.#call('open', part ? { part } : {})
  }
  list(path) {
    return this.#call('list', { path })
  }
  read(path) {
    return this.#call('read', { path })
  }
  convert(target) {
    return this.#call('convert', { target })
  }

  // Authoring — build an image instead of reading one. Every workspace
  // call that changes the layout resolves with the fresh `info()`, so the
  // caller never has to follow up with a separate query.
  fsTypes() {
    return this.#call('fsTypes')
  }
  newFilesystem(fsType, size, options = '') {
    return this.#call('newFilesystem', { fsType, size, options })
  }
  newDisk(size, table) {
    return this.#call('newDisk', { size, table })
  }
  editLoaded() {
    return this.#call('editLoaded')
  }
  addPartition({ size = 0, kind, name = '', fsType = '', fsOptions = '' }) {
    return this.#call('addPartition', { size, kind, name, fsType, fsOptions })
  }
  formatPartition(index, fsType, fsOptions = '') {
    return this.#call('formatPartition', { index, fsType, fsOptions })
  }
  openPartition(index) {
    return this.#call('openPartition', { index })
  }
  wsInfo() {
    return this.#call('wsInfo')
  }
  wsList(path) {
    return this.#call('wsList', { path })
  }
  wsRead(path) {
    return this.#call('wsRead', { path })
  }
  // `bytes` is an ArrayBuffer; it is transferred, not copied.
  wsAddFile(path, bytes) {
    return this.#call('wsAddFile', { path, bytes }, [bytes])
  }
  wsMkdir(path) {
    return this.#call('wsMkdir', { path })
  }
  wsRemove(path) {
    return this.#call('wsRemove', { path })
  }
  wsExport() {
    return this.#call('wsExport')
  }
  wsClose() {
    return this.#call('wsClose')
  }
}

// Shared UI helpers -------------------------------------------------------

export function humanSize(n) {
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let i = 0
  let v = n
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024
    i++
  }
  return (i === 0 ? v : v.toFixed(v < 10 ? 2 : 1)) + ' ' + u[i]
}

// Navigation supplies its own parent control. Never present dot entries
// as removable directories or let the tree recurse into itself.
export function sortEntries(entries) {
  return entries.filter((e) => e.name !== '.' && e.name !== '..').sort(
    (a, b) =>
      (a.kind === 'dir' ? 0 : 1) - (b.kind === 'dir' ? 0 : 1) ||
      a.name.localeCompare(b.name),
  )
}

export function joinPath(dir, name) {
  return dir === '/' ? '/' + name : dir + '/' + name
}

export function baseName(name) {
  return name
    .replace(/\.(gz|xz|zst|zstd|lz4|lzma|lzo|bz2)$/i, '')
    .replace(/\.[^.]+$/, '')
}

// Use the CLI's units: M and MiB are binary, MB is decimal. The UI also
// accepts fractional quantities rounded to the nearest byte.
export function parseSize(text) {
  const m = String(text).trim().match(/^(\d+(?:\.\d+)?)\s*(b|[kmgt](?:i?b)?)?$/i)
  if (!m) return null
  const unit = (m[2] || 'b').toLowerCase()
  const base = unit.length === 2 ? 1000 : 1024
  const n = Math.round(Number(m[1]) * base ** 'bkmgt'.indexOf(unit[0]))
  return Number.isSafeInteger(n) && n > 0 ? n : null
}

export function download(bytes, filename) {
  const blob = bytes instanceof Blob ? bytes : new Blob([bytes], { type: 'application/octet-stream' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 4000)
}

// The type in the partition table and the filesystem in the partition
// are independent. Keep explicit choices (such as an EFI system partition)
// available alongside the conventional type for each filesystem.
export function partitionTypes(table) {
  const gpt = table === 'gpt'
  return [
    { id: 'linux', label: 'Linux filesystem' },
    { id: 'esp', label: 'EFI System (ESP)' },
    { id: 'msdata', label: gpt ? 'Microsoft basic data' : 'NTFS / exFAT (0x07)' },
    { id: 'swap', label: 'Linux swap' },
    ...(gpt
      ? [
          { id: 'bios-boot', label: 'BIOS boot' },
          { id: 'apfs', label: 'Apple APFS' },
          { id: '48465300-0000-11aa-aa11-00306543ecac', label: 'Apple HFS / HFS+' },
        ]
      : [
          { id: '0x01', label: 'FAT12 (0x01)' },
          { id: '0x0e', label: 'FAT16 LBA (0x0e)' },
          { id: 'fat32', label: 'FAT32 LBA (0x0c)' },
          { id: '0xaf', label: 'Apple HFS / HFS+ (0xaf)' },
        ]),
  ]
}

export function defaultPartitionType(table, fs) {
  if (fs === 'apfs') return table === 'gpt' ? 'apfs' : null
  if (fs === 'hfs' || fs === 'hfs+') {
    return table === 'gpt' ? '48465300-0000-11aa-aa11-00306543ecac' : '0xaf'
  }
  if (fs === 'exfat' || fs === 'ntfs') return 'msdata'
  const fat = { fat12: '0x01', fat16: '0x0e', fat32: 'fat32' }
  if (Object.hasOwn(fat, fs)) return table === 'gpt' ? 'msdata' : fat[fs]
  return 'linux'
}
