// Archive creation stages File references, including their relative paths.
// Validate a complete batch before committing any additions.
export function addEntries(current, folder, additions) {
  const next = new Map(current)
  for (const { path, file } of additions) {
    const parts = path.split('/')
    let key = folder
    for (const [i, name] of parts.entries()) {
      if (!name || name === '.' || name === '..' || /[\\\0]/.test(name)) {
        throw new Error('Invalid file or folder name in “' + path + '”.')
      }
      key += '/' + name
      const value = i === parts.length - 1 ? file : null
      if (next.has(key) && (value || next.get(key))) {
        throw new Error(key + ' already exists. Remove it first to replace it.')
      }
      next.set(key, value)
    }
  }
  return next
}

export function removeEntry(current, key) {
  const next = new Map(current)
  for (const path of current.keys()) {
    if (path === key || path.startsWith(key + '/')) next.delete(path)
  }
  return next
}

export function manifest(entries) {
  return Array.from(entries, ([path, file]) => file
    ? { path, size: file.size, mtime: Math.max(0, Math.min(0xffffffff, Math.floor(file.lastModified / 1000))) }
    : { path })
}

// DataTransfer is only accessible synchronously inside the drop event.
// Capture all entries before awaiting the first directory batch.
export async function droppedEntries(data, signal) {
  signal?.throwIfAborted()
  const roots = Array.from(data.items || [], (item) => item.webkitGetAsEntry?.()).filter(Boolean)
  if (!roots.length) return Array.from(data.files, (file) => ({ path: file.name, file }))
  const additions = []
  async function visit(entry, path) {
    signal?.throwIfAborted()
    if (entry.isFile) {
      const file = await new Promise((resolve, reject) => entry.file(resolve, reject))
      signal?.throwIfAborted()
      additions.push({ path, file })
    } else if (entry.isDirectory) {
      additions.push({ path, file: null })
      const reader = entry.createReader()
      while (true) {
        const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject))
        signal?.throwIfAborted()
        if (!batch.length) break
        for (const child of batch) await visit(child, path + '/' + child.name)
      }
    }
  }
  for (const root of roots) await visit(root, root.name)
  return additions
}

// Give every output its own lock. If a tab closes mid-job the browser
// releases it, so the next visit can reclaim the orphan without touching
// downloads still in use in another tab.
let directory
export function outputDirectory() {
  directory ??= (async () => {
    if (!navigator.storage?.getDirectory || !navigator.locks?.request || !crypto.randomUUID) return null
    const root = await navigator.storage.getDirectory()
    const dir = await root.getDirectoryHandle('fstool-exports', { create: true })
    for await (const name of dir.keys()) {
      if (!/^pack-[a-f0-9-]{36}$/.test(name)) continue
      await navigator.locks.request(name, { ifAvailable: true }, async (lock) => {
        if (lock) await dir.removeEntry(name).catch(() => {})
      })
    }
    return dir
  })().catch(() => null)
  return directory
}

async function removeOutput(dir, name) {
  // A cancelled worker's access handle may take a moment to close.
  for (const delay of [0, 100, 500, 1500, 3000, 5000, 10000]) {
    if (delay) await new Promise((resolve) => setTimeout(resolve, delay))
    try {
      await dir.removeEntry(name)
      return
    } catch (error) {
      if (error.name === 'NotFoundError') return
    }
  }
  // Leave it to the next visit.
}

export function runWorker(message, signal, onProgress) {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted()
    const worker = new Worker(new URL('./pack.worker.js', import.meta.url), { type: 'module' })
    const finish = (error, result) => {
      worker.terminate()
      signal.removeEventListener('abort', cancel)
      if (error) reject(error)
      else resolve(result)
    }
    const cancel = () => finish(signal.reason)
    signal.addEventListener('abort', cancel)
    worker.onmessage = ({ data }) => {
      if (data.progress) onProgress?.(data.progress)
      else if (data.error) finish(new Error(data.error))
      else finish(null, data.result)
    }
    worker.onerror = (e) => finish(new Error(e.message || 'Could not start the file worker.'))
    worker.onmessageerror = () => finish(new Error('Could not read the file worker response.'))
    try {
      worker.postMessage(message)
    } catch (e) {
      finish(e)
    }
  })
}

export async function buildOutput(files, job, signal, onProgress) {
  const dir = await outputDirectory()
  if (!dir) {
    const { blob } = await runWorker({ files, job }, signal, onProgress)
    return { blob, discard() {} }
  }
  const name = 'pack-' + crypto.randomUUID()
  return new Promise((resolve, reject) => {
    navigator.locks.request(name, async () => {
      try {
        const handle = await dir.getFileHandle(name, { create: true })
        const { size } = await runWorker({ files, job, handle }, signal, onProgress)
        const blob = await handle.getFile()
        if (blob.size !== size) throw new Error('The temporary output has the wrong length.')
        signal.throwIfAborted()
        // An object URL references the file on disk until the browser
        // finishes downloading. Keep it available for repeat downloads.
        await new Promise((discard) => resolve({ blob, discard }))
      } catch (e) {
        // Return control now, even when a terminated worker still holds
        // the handle. Keep retrying cleanup under the same lock.
        reject(e)
      } finally {
        await removeOutput(dir, name)
      }
    }).catch(reject)
  })
}
