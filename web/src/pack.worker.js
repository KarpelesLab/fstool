// One job per worker. Terminating a long repack does not affect Inspect
// or an open disk workspace, and releases the codec's Wasm heap.
import { FileIO, MemoryOutput } from './file-io.js'

self.onmessage = async ({ data: { files, job, handle } }) => {
  let access
  let io
  try {
    const { filePartitions, packFiles } = await import('./wasm/fstool.js')
    if (!job) {
      const parts = filePartitions(new FileIO(files), files[0].size)
      self.postMessage({ result: JSON.parse(parts) })
      return
    }
    if (handle) access = await handle.createSyncAccessHandle()
    const output = access || new MemoryOutput()
    io = new FileIO(files, output, (progress) => self.postMessage({ progress }))
    const size = packFiles(io, JSON.stringify(job))
    if (io.failure) throw io.failure
    if (access) {
      access.truncate(size)
      access.flush()
      access.close()
      access = null
      self.postMessage({ result: { size } })
    } else {
      self.postMessage({ result: { size, blob: output.blob(size) } })
    }
  } catch (e) {
    self.postMessage({ error: io?.failure || String(e.message || e) })
  } finally {
    access?.close()
  }
}
