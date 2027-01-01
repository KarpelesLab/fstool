// Synchronous operations for the dedicated worker. Never retain a view of
// Wasm memory: the next allocation may invalidate it.
const PAGE = 1024 * 1024
const READ_AHEAD = 4 * PAGE
export const MEMORY_LIMIT = 256 * PAGE

// A bounded fallback for browsers without a private file system. Pages
// allow random writes (ISO descriptors, ZIP headers) without reallocating
// and copying the entire output on each append.
export class MemoryOutput {
  pages = []

  truncate(size) {
    if (size > MEMORY_LIMIT) {
      throw new Error('Output exceeds 256 MiB. Use a browser with local file storage or the fstool CLI.')
    }
    while (this.pages.length * PAGE < size) this.pages.push(new Uint8Array(PAGE))
  }

  copy(buf, at, write) {
    this.truncate(at + buf.length)
    let done = 0
    while (done < buf.length) {
      const page = this.pages[Math.floor(at / PAGE)]
      const offset = at % PAGE
      const n = Math.min(PAGE - offset, buf.length - done)
      if (write) page.set(buf.subarray(done, done + n), offset)
      else buf.set(page.subarray(offset, offset + n), done)
      at += n
      done += n
    }
    return done
  }

  write(buf, { at }) { return this.copy(buf, at, true) }
  read(buf, { at }) { return this.copy(buf, at, false) }
  blob(size) {
    this.truncate(size)
    return new Blob(this.pages).slice(0, size)
  }
}

export class FileIO {
  start = 0
  index = -1
  window = new Uint8Array()
  read = 0
  written = 0
  pending = 0
  outputStart = 0
  lastUpdate = 0
  failure = null

  constructor(files, output, progress, reader = new FileReaderSync()) {
    this.files = files
    this.output = output
    this.progress = progress
    this.reader = reader
  }

  report() {
    const now = performance.now()
    if (now - this.lastUpdate < 120) return
    this.lastUpdate = now
    this.progress?.({ read: this.read, written: this.written })
  }

  readAt(index, at, buf) {
    try {
      if (index === -1) {
        this.flush()
        this.transfer('read', at, buf)
        return
      }
      const file = this.files[index]
      if (index !== this.index || at < this.start || at + buf.length > this.start + this.window.length) {
        // Amortize FileReaderSync overhead on sequential reads. Random
        // access into a large image starts with a smaller read-ahead.
        const sequential = index === this.index && at === this.start + this.window.length
        const end = at + Math.max(buf.length, sequential ? READ_AHEAD : 65536)
        this.window = new Uint8Array(this.reader.readAsArrayBuffer(file.slice(at, end)))
        this.index = index
        this.start = at
      }
      const offset = at - this.start
      if (offset + buf.length > this.window.length) throw new Error('Short read from ' + file.name)
      buf.set(this.window.subarray(offset, offset + buf.length))
      this.read += buf.length
      this.report()
    } catch (e) {
      throw this.fail(e)
    }
  }

  // FileSystemSyncAccessHandle permits short reads and writes.
  transfer(method, at, buf) {
    let done = 0
    while (done < buf.length) {
      const n = this.output[method](buf.subarray(done), { at: at + done })
      if (!n) throw new Error('Local storage could not complete the ' + method)
      done += n
    }
  }

  // Gather adjacent writes before crossing the browser's synchronous
  // storage boundary. A header patch inside the buffer is just a copy.
  flush() {
    if (!this.pending) return
    this.transfer('write', this.outputStart, this.batch.subarray(0, this.pending))
    this.pending = 0
  }

  writeAt(at, buf) {
    try {
      if (this.pending && (at < this.outputStart || at > this.outputStart + this.pending ||
          at + buf.length > this.outputStart + PAGE)) this.flush()
      if (buf.length >= PAGE) {
        this.transfer('write', at, buf)
      } else {
        this.batch ??= new Uint8Array(PAGE)
        if (!this.pending) this.outputStart = at
        const offset = at - this.outputStart
        this.batch.set(buf, offset)
        this.pending = Math.max(this.pending, offset + buf.length)
      }
      this.written = Math.max(this.written, at + buf.length)
      this.report()
    } catch (e) {
      throw this.fail(e)
    }
  }

  resize(size) {
    try {
      this.flush()
      this.output.truncate(size)
    } catch (e) {
      throw this.fail(e)
    }
  }

  fail(e) {
    // A codec can finish in Drop, where Rust cannot propagate a final
    // write error. Keep the first failure and never publish partial data.
    this.failure ??= e.name === 'QuotaExceededError'
      ? 'Local storage is full. Free some space or choose a smaller output format.'
      : String(e.message || e)
    return this.failure
  }
}
