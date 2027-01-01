<script setup>
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { baseName, download, humanSize, sortEntries } from '../fstool.js'
import { addEntries, buildOutput, droppedEntries, manifest, outputDirectory, removeEntry, runWorker } from '../pack.js'
import FileDrop from './FileDrop.vue'
import Icon from './Icon.vue'

const props = defineProps({ repack: Boolean, targets: Array })
const emit = defineEmits(['busy'])
const files = shallowRef(new Map())
const folder = ref('')
const page = ref(0)
const pageSize = 100
const input = ref(null)
const directoryInput = ref(null)
const over = ref(false)
const source = shallowRef(null)
const parts = ref([])
const partition = ref(null)
const selected = ref('zip')
const title = ref('')
const volume = ref('')
const store = ref(false)
const status = ref('')
const progress = ref(null)
const error = ref('')
const result = shallowRef(null)
const storage = ref(null)
let controller

const formats = computed(() => props.targets.filter((t) => t.streaming))
watch(formats, (list) => {
  if (list.length && !list.some((t) => t.id === selected.value)) selected.value = list[0].id
}, { immediate: true })
const target = computed(() => formats.value.find((t) => t.id === selected.value))
const ext = computed(() => target.value?.ext || '')
const disc = computed(() => ['iso', 'udf'].includes(target.value?.id))
const defaultName = computed(() => source.value ? baseName(source.value.name) : disc.value ? 'disc' : 'archive')
const hasExtension = computed(() => title.value.trim().toLowerCase().endsWith('.' + ext.value))
const filename = computed(() => {
  const name = title.value.trim() || defaultName.value || 'archive'
  return hasExtension.value ? name : name + '.' + ext.value
})
watch(ext, (_, old) => {
  if (old && title.value.trim().toLowerCase().endsWith('.' + old)) {
    title.value = title.value.trim().slice(0, -old.length - 1)
  }
})
const summary = computed(() => {
  let count = 0
  let size = 0
  for (const file of files.value.values()) {
    if (file) { count++; size += file.size }
  }
  return { count, size }
})
const listing = computed(() => {
  const entries = []
  for (const [path, file] of files.value) {
    const cut = path.lastIndexOf('/')
    if (path.slice(0, cut) !== folder.value) continue
    entries.push({ path, name: path.slice(cut + 1), kind: file ? 'file' : 'dir', file })
  }
  return sortEntries(entries)
})
// Keep the DOM bounded even for a folder with thousands of siblings.
const visible = computed(() => listing.value.slice(page.value * pageSize, (page.value + 1) * pageSize))
watch(folder, () => { page.value = 0 })
watch(listing, (entries) => {
  page.value = Math.max(0, Math.min(page.value, Math.ceil(entries.length / pageSize) - 1))
})
const crumbs = computed(() => {
  let path = ''
  return folder.value.split('/').filter(Boolean).map((name) => ({ name, path: path += '/' + name }))
})
const issue = computed(() => {
  if (/[\\/\0]/.test(filename.value)) return 'Choose a filename without slashes.'
  if (props.repack) return ''
  for (const [path, file] of files.value) {
    if (selected.value === 'ar' && !file) return 'ar can only store files at the top level.'
    if (['iso', 'cpio'].includes(selected.value) && file?.size >= 2 ** 32) {
      return path + ' is at least 4 GiB. Choose UDF, ZIP or tar.'
    }
  }
  return ''
})

function busy(text) {
  status.value = text
  if (!text) {
    progress.value = null
    controller = null
  }
  emit('busy', !!text)
}
function fail(e) {
  if (e.name !== 'AbortError') error.value = String(e.message || e)
}
function add(additions) {
  error.value = ''
  try {
    files.value = addEntries(files.value, folder.value, additions)
  } catch (e) { fail(e) }
}
function picked(event) {
  const items = Array.from(event.target.files, (file) => ({ path: file.webkitRelativePath || file.name, file }))
  event.target.value = ''
  add(items)
}
async function drop(data) {
  over.value = false
  if (status.value) return
  controller = new AbortController()
  busy('Reading names…')
  try {
    add(await droppedEntries(data, controller.signal))
  } catch (e) { fail(e) }
  finally { busy('') }
}
function mkdir() {
  const name = prompt('New folder name')
  if (name) add([{ path: name, file: null }])
}
function remove(entry) {
  if (!entry.file && !confirm('Remove ' + entry.path + ' and all its contents?')) return
  files.value = removeEntry(files.value, entry.path)
  error.value = ''
}
function discard() {
  result.value?.discard()
  result.value = null
}
function confirmClear() {
  if (confirm("Remove all files and folders?")) clear()
}
function clear() {
  files.value = new Map()
  folder.value = ''
  source.value = null
  parts.value = []
  partition.value = null
  title.value = ''
  error.value = ''
  discard()
}

async function load(file) {
  if (status.value) return
  clear()
  controller = new AbortController()
  busy('Checking for partitions…')
  try {
    parts.value = await runWorker({ files: [file] }, controller.signal)
    partition.value = parts.value.find((p) => p.fs)?.index ?? parts.value[0]?.index ?? null
    source.value = file
  } catch (e) { fail(e) }
  finally { busy('') }
}
defineExpose({ load })

async function build() {
  if (status.value || !target.value || issue.value) return
  error.value = ''
  discard()
  controller = new AbortController()
  busy(props.repack ? 'Repacking…' : 'Creating…')
  const start = performance.now()
  try {
    const job = {
      target: target.value.id,
      volumeId: disc.value ? volume.value.trim() : '',
      storeZip: selected.value === 'zip' && store.value,
    }
    let inputs
    if (props.repack) {
      inputs = [source.value]
      job.sourceSize = source.value.size
      job.partition = partition.value
    } else {
      inputs = Array.from(files.value.values())
      job.entries = manifest(files.value)
    }
    const output = await buildOutput(inputs, job, controller.signal, (p) => { progress.value = p })
    const time = ((performance.now() - start) / 1000).toFixed(1)
    result.value = { ...output, name: filename.value, time }
    download(output.blob, filename.value)
  } catch (e) { fail(e) }
  finally { busy('') }
}

onMounted(async () => { storage.value = !!(await outputDirectory()) })
onBeforeUnmount(() => { controller?.abort(); discard() })
</script>

<template>
  <div class="columns pack">
    <div>
      <div v-if="repack" class="panel source">
        <div class="panel-head">
          Source
          <button v-if="source" class="ghost-btn" :disabled="!!status" @click="clear">Change file</button>
        </div>
        <FileDrop v-if="!source" :disabled="!!status" title="Drop an archive or disk image"
                  hint="Read in chunks, including compressed tar" @select="load" />
        <div v-else class="panel-body">
          <div class="file-line">
            <Icon name="file" /><span class="file-name">{{ source.name }}</span>
            <span class="file-size">{{ humanSize(source.size) }}</span>
          </div>
          <label v-if="parts.length" class="stack">Source partition
            <select v-model="partition" :disabled="!!status">
              <option v-for="p in parts" :key="p.index" :value="p.index">
                #{{ p.index }} {{ p.name }} · {{ p.fs || 'unknown' }} · {{ humanSize(p.size) }}
              </option>
            </select>
          </label>
          <p class="hint">Repack reads the file as needed. The original stays unchanged.</p>
        </div>
      </div>

      <div v-else class="panel contents" :class="{ dragover: over }" :inert="!!status"
           @dragover.prevent="over = true" @dragleave="over = false" @drop.prevent="drop($event.dataTransfer)">
        <div class="panel-head">
          <span>Contents</span>
          <span class="file-size">{{ summary.count }} {{ summary.count === 1 ? 'file' : 'files' }} · {{ humanSize(summary.size) }}</span>
        </div>
        <div class="panel-body">
          <input ref="input" type="file" multiple hidden @change="picked" />
          <input ref="directoryInput" type="file" webkitdirectory multiple hidden @change="picked" />
          <div class="edit-bar">
            <button type="button" class="primary-btn" @click="input.click()"><Icon name="add" />Add files</button>
            <button type="button" class="ghost-btn" @click="directoryInput.click()">Add folder</button>
            <button type="button" class="ghost-btn" @click="mkdir">New folder</button>
          </div>
          <div v-if="folder || files.size" class="crumbs">
            <button class="crumb" @click="folder = ''">Root</button>
            <template v-for="c in crumbs" :key="c.path">
              <span class="sep">/</span><button class="crumb" @click="folder = c.path">{{ c.name }}</button>
            </template>
          </div>
          <button v-if="!listing.length" type="button" class="dropzone" @click="input.click()">
            <span class="drop-icon"><Icon name="folder" /></span>
            <strong>Drop files or folders here</strong>
            <span class="drop-hint">Folder structure is preserved</span>
          </button>
          <div v-else :key="folder + ':' + page" class="staged">
            <div v-for="e in visible" :key="e.path" class="file-line">
              <Icon :name="e.kind === 'dir' ? 'folder' : 'file'" />
              <button v-if="!e.file" class="crumb file-name" @click="folder = e.path">{{ e.name }}</button>
              <span v-else class="file-name">{{ e.name }}</span>
              <span class="file-size">{{ e.file ? humanSize(e.file.size) : '' }}</span>
              <button class="ghost-btn" :aria-label="'Remove ' + e.name" @click="remove(e)"><Icon name="close" /></button>
            </div>
          </div>
          <div v-if="listing.length > pageSize" class="pager">
            <button class="ghost-btn" :disabled="!page" @click="page--">Previous</button>
            <span aria-live="polite">{{ page * pageSize + 1 }}–{{ page * pageSize + visible.length }} of {{ listing.length }}</span>
            <button class="ghost-btn" :disabled="(page + 1) * pageSize >= listing.length" @click="page++">Next</button>
          </div>
          <div v-if="files.size" class="edit-bar below">
            <button class="ghost-btn" @click="confirmClear">Clear all</button>
          </div>
        </div>
      </div>
    </div>

    <div class="panel output">
      <div class="panel-head">Output</div>
      <div class="panel-body">
        <fieldset class="stack" :disabled="!!status">
          <label class="stack">Format
            <select v-model="selected">
              <option v-for="t in formats" :key="t.id" :value="t.id">{{ t.id === 'zip' ? 'ZIP' : t.label }} (.{{ t.ext }})</option>
            </select>
          </label>
          <label class="stack">Filename
            <span class="filename-input"><input v-model="title" :placeholder="defaultName" /><span v-if="ext && !hasExtension">.{{ ext }}</span></span>
          </label>
          <label v-if="disc" class="stack">Volume label
            <input v-model="volume" maxlength="32" placeholder="FSTOOL" />
          </label>
          <label v-if="selected === 'zip'" class="check">
            <input v-model="store" type="checkbox" />Store without compression
          </label>
          <span v-if="selected === 'grf'" class="hint">GRF buffers one file at a time and omits empty folders.</span>
          <span v-if="issue" class="error" role="alert">{{ issue }}</span>
          <button v-if="!status" class="primary-btn" :disabled="!target || !!issue || (repack && !source)" @click="build">
            <Icon name="save" />{{ repack ? 'Repack' : 'Create' }} &amp; download
          </button>
        </fieldset>
        <div v-if="status" class="progress" role="status">
          <span class="spinner"></span>{{ status }}
          <button v-if="controller" class="ghost-btn" @click="controller.abort()">Cancel</button>
          <progress v-if="progress && !repack && summary.size" aria-label="Input read"
                    :value="progress.read" :max="summary.size"></progress>
          <span v-if="progress" class="file-size">{{ humanSize(progress.read) }} read · {{ humanSize(progress.written) }} written</span>
        </div>
        <p v-if="storage" class="hint">Uses temporary local storage. Clear the output when your download finishes.</p>
        <p v-else-if="storage === false" class="hint">Private storage unavailable. Downloads are limited to 256 MiB in memory.</p>
        <div v-if="result" class="result" role="status">
          <strong>Last export</strong>
          <button class="crumb" @click="download(result.blob, result.name)">{{ result.name }}</button>
          <span class="file-size">{{ humanSize(result.blob.size) }} · {{ result.time }}s</span>
          <button class="ghost-btn" @click="discard">Clear output</button>
        </div>
        <div v-if="error" class="error" role="alert">{{ error }}</div>
      </div>
    </div>
  </div>
</template>
