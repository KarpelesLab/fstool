<script setup>
import { ref, reactive, computed, provide } from 'vue'
import { Fstool, humanSize, baseName, download, sortEntries } from './fstool.js'
import TreeNode from './components/TreeNode.vue'
import FileDrop from './components/FileDrop.vue'
import Pack from './components/Pack.vue'
import Icon from './components/Icon.vue'
import { MEMORY_LIMIT } from './file-io.js'
import Builder from './components/Builder.vue'

const fstool = new Fstool()

const phase = ref('empty') // 'empty' | 'loaded' | 'opened'
const mode = ref('inspect')
// Set when the user drops a file and picks "Edit" — Builder adopts it.
const adopt = ref(false)
const status = ref('') // non-empty while a blocking op is running
const error = ref('')
const largeFile = ref(null)
const repacker = ref(null)
const builder = ref(null)
const packing = ref(false)
const modes = [
  { id: 'inspect', title: 'Inspect', detail: 'Browse & extract' },
  { id: 'archive', title: 'Create', detail: 'ZIP, ISO & more' },
  { id: 'repack', title: 'Repack', detail: 'Convert large files' },
  { id: 'build', title: 'Disk builder', detail: 'Filesystems & partitions' },
]

const file = reactive({ name: '', size: 0 })
const report = ref(null)
const fsKind = ref('')
const targets = ref([])
const selectedTarget = ref('')
fstool.targets().then((list) => {
  targets.value = list
  selectedTarget.value = list[0]?.id ?? ''
}).catch((e) => { error.value = String(e.message || e) })
const convertNote = reactive({ msg: '', cls: '' })
const converting = ref(false)

const partitionIndex = ref(null)
const rootEntries = ref([])
// Bumped on every open so the whole tree remounts. TreeNode resolves its
// path and kind once in setup() and caches its children, so a node reused
// across two partitions would keep showing the previous one's listing.
const treeEpoch = ref(0)

// Expose worker + helpers to descendant tree nodes.
provide('fstool', fstool)
provide('ui', {
  setStatus: (s) => (status.value = s),
  setError: (e) => (error.value = String(e.message || e)),
})

const badges = computed(() => {
  const r = report.value
  if (!r) return []
  const b = []
  if (r.compression) b.push({ t: r.compression, accent: false })
  if (r.partition_table) b.push({ t: r.partition_table.label + ' table', accent: true })
  if (r.filesystem) b.push({ t: r.filesystem, accent: true })
  b.push({ t: humanSize(r.content_size), accent: false })
  return b
})

const partitions = computed(() => report.value?.partition_table?.partitions ?? [])

function inspect(f) {
  if (f.size > MEMORY_LIMIT) largeFile.value = f
  else handleFile(f)
}

function repackLarge() {
  const f = largeFile.value
  largeFile.value = null
  mode.value = 'repack'
  repacker.value.load(f)
}

async function handleFile(f) {
  largeFile.value = null
  // A second file dropped mid-probe would race the first: the earlier
  // open would run against the later file's bytes.
  if (mode.value !== 'inspect' || status.value) return
  error.value = ''
  convertNote.msg = ''
  file.name = f.name || 'image'
  file.size = f.size
  phase.value = 'loaded'
  fsKind.value = ''
  report.value = null
  try {
    status.value = 'Reading file…'
    await fstool.unload()
    const buf = await f.arrayBuffer()
    status.value = 'Probing…'
    report.value = await fstool.load(buf)
    if (report.value.partition_table) {
      const firstFs = partitions.value.find((p) => p.fs)
      partitionIndex.value = firstFs ? firstFs.index : null
      status.value = ''
    } else {
      await openImage(null)
    }
  } catch (e) {
    error.value = String(e.message || e)
  } finally {
    if (!report.value?.partition_table) status.value = ''
  }
}

async function openImage(part) {
  error.value = ''
  status.value = 'Opening…'
  try {
    const { kind } = await fstool.open(part)
    fsKind.value = kind
    rootEntries.value = sortEntries(await fstool.list('/'))
    treeEpoch.value++
    phase.value = 'opened'
  } catch (e) {
    error.value = String(e.message || e)
    phase.value = 'loaded'
  } finally {
    status.value = ''
  }
}

async function runConvert() {
  const target = targets.value.find((t) => t.id === selectedTarget.value)
  if (!target) return
  convertNote.msg = ''
  convertNote.cls = ''
  converting.value = true
  status.value = `Converting to ${target.label}…`
  try {
    const t0 = performance.now()
    const bytes = await fstool.convert(target.id)
    const dt = ((performance.now() - t0) / 1000).toFixed(1)
    const outName = baseName(file.name) + '.' + target.ext
    download(bytes, outName)
    convertNote.cls = 'ok'
    convertNote.msg = `✓ ${outName} · ${humanSize(bytes.length)} · ${dt}s`
  } catch (e) {
    convertNote.cls = 'bad'
    convertNote.msg = '✗ ' + (e.message || e)
  } finally {
    converting.value = false
    status.value = ''
  }
}

async function reset() {
  phase.value = 'empty'
  error.value = ''
  report.value = null
  rootEntries.value = []
  partitionIndex.value = null
  fsKind.value = ''
  try {
    await fstool.unload()
  } catch (e) {
    error.value = String(e.message || e)
  }
}

function changeMode(next) {
  if (mode.value === next) return
  if (mode.value === 'build') {
    if (builder.value?.info && !confirm('Leave the disk builder and discard the open workspace?')) return
    leaveBuilder()
  }
  mode.value = next
}

// Hand the already-loaded file to the builder instead of the viewer.
function editLoaded() {
  adopt.value = true
  mode.value = 'build'
}

function leaveBuilder() {
  mode.value = 'inspect'
  adopt.value = false
  // Taking the file into the builder dropped the worker's inspect image,
  // so anything still on screen could only answer "no image open".
  if (phase.value === 'opened') {
    phase.value = 'loaded'
    rootEntries.value = []
    fsKind.value = ''
    if (!report.value?.partition_table) openImage(null)
  }
}

</script>

<template>
  <header class="topbar">
    <div class="brand">
      <span class="logo"><Icon name="logo" /></span>
      <span class="name">fstool</span>
    </div>
    <nav class="links">
      <a href="https://github.com/KarpelesLab/fstool" target="_blank" rel="noopener">GitHub <Icon name="external" /></a>
      <a href="https://crates.io/crates/fstool" target="_blank" rel="noopener">crates.io <Icon name="external" /></a>
    </nav>
  </header>

  <main @dragover.prevent @drop.prevent>
    <section class="hero">
      <h1>Archives &amp; disk images</h1>
      <span class="local"><Icon name="lock" />Files stay on this device</span>
    </section>
    <nav class="modes" aria-label="Tools">
      <button v-for="tool in modes" :key="tool.id" :aria-pressed="mode === tool.id"
              :disabled="!!status || packing || !!builder?.busy" @click="changeMode(tool.id)">
        <Icon :name="tool.id" />
        <span><strong>{{ tool.title }}</strong><small>{{ tool.detail }}</small></span>
      </button>
    </nav>

    <Pack v-show="mode === 'archive'" :targets="targets" @busy="packing = $event" />
    <Pack v-show="mode === 'repack'" ref="repacker" repack :targets="targets" @busy="packing = $event" />
    <Builder v-if="mode === 'build'" ref="builder" :fstool="fstool" :adopt="adopt"
             :adopt-name="file.name" @close="leaveBuilder" />

    <template v-if="mode === 'inspect'">
      <section v-if="largeFile" class="panel panel-body">
        <strong>{{ largeFile.name }} · {{ humanSize(largeFile.size) }}</strong>
        <p class="hint">Inspect loads the entire file into memory and may run out of space. Repack reads in chunks.</p>
        <div class="edit-bar">
          <button class="primary-btn" @click="repackLarge">Open in Repack</button>
          <button class="ghost-btn" @click="handleFile(largeFile)">Inspect in memory</button>
          <button class="ghost-btn" @click="largeFile = null">Cancel</button>
        </div>
      </section>
      <FileDrop v-else-if="phase === 'empty'" title="Drop an archive or disk image"
                hint="Browse files, extract individual entries or convert the entire image"
                :disabled="!!status" @select="inspect" />
    </template>

    <section v-if="mode === 'inspect' && status" class="status">
      <span class="spinner" aria-hidden="true"></span>
      <span>{{ status }}</span>
    </section>

    <section v-if="error && (mode === 'inspect' || !targets.length)" class="error" role="alert">{{ error }}</section>

    <section v-if="mode === 'inspect' && !largeFile && phase !== 'empty'" class="workspace">
      <div class="panel meta-panel">
        <div class="file-line">
          <Icon name="file" />
          <span class="file-name">{{ file.name }}</span>
          <span class="file-size">{{ humanSize(file.size) }}</span>
          <button class="ghost-btn" type="button" :disabled="!!status || !report" @click="editLoaded">Edit</button>
          <button class="ghost-btn" type="button" :disabled="!!status" @click="reset">Clear</button>
        </div>
        <div v-if="badges.length" class="badges">
          <span v-for="(b, i) in badges" :key="i" class="badge" :class="{ accent: b.accent }">
            {{ b.t }}
          </span>
        </div>

        <div v-if="partitions.length" class="partition-picker">
          <label for="partition-select">Partition</label>
          <select id="partition-select" v-model.number="partitionIndex">
            <option
              v-for="p in partitions"
              :key="p.index"
              :value="p.index"
              :disabled="!p.fs"
            >
              #{{ p.index }} {{ p.kind }}<template v-if="p.name"> "{{ p.name }}"</template>
              · {{ humanSize(p.size) }}<template v-if="p.fs"> · {{ p.fs }}</template>
            </option>
          </select>
          <button
            class="ghost-btn"
            type="button"
            :disabled="!!status || partitionIndex == null"
            @click="openImage(partitionIndex)"
          >
            Open
          </button>
        </div>
      </div>

      <div v-if="phase === 'opened'" class="columns">
        <div class="panel tree-panel">
          <div class="panel-head">
            <span>Contents</span>
            <span class="pill">{{ fsKind }}</span>
          </div>
          <div :key="treeEpoch" class="tree" role="tree">
            <TreeNode
              v-for="entry in rootEntries"
              :key="entry.name"
              :entry="entry"
              parent-path="/"
            />
            <div v-if="!rootEntries.length" class="empty-dir">(empty)</div>
          </div>
        </div>

        <div class="panel convert-panel">
          <div class="panel-head"><span>Convert</span></div>
          <p class="convert-hint">
            Convert the open filesystem in memory. Use Repack for large inputs.
          </p>
          <div class="convert-controls">
            <select v-model="selectedTarget" aria-label="Target format">
              <option v-for="t in targets" :key="t.id" :value="t.id">{{ t.label }}</option>
            </select>
            <button
              class="primary-btn"
              type="button"
              :disabled="!!status || converting"
              @click="runConvert"
            >
              Convert &amp; download
            </button>
          </div>
          <div v-if="convertNote.msg" class="convert-note" :class="convertNote.cls">
            {{ convertNote.msg }}
          </div>
        </div>
      </div>
    </section>
  </main>

  <footer class="foot">
    <span>fstool runs locally in your browser using WebAssembly.</span>
  </footer>
</template>
