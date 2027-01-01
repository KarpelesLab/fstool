// Test the actual production bundles, including worker startup, FileReaderSync,
// local disk storage and the browser's download path.
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, truncate, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { chromium } from 'playwright-core'
import { preview } from 'vite'

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH })
const dir = await mkdtemp(join(tmpdir(), 'fstool-browser-'))
let server
try {
  server = await preview({ preview: { host: '127.0.0.1', port: 0 } })
  const page = await browser.newPage({ acceptDownloads: true })
  page.setDefaultTimeout(30000)
  const errors = []
  page.on('pageerror', (e) => errors.push(e.message))
  await page.goto(server.resolvedUrls.local[0])
  const tool = (name) => page.getByRole('navigation', { name: 'Tools' })
    .getByRole('button', { name }).click()
  const panel = page.locator('.pack:visible')
  async function save(button, filename) {
    const [download] = await Promise.all([page.waitForEvent('download'), button.click()])
    assert.equal(download.suggestedFilename(), filename)
    const destination = join(dir, filename)
    await download.saveAs(destination)
    return destination
  }
  async function exportFile(format, name) {
    await panel.getByRole('combobox').selectOption(format)
    const file = await save(panel.getByRole('button', { name: /& download/ }), name)
    await panel.getByText('Clear output').click()
    return file
  }

  await tool(/Create/)
  await panel.getByText(/Uses temporary local storage/).waitFor()
  const body = Buffer.from('browser round trip')
  const example = { name: 'sample.txt', mimeType: 'text/plain', buffer: body }
  const picker = panel.locator('input[type=file]').first()
  await picker.setInputFiles(example)
  const zip = await exportFile('zip', 'archive.zip')
  assert.equal((await readFile(zip)).readUInt32LE(), 0x04034b50)
  // The same selection can still be edited and exported in another format.
  await picker.setInputFiles({ ...example, name: 'second.txt' })
  const iso = await exportFile('iso', 'disc.iso')
  assert.equal((await readFile(iso)).toString('ascii', 32769, 32774), 'CD001')

  await tool(/Repack/)
  await panel.locator('input[type=file]').setInputFiles(iso)
  await panel.getByText('Change file').waitFor()
  const result = await exportFile('zip', 'disc.zip')
  await page.waitForFunction(async () => {
    const root = await navigator.storage.getDirectory()
    const out = await root.getDirectoryHandle('fstool-exports')
    for await (const _ of out.keys()) return false
    return true
  })

  await tool(/Inspect/)
  await page.locator('main > input[type=file]').setInputFiles(result)
  const extracted = await save(page.locator('.tree').getByText('second.txt'), 'second.txt')
  assert.deepEqual(await readFile(extracted), body)
  await tool(/Disk builder/)
  await page.locator('#b-fs option[value=ext4]').waitFor({ state: 'attached' })
  assert.equal(await page.locator('#b-fs option[value=zip]').count(), 0)
  await tool(/Create/)
  await page.setViewportSize({ width: 375, height: 800 })
  assert.ok(await page.evaluate(() => document.body.scrollWidth <= innerWidth))
  await picker.setInputFiles(Array.from({ length: 99 }, (_, i) => ({ ...example, name: 'file' + i })))
  assert.equal(await panel.locator('.staged .file-line').count(), 100)
  await panel.getByRole('button', { name: 'Next' }).click()
  await panel.getByText('101–101 of 101').waitFor()
  await panel.getByRole('button', { name: /^Remove / }).click()
  await panel.locator('.pager').waitFor({ state: 'detached' })
  assert.equal(await panel.locator('.staged .file-line').count(), 100)

  // A sparse placeholder exercises the size checks without reading a body.
  const big = join(dir, 'large.bin')
  await writeFile(big, '')
  await truncate(big, 2 ** 32)
  await picker.setInputFiles(big)
  await panel.getByText(/at least 4 GiB/).waitFor()
  assert.ok(await panel.getByRole('button', { name: /& download/ }).isDisabled())
  await panel.getByRole('combobox').selectOption('udf')
  assert.ok(await panel.getByRole('button', { name: /& download/ }).isEnabled())

  // Exercise a real download with private storage disabled.
  await page.addInitScript(() => Object.defineProperty(navigator.storage, 'getDirectory', { value: undefined }))
  await page.reload()
  await page.getByRole('button', { name: /Drop an archive/ }).waitFor()
  await page.locator('main > input[type=file]').setInputFiles(big)
  await page.getByText('Open in Repack').waitFor()
  await tool(/Create/)
  await panel.getByText(/limited to 256 MiB/).waitFor()
  await picker.setInputFiles(example)
  await panel.getByLabel('Filename').fill('again.zip')
  const fallback = await exportFile('zip', 'again.zip')
  assert.equal((await readFile(fallback)).readUInt32LE(), 0x04034b50)
  assert.deepEqual(errors, [])
  console.log('Browser creation, repack, extraction and storage cleanup passed')
} finally {
  await browser.close()
  await server?.close()
  await rm(dir, { recursive: true, force: true })
}
