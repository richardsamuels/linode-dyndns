import { strict as assert } from 'node:assert'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { after, test } from 'node:test'
import { publish } from './publish.mjs'

const cwd = process.cwd()
const dir = mkdtempSync(tmpdir() + '/promotion-')
process.chdir(dir)
after(() => {
  process.chdir(cwd)
  rmSync(dir, { recursive: true })
})
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim()
git('init', '-q', '-b', 'master')
const [parent, A, B, C] = ['parent', 'A', 'B', 'C'].map(name => {
  git('-c', 'user.name=test', '-c', 'user.email=test@example.org', 'commit', '--allow-empty', '-qm', name)
  return git('rev-parse', 'HEAD')
})

function registry() {
  const tags = { latest: 'old' }
  const labels = {}
  const writes = []
  const digest = body => 'sha256:' + createHash('sha256').update(body).digest('hex')
  const state = { tags, writes, send }
  async function request(url, options) {
    if (url.includes('/token?')) return Response.json({ token: 'test' })
    const tag = url.split('/').pop()
    if (options.method === 'PUT') {
      assert.equal(tag, 'latest')
      if (state.fail === 'before') throw Error('interrupted')
      writes.push(tag)
      tags.latest = state.fail === 'wrong' ? 'other' : options.body.toString()
      if (state.fail === 'after') throw Error('response lost')
      return new Response(null, { status: 201 })
    }
    if (state.denied === tag) return new Response(null, { status: 403 })
    if (!tags[tag] || (state.hidden === tag && !options.method)) {
      return Response.json({ errors: [{ code: 'MANIFEST_UNKNOWN' }] }, { status: 404 })
    }
    return new Response(tags[tag], { headers: { 'docker-content-digest': digest(tags[tag]) } })
  }
  function send(sha) {
    function docker(command, ...args) {
      const ref = args.at(-1)
      if (command === 'push') {
        const tag = ref.split(':').pop()
        writes.push(tag)
        tags[tag] = sha
        labels[digest(sha)] = sha
      } else if (command === 'image') {
        return JSON.stringify({ 'org.opencontainers.image.revision': labels[ref.split('@')[1]] })
      } else assert(['tag', 'pull'].includes(command))
    }
    return publish({ GITHUB_SHA: sha, GITHUB_REPOSITORY: 'test/example' }, request, docker, { digest: digest('old'), sha: parent })
  }
  return state
}

test('reverse completion, failed or skipped C, stale and equal retries', async () => {
  const { send, tags, writes } = registry()
  for (const sha of [B, A, A, B]) await send(sha)
  assert.equal(tags.latest, B)
  assert.deepEqual(writes, ['sha-' + B, 'latest', 'sha-' + A])
})

test('delayed middle build still gets its SHA tag', async () => {
  const { send, tags } = registry()
  for (const sha of [A, C, B]) await send(sha)
  assert.equal(tags.latest, C)
  assert.equal(tags['sha-' + B], B)
})

test('denied lookup never authorizes a write to that tag', async () => {
  for (const denied of ['sha-' + A, 'latest']) {
    const r = registry()
    r.denied = denied
    await assert.rejects(r.send(A), /403/)
    assert(!r.writes.includes(denied))
  }
})

test('only the verified legacy manifest can bootstrap promotion', async () => {
  const { send, tags, writes } = registry()
  tags.latest = 'unknown'
  await assert.rejects(send(C), /Unknown latest/)
  assert.deepEqual(writes, ['sha-' + C])
  tags.latest = 'old'
  await send(C)
  assert.equal(tags.latest, C)
})

test('missing latest never authorizes promotion', async () => {
  const { send, tags, writes } = registry()
  delete tags.latest
  await assert.rejects(send(A), /latest: 404/)
  assert.deepEqual(writes, ['sha-' + A])
})

test('retry before or after PUT reuses the published digest', async () => {
  for (const fail of ['before', 'after']) {
    const r = registry()
    r.fail = fail
    await assert.rejects(r.send(A), /interrupted|lost/)
    r.fail = null
    await r.send(A)
    assert.deepEqual(r.writes, ['sha-' + A, 'latest'])
    assert.equal(r.tags.latest, A)
  }
})

test('detects incorrect promotion and mismatched existing SHA tag', async () => {
  const r = registry()
  r.fail = 'wrong'
  await assert.rejects(r.send(A), /equal/)
  r.tags['sha-' + B] = A
  await assert.rejects(r.send(B), /Wrong SHA/)
})

test('false MANIFEST_UNKNOWN cannot roll latest back or replace a SHA tag', async () => {
  for (const hidden of ['latest', 'sha-' + A]) {
    const r = registry()
    await r.send(A)
    await r.send(B)
    r.hidden = hidden
    r.writes.length = 0
    await assert.rejects(r.send(A), /404|absence/)
    assert.deepEqual(r.writes, [])
    assert.equal(r.tags.latest, B)
  }
})
