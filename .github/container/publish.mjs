import { pathToFileURL } from 'node:url'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { strict as assert } from 'node:assert'

// Verified unlabeled latest. Recheck before cutover.
const legacy = {
  digest: 'sha256:d1afad777857b114b982647b36c26e885a7090a49545aa6e145b81ac8f6e4573',
  sha: '9e35b959c13362cceff537e6622260a3ce3eb7ff',
}

const accept = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.oci.image.manifest.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.docker.distribution.manifest.v2+json',
].join(', ')

function docker(...args) {
  return execFileSync('docker', args, { encoding: 'utf8' })
}

export async function publish(env, request = fetch, run = docker, bootstrap = legacy) {
  const repo = env.GITHUB_REPOSITORY.toLowerCase()
  const image = 'ghcr.io/' + repo
  const sha = env.GITHUB_SHA
  const tag = 'sha-' + sha
  const auth = Buffer.from(env.GITHUB_ACTOR + ':' + env.GITHUB_TOKEN).toString('base64')
  const token = await request('https://ghcr.io/token?service=ghcr.io&scope=repository:' + repo + ':pull,push',
    { headers: { authorization: 'Basic ' + auth } })
  assert(token.ok, 'GHCR authentication failed: ' + token.status)
  const { token: bearer } = await token.json()
  assert(bearer, 'Missing GHCR token')
  const authorization = 'Bearer ' + bearer
  const url = 'https://ghcr.io/v2/' + repo + '/manifests/'

  async function read(ref, allowMissing = false) {
    const res = await request(url + ref, { headers: { authorization, accept } })
    if (allowMissing && res.status === 404) {
      const { errors } = await res.json()
      if (errors?.length === 1 && errors[0].code === 'MANIFEST_UNKNOWN') return null
    }
    assert(res.ok, 'Cannot read ' + ref + ': ' + res.status)
    const body = Buffer.from(await res.arrayBuffer())
    const digest = 'sha256:' + createHash('sha256').update(body).digest('hex')
    assert.equal(res.headers.get('docker-content-digest'), digest)
    return { digest, body, type: res.headers.get('content-type') }
  }

  function revision({ digest }) {
    const ref = image + '@' + digest
    run('pull', ref)
    const labels = JSON.parse(run('image', 'inspect', '--format', '{{json .Config.Labels}}', ref))
    return labels?.['org.opencontainers.image.revision']
  }

  let candidate = await read(tag, true)
  if (!candidate) {
    const check = await request(url + tag, { method: 'HEAD', headers: { authorization, accept } })
    assert.equal(check.status, 404, 'Cannot confirm absence of ' + tag)
    run('tag', 'linode-dyndns:latest', image + ':' + tag)
    run('push', image + ':' + tag)
    candidate = await read(tag)
  }
  assert.equal(revision(candidate), sha, 'Wrong SHA tag revision')

  const latest = await read('latest')
  if (latest.digest === candidate.digest) return
  const current = latest.digest === bootstrap.digest ? bootstrap.sha : revision(latest)
  assert.match(current, /^[0-9a-f]{40}$/, 'Unknown latest revision')
  const base = execFileSync('git', ['merge-base', current, sha], { encoding: 'utf8' }).trim()
  if (base === sha && current !== sha) {
    console.log('Keeping newer latest at ' + current)
    return
  }
  assert(current !== sha && base === current, 'Conflicting latest digest or divergent history')

  // Copy the exact manifest, including any index and attestations.
  const result = await request(url + 'latest', {
    method: 'PUT', headers: { authorization, 'content-type': candidate.type }, body: candidate.body,
  })
  assert.equal(result.status, 201, 'GHCR promotion failed')
  assert.equal((await read('latest')).digest, candidate.digest)
  console.log('Promoted ' + sha + ' at ' + candidate.digest)
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) await publish(process.env)
