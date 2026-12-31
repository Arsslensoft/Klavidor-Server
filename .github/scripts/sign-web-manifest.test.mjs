// The web vault's release signature (docs/web-integrity.md), with keys made here and thrown away.
//   node --test .github/scripts/sign-web-manifest.test.mjs
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, generateKeyPairSync, verify } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { it } from 'node:test'
import { fileURLToPath } from 'node:url'

const script = fileURLToPath(new URL('./sign-web-manifest.mjs', import.meta.url))
const commit = '0123456789abcdef0123456789abcdef01234567'

/** A web build of one file, a pair of keys, and the list that names them; then the script on it. */
function sign(postQuantum, run) {
  const work = mkdtempSync(join(tmpdir(), 'web-sign-'))
  try {
    const dist = join(work, 'dist')
    mkdirSync(dist)
    const page = Buffer.from('<!doctype html>\n')
    writeFileSync(join(dist, 'index.html'), page)
    const hashes = {
      sha256: createHash('sha256').update(page).digest('hex'),
      sha384: createHash('sha384').update(page).digest('base64'),
    }
    const manifest = JSON.stringify({ version: 1, release: '1.0.0', commit, files: { 'index.html': hashes } })
    writeFileSync(join(dist, 'web-manifest.json'), manifest)

    const ed25519 = generateKeyPairSync('ed25519')
    const other = generateKeyPairSync(postQuantum)
    const raw = (key, length) => key.export({ type: 'spki', format: 'der' }).subarray(-length)
    const publicKeys = [raw(ed25519.publicKey, 32), raw(other.publicKey, postQuantum === 'ml-dsa-87' ? 2592 : 1952)]
    const keyId = createHash('sha256').update(Buffer.concat(publicKeys)).digest('hex').slice(0, 32)
    const list = join(work, 'keys.md')
    writeFileSync(list, [keyId, ...publicKeys.map((one) => one.toString('base64'))].join('\n'))

    const pem = (key) => key.export({ type: 'pkcs8', format: 'pem' })
    const env = {
      ...process.env,
      GITHUB_OUTPUT: '',
      WEB_MANIFEST_KEY_LIST: list,
      WEB_MANIFEST_ED25519_KEY: pem(ed25519.privateKey),
      WEB_MANIFEST_MLDSA87_KEY: pem(other.privateKey),
    }
    const result = spawnSync(process.execPath, [script, dist, '1.0.0', commit], { env, encoding: 'utf8' })
    run({ result, dist, manifest, keyId, ed25519: ed25519.publicKey, other: other.publicKey })
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}

it('signs with Ed25519 and ML-DSA-87', () => {
  sign('ml-dsa-87', ({ result, dist, manifest, keyId, ed25519, other }) => {
    assert.equal(result.status, 0, result.stdout + result.stderr)
    const signed = JSON.parse(readFileSync(join(dist, 'web-manifest.sig.json'), 'utf8'))
    assert.deepEqual(Object.keys(signed).sort(), ['ed25519', 'keyId', 'mldsa87'])
    assert.equal(signed.keyId, keyId)
    assert.equal(Buffer.from(signed.mldsa87, 'base64').length, 4627)
    const message = Buffer.from(`klavidor-web-manifest-v1\n${manifest}`)
    assert.ok(verify(null, message, ed25519, Buffer.from(signed.ed25519, 'base64')))
    assert.ok(verify(null, message, other, Buffer.from(signed.mldsa87, 'base64')))
  })
})

it('refuses an ML-DSA-65 key', () => {
  sign('ml-dsa-65', ({ result, dist }) => {
    assert.equal(result.status, 1, result.stdout + result.stderr)
    assert.match(result.stdout, /not an ml-dsa-87 key/)
    assert.equal(existsSync(join(dist, 'web-manifest.sig.json')), false)
  })
})
