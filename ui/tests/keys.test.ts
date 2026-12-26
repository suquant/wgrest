// A key made by either road is the same kind of key, and the code of a file reads back.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import jsQR from 'jsqr'
import { fill, newKey, qr, secret } from '../src/lib/keys.ts'

const bytes = (base64: string) => Buffer.from(base64, 'base64')
// The public key WebCrypto derives from a raw private key.
async function derived(key: string) {
  const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), bytes(key)])
  const jwk = await crypto.subtle.exportKey('jwk', await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'X25519' }, true, ['deriveBits']))
  return Buffer.from(jwk.x!, 'base64url').toString('base64')
}

test('keys made with and without WebCrypto agree', async () => {
  for (const subtle of [crypto.subtle, undefined]) {
    const key = await newKey(subtle)
    assert.equal(bytes(key.private).length, 32)
    assert.equal(key.public, await derived(key.private))
  }
})

test('the code reads back', () => {
  const file = fill('[Interface]\nPrivateKey = <private key>\nAddress = 192.0.2.11/32\n', 'aGVsbG8=')
  assert.match(file, /PrivateKey = aGVsbG8=\n/)
  const { size, path } = qr(file)
  const scale = 4
  const side = size * scale
  const image = new Uint8ClampedArray(side * side * 4).fill(255)
  for (const [, x, y] of path.matchAll(/M(\d+) (\d+)h1v1h-1z/g))
    for (let dy = 0; dy < scale; dy++)
      for (let dx = 0; dx < scale; dx++) image.fill(0, ((Number(y) * scale + dy) * side + Number(x) * scale + dx) * 4, ((Number(y) * scale + dy) * side + Number(x) * scale + dx) * 4 + 3)
  assert.equal(jsQR(image, side, side)?.data, file)
})

test('a two-step secret is 160 bits of base32', () => {
  assert.match(secret(), /^[A-Z2-7]{32}$/)
  assert.notEqual(secret(), secret())
})
