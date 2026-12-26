// Keys and codes, made in the browser. Over plain HTTP there is no `crypto.subtle`, so the key
// then comes from a small library over `getRandomValues`, loaded only when needed.

import { encode } from 'uqr'

export type Key = { private: string; public: string }

const base64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes))

export async function newKey(subtle: SubtleCrypto | undefined = globalThis.crypto.subtle): Promise<Key> {
  if (subtle) {
    try {
      const pair = (await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair
      const [pkcs8, raw] = await Promise.all([subtle.exportKey('pkcs8', pair.privateKey), subtle.exportKey('raw', pair.publicKey)])
      return { private: base64(new Uint8Array(pkcs8).slice(-32)), public: base64(new Uint8Array(raw)) }
    } catch {
      // A browser without X25519 in WebCrypto takes the other road.
    }
  }
  const { x25519 } = await import('@noble/curves/ed25519.js')
  const secretKey = x25519.utils.randomSecretKey()
  return { private: base64(secretKey), public: base64(x25519.getPublicKey(secretKey)) }
}

/** Puts the private key into the one gap of the file the server printed. */
export const fill = (file: string, privateKey: string) => file.replace('<private key>', () => privateKey)

/** The code as one SVG path on a grid of `size` cells. */
export function qr(text: string): { size: number; path: string } {
  const { data, size } = encode(text, { border: 0 })
  let path = ''
  data.forEach((row, y) => row.forEach((on, x) => (path += on ? `M${x} ${y}h1v1h-1z` : '')))
  return { size, path }
}

/** 160 bits for two-step codes, in base32. */
export function secret(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  return Array.from(bytes, (b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[b & 31]).join('')
}
