// Write authorisation: proof that a vault mutation was approved by someone holding the unlocked
// vault, not merely a valid Telegram session.
//
// Each vault has an ECDSA P-256 (SHA-256) write key. The public key (SPKI) is registered with
// the server when the vault is created (atomically, and never replaceable afterwards); the private key (PKCS#8) is sealed under the DEK with
// AES-256-GCM and stored with the vault, so every device that can unlock the vault can sign and
// nobody else can. The server verifies a signature over a canonical message before it applies a
// write; see docs/account-takeover-protection.md.
//
// Message (all integers big-endian, lp = u16 length prefix):
//   lp("kitty-manager/write/v1") | lp(op) | lp(vaultId) | lp(recordId or "") |
//   u32 expectedRevision (0 = none) | SHA-256(payload as UTF-8) | lp(challenge)
// The domain string separates it from any other use of the key; the server-issued single-use
// challenge makes every signature valid for exactly one request.

import { open, sealWithNonce } from './aead'
import { fromBase64Url, toBase64Url } from './encoding'
import { CryptoError, type Bytes } from './errors'
import { decodeRecordEnvelope, encodeRecordEnvelope, writeKeyAad } from './format'
import { generateNonce } from './random'

export const WRITE_DOMAIN = 'kitty-manager/write/v1'
export const WRITE_OPS = ['create-entry', 'update-entry', 'delete-entry', 'import-entries', 'replace-wrapped-key', 'set-recovery'] as const
export type WriteOp = (typeof WRITE_OPS)[number]

/** SPKI of a P-256 key is 91 bytes. */
export const WRITE_KEY_SPKI_LENGTH = 91
export const SIGNATURE_LENGTH = 64
/** Upper bound for the sealed key envelope (PKCS#8 ~138 B + SPKI 91 B + framing + nonce/tag). */
export const MAX_SEALED_WRITE_KEY_BYTES = 512

export interface WriteFields {
  op: WriteOp
  vaultId: string
  /** Record id for entry operations, '' otherwise. */
  recordId: string
  /** Revision the caller expects; 0 when the operation has none (create). */
  expectedRevision: number
  /** The request's secret-free payload text: envelope, wrapped key, key pair, or ''. */
  payload: string
  challenge: string
}

const utf8 = (text: string): Bytes => new TextEncoder().encode(text)

function lp(bytes: Uint8Array): Bytes {
  if (bytes.length > 0xffff) throw new CryptoError('invalid_argument', 'field too long')
  const out = new Uint8Array(2 + bytes.length)
  out[0] = bytes.length >> 8
  out[1] = bytes.length & 0xff
  out.set(bytes, 2)
  return out
}

/** Canonical bytes that are signed and verified. */
export async function writeMessage(fields: WriteFields): Promise<Bytes> {
  if (!(WRITE_OPS as readonly string[]).includes(fields.op)) throw new CryptoError('invalid_argument', 'unknown operation')
  if (!Number.isInteger(fields.expectedRevision) || fields.expectedRevision < 0 || fields.expectedRevision > 0xffffffff) {
    throw new CryptoError('invalid_argument', 'bad revision')
  }
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(fields.payload)))
  const revision = new Uint8Array(4)
  new DataView(revision.buffer).setUint32(0, fields.expectedRevision)
  const parts = [
    lp(utf8(WRITE_DOMAIN)),
    lp(utf8(fields.op)),
    lp(utf8(fields.vaultId)),
    lp(utf8(fields.recordId)),
    revision,
    digest,
    lp(utf8(fields.challenge)),
  ]
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}

export interface GeneratedWriteKey {
  /** Public verification key, SPKI. Safe to send to the server. */
  spki: Bytes
  /** Private key, PKCS#8. Secret: seal it and zero it immediately. */
  pkcs8: Bytes
}

export async function generateWriteKey(): Promise<GeneratedWriteKey> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return {
    spki: new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)),
    pkcs8: new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey)),
  }
}

/** Seals the key pair under the DEK. Plaintext: u16 len(spki) | spki | pkcs8. */
export async function sealWriteKey(dek: CryptoKey, vaultId: string, key: GeneratedWriteKey): Promise<string> {
  const plain = new Uint8Array(2 + key.spki.length + key.pkcs8.length)
  plain[0] = key.spki.length >> 8
  plain[1] = key.spki.length & 0xff
  plain.set(key.spki, 2)
  plain.set(key.pkcs8, 2 + key.spki.length)
  try {
    const nonce = generateNonce()
    return encodeRecordEnvelope(nonce, await sealWithNonce(dek, nonce, plain, writeKeyAad(vaultId)))
  } finally {
    plain.fill(0)
  }
}

/** Opens the sealed key; returns the registered SPKI and a non-extractable signing key. */
export async function openWriteKey(
  dek: CryptoKey,
  vaultId: string,
  envelope: unknown,
): Promise<{ spki: Bytes; signingKey: CryptoKey }> {
  const { nonce, sealed } = decodeRecordEnvelope(envelope)
  const plain = await open(dek, nonce, sealed, writeKeyAad(vaultId))
  try {
    const spkiLength = (plain[0]! << 8) | plain[1]!
    if (spkiLength !== WRITE_KEY_SPKI_LENGTH || plain.length <= 2 + spkiLength) {
      throw new CryptoError('invalid_format', 'bad write key')
    }
    const spki = plain.slice(2, 2 + spkiLength)
    const signingKey = await crypto.subtle.importKey(
      'pkcs8',
      plain.slice(2 + spkiLength),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    )
    return { spki, signingKey }
  } finally {
    plain.fill(0)
  }
}

export async function signWrite(signingKey: CryptoKey, fields: WriteFields): Promise<string> {
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey, await writeMessage(fields))
  return toBase64Url(new Uint8Array(signature))
}

/** Structural check of a registered public key (no secrets involved): a valid P-256 SPKI. */
export async function checkWritePublicKey(text: unknown): Promise<boolean> {
  try {
    const spki = fromBase64Url(text, WRITE_KEY_SPKI_LENGTH)
    if (spki.length !== WRITE_KEY_SPKI_LENGTH) return false
    await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    return true
  } catch {
    return false
  }
}

/** Server-side verification. Returns false on any problem (malformed key or signature included). */
export async function verifyWrite(publicKey: string, fields: WriteFields, signature: unknown): Promise<boolean> {
  try {
    const sig = fromBase64Url(signature, SIGNATURE_LENGTH)
    if (sig.length !== SIGNATURE_LENGTH) return false
    const key = await crypto.subtle.importKey(
      'spki',
      fromBase64Url(publicKey, WRITE_KEY_SPKI_LENGTH),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    )
    return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, await writeMessage(fields))
  } catch {
    return false
  }
}
