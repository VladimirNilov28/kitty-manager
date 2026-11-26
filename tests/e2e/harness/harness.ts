// Runs the cryptographic core inside a real browser. Driven by tests/e2e/crypto.e2e.ts.
// Nothing here is shipped: it exists only to verify src/crypto outside Bun.
import {
  CryptoError,
  DEFAULT_KDF_PARAMS,
  KDF_LIMITS,
  changeMasterPassword,
  createVault,
  decryptRecord,
  deriveKek,
  encryptRecord,
  generatePassword,
  unlockVault,
} from '../../../src/crypto'
import { importAesKey, open, sealWithNonce } from '../../../src/crypto/aead'
import { argon2idRaw } from '../../../src/crypto/kdf'
import { sealRecord, wrapDek } from '../../../src/crypto/vault'

interface Check {
  name: string
  ok: boolean
  detail?: string
}

interface Vectors {
  argon2id: { passwordUtf8Hex: string; saltHex: string; memoryKiB: number; iterations: number; outputHex: string }[]
  records: { keyHex: string; nonceHex: string; vaultId: string; recordId: string; plaintextHex: string; envelope: string }[]
  wrappedKeys: {
    password: string
    vaultId: string
    saltHex: string
    nonceHex: string
    dekHex: string
    memoryKiB: number
    iterations: number
    wrappedKey: string
  }[]
}

const fromHex = (hex: string): Uint8Array<ArrayBuffer> =>
  new Uint8Array(hex.match(/../g)?.map((byte) => parseInt(byte, 16)) ?? [])
const toHex = (bytes: Uint8Array): string => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('')
const enc = (text: string) => new TextEncoder().encode(text)

async function rejects(promise: Promise<unknown>, code: string): Promise<boolean> {
  try {
    await promise
    return false
  } catch (err) {
    return err instanceof CryptoError && err.code === code
  }
}

async function runSuite() {
  const checks: Check[] = []
  const check = async (name: string, fn: () => Promise<boolean | string>) => {
    try {
      const result = await fn()
      checks.push({ name, ok: result === true, detail: result === true ? undefined : String(result) })
    } catch (err) {
      checks.push({ name, ok: false, detail: err instanceof Error ? `${err.name}: ${err.message}` : 'error' })
    }
  }
  const vectors = (await (await fetch('/tests/vectors/crypto-vectors.json')).json()) as Vectors

  await check('secure context with Web Crypto', async () => window.isSecureContext && !!crypto.subtle)

  await check('AES-256-GCM NIST test case 16', async () => {
    const key = await importAesKey(fromHex('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308'))
    const plaintext = fromHex(
      'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
    )
    const aad = fromHex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
    const iv = fromHex('cafebabefacedbaddecaf888')
    const sealed = await sealWithNonce(key, iv, plaintext, aad)
    const expected =
      '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b'
    const roundTrip = toHex(await open(key, iv, sealed, aad)) === toHex(plaintext)
    return toHex(sealed) === expected && roundTrip
  })

  for (const v of vectors.argon2id) {
    await check(`Argon2id reference vector m=${v.memoryKiB} t=${v.iterations}`, async () => {
      const out = await argon2idRaw(fromHex(v.passwordUtf8Hex), fromHex(v.saltHex), {
        memoryKiB: v.memoryKiB,
        iterations: v.iterations,
        parallelism: 1,
      })
      return toHex(out) === v.outputHex
    })
  }

  await check('Python-generated record envelopes decrypt and re-encode identically', async () => {
    for (const v of vectors.records) {
      const key = await importAesKey(fromHex(v.keyHex))
      const ctx = { vaultId: v.vaultId, recordId: v.recordId }
      if (toHex(await decryptRecord(key, ctx, v.envelope)) !== v.plaintextHex) return 'decrypt mismatch'
      if ((await sealRecord(key, ctx, fromHex(v.plaintextHex), fromHex(v.nonceHex))) !== v.envelope) return 'encode mismatch'
    }
    return true
  })

  await check('Python-generated wrapped key unlocks and re-wraps identically', async () => {
    const v = vectors.wrappedKeys[0]!
    await unlockVault(v.password, v.vaultId, v.wrappedKey)
    const params = { memoryKiB: v.memoryKiB, iterations: v.iterations, parallelism: 1 }
    const kek = await deriveKek(v.password, fromHex(v.saltHex), params)
    return (await wrapDek(fromHex(v.dekHex), kek, v.vaultId, params, fromHex(v.saltHex), fromHex(v.nonceHex))) === v.wrappedKey
  })

  const vaultId = 'harness-vault'
  const ctx = { vaultId, recordId: 'harness-record' }
  const { key, wrappedKey } = await createVault('harness password', vaultId)
  const envelope = await encryptRecord(key, ctx, enc('browser secret'))

  await check('round trip with default Argon2id parameters', async () => {
    const unlocked = await unlockVault('harness password', vaultId, wrappedKey)
    return new TextDecoder().decode(await decryptRecord(unlocked, ctx, envelope)) === 'browser secret'
  })
  await check('wrong password fails closed', () => rejects(unlockVault('nope', vaultId, wrappedKey), 'decryption_failed'))
  await check('modified ciphertext fails closed', () => {
    const bytes = Uint8Array.from(atob(envelope.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - (envelope.length % 4)) % 4)), (c) => c.charCodeAt(0))
    bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 1
    const tampered = btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
    return rejects(decryptRecord(key, ctx, tampered), 'decryption_failed')
  })
  await check('wrong record id fails closed', () => rejects(decryptRecord(key, { ...ctx, recordId: 'other' }, envelope), 'decryption_failed'))
  await check('hostile KDF parameters are refused', async () => {
    const bytes = Uint8Array.from(atob(wrappedKey.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - (wrappedKey.length % 4)) % 4)), (c) => c.charCodeAt(0))
    new DataView(bytes.buffer).setUint32(3, 0xffffffff)
    const hostile = btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
    return rejects(unlockVault('harness password', vaultId, hostile), 'invalid_kdf_params')
  })
  await check('master password rotation keeps records readable', async () => {
    const rotated = await changeMasterPassword({ currentPassword: 'harness password', newPassword: 'new password', vaultId, wrappedKey })
    const unlocked = await unlockVault('new password', vaultId, rotated)
    const readable = new TextDecoder().decode(await decryptRecord(unlocked, ctx, envelope)) === 'browser secret'
    return readable && (await rejects(unlockVault('harness password', vaultId, rotated), 'decryption_failed'))
  })
  await check('vault keys are non-extractable', async () => {
    if (key.extractable) return 'extractable'
    try {
      await crypto.subtle.exportKey('raw', key)
      return 'export succeeded'
    } catch {
      return true
    }
  })
  await check('password generator constraints', async () => {
    for (let i = 0; i < 200; i++) {
      const pw = generatePassword({ length: 16 })
      if (pw.length !== 16 || !/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/[0-9]/.test(pw) || !/[^A-Za-z0-9]/.test(pw)) return pw
    }
    return !/[0O1lI|]/.test(generatePassword({ length: 128, excludeAmbiguous: true }))
  })
  await check('nonces are unique across 2000 encryptions', async () => {
    const seen = new Set<string>()
    for (let i = 0; i < 2000; i++) seen.add((await encryptRecord(key, ctx, enc('x'))).slice(2, 18))
    return seen.size === 2000
  })

  return { userAgent: navigator.userAgent, checks }
}

/** Times Argon2id at the default cost and at the largest accepted cost. */
async function runBenchmark(rounds = 3) {
  const salt = new Uint8Array(16)
  const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!
  const time = async (params: { memoryKiB: number; iterations: number; parallelism: number }, n: number) => {
    const samples: number[] = []
    for (let i = 0; i < n; i++) {
      const start = performance.now()
      await deriveKek('benchmark password', salt, params)
      samples.push(performance.now() - start)
    }
    return Math.round(median(samples))
  }
  await deriveKek('warm up', salt, { memoryKiB: 19456, iterations: 2, parallelism: 1 }) // loads WASM
  return {
    userAgent: navigator.userAgent,
    default64MiBt3Ms: await time({ ...DEFAULT_KDF_PARAMS }, rounds),
    owaspMin19MiBt2Ms: await time({ memoryKiB: 19456, iterations: 2, parallelism: 1 }, rounds),
    maxLimit128MiBt6Ms: await time({ memoryKiB: KDF_LIMITS.maxMemoryKiB, iterations: KDF_LIMITS.maxIterations, parallelism: 1 }, 1),
  }
}

Object.assign(window, { runSuite, runBenchmark })
