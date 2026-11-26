/** Machine-readable failure categories. Messages never contain secrets or ciphertext. */
export type CryptoErrorCode =
  | 'invalid_argument'
  | 'invalid_format'
  | 'unsupported_version'
  | 'invalid_kdf_params'
  | 'decryption_failed'
  | 'invalid_checksum'

export class CryptoError extends Error {
  readonly code: CryptoErrorCode
  constructor(code: CryptoErrorCode, message: string) {
    super(message)
    this.name = 'CryptoError'
    this.code = code
  }
}

/** Byte arrays are always backed by a plain ArrayBuffer so they are valid WebCrypto inputs. */
export type Bytes = Uint8Array<ArrayBuffer>
