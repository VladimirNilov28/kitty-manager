// Typed wrappers around the REST API (docs/vault-api.md). Only ids, revisions, wrapped keys and
// ciphertext envelopes ever pass through here; plaintext never reaches this module.

import type {
  AuthUser,
  ChallengeResponse,
  EntriesBatchResponse,
  EntryDto,
  EntryListResponse,
  EntryResponse,
  MeResponse,
  VaultDto,
  VaultResponse,
} from '../../shared/api'
import { api, ApiError } from './http'

export async function fetchMe(): Promise<AuthUser | null> {
  try {
    return ((await api<MeResponse>('GET', '/api/auth/me', { expectUnauthorized: true })) as MeResponse).user
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) return null
    throw err
  }
}

export async function exchangeInitData(initData: string): Promise<AuthUser> {
  return ((await api<MeResponse>('POST', '/api/auth/telegram', { body: { initData }, expectUnauthorized: true })) as MeResponse)
    .user
}

export async function logout(): Promise<void> {
  await api('POST', '/api/auth/logout', { expectUnauthorized: true })
}

export async function getVault(): Promise<VaultDto | null> {
  try {
    return ((await api<VaultResponse>('GET', '/api/vault')) as VaultResponse).vault
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null
    throw err
  }
}

/** Header form of a write authorisation (challenge + signature); see src/crypto/writeauth.ts. */
export interface WriteProof {
  challenge: string
  signature: string
}

const proofHeaders = (proof: WriteProof): Record<string, string> => ({
  'x-kitty-challenge': proof.challenge,
  'x-kitty-signature': proof.signature,
})

export async function postVault(id: string, wrappedKey: string, writeKey: string, sealedWriteKey: string): Promise<VaultDto> {
  return (
    (await api<VaultResponse>('POST', '/api/vault', { body: { id, wrappedKey, writeKey, sealedWriteKey } })) as VaultResponse
  ).vault
}

/** A single-use challenge for one signed write. */
export async function postChallenge(): Promise<string> {
  return ((await api<ChallengeResponse>('POST', '/api/vault/challenges')) as ChallengeResponse).challenge
}

/** Stores or replaces the recovery envelope (signed; compare-and-swap on the recovery revision). */
export async function putRecovery(envelope: string, expectedRevision: number, proof: WriteProof): Promise<VaultDto> {
  return (
    (await api<VaultResponse>('PUT', '/api/vault/recovery', {
      body: { envelope, expectedRevision },
      headers: proofHeaders(proof),
    })) as VaultResponse
  ).vault
}

/** Signed bulk creation of encrypted entries (backup import): all or nothing. */
export async function postEntriesBatch(entries: { id: string; envelope: string }[], proof: WriteProof): Promise<EntryDto[]> {
  return (
    (await api<EntriesBatchResponse>('POST', '/api/vault/entries/batch', { body: { entries }, headers: proofHeaders(proof) })) as EntriesBatchResponse
  ).entries
}

export async function putWrappedKey(wrappedKey: string, expectedRevision: number, proof: WriteProof): Promise<VaultDto> {
  return (
    (await api<VaultResponse>('PUT', '/api/vault/wrapped-key', {
      body: { wrappedKey, expectedRevision },
      headers: proofHeaders(proof),
    })) as VaultResponse
  ).vault
}

export async function listEntries(after?: string): Promise<EntryListResponse> {
  const query = new URLSearchParams({ limit: '100' })
  if (after) query.set('after', after)
  return (await api<EntryListResponse>('GET', `/api/vault/entries?${query}`)) as EntryListResponse
}

export async function getEntry(id: string): Promise<EntryDto | null> {
  try {
    return ((await api<EntryResponse>('GET', `/api/vault/entries/${id}`)) as EntryResponse).entry
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null
    throw err
  }
}

export async function postEntry(id: string, envelope: string, proof: WriteProof): Promise<EntryDto> {
  return (
    (await api<EntryResponse>('POST', '/api/vault/entries', { body: { id, envelope }, headers: proofHeaders(proof) })) as EntryResponse
  ).entry
}

export async function putEntry(id: string, envelope: string, expectedRevision: number, proof: WriteProof): Promise<EntryDto> {
  return (
    (await api<EntryResponse>('PUT', `/api/vault/entries/${id}`, {
      body: { envelope, expectedRevision },
      headers: proofHeaders(proof),
    })) as EntryResponse
  ).entry
}

export async function deleteEntry(id: string, expectedRevision: number, proof: WriteProof): Promise<void> {
  await api('DELETE', `/api/vault/entries/${id}?expectedRevision=${expectedRevision}`, { headers: proofHeaders(proof) })
}
