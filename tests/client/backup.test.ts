import { describe, expect, test } from 'bun:test'
import { encodeBackupPayload, MAX_BACKUP_RECORDS, parseBackupPayload } from '../../src/client/features/backup/payload'
import { planImport, selectForImport, summarize } from '../../src/client/features/backup/plan'
import { isOpenable } from '../../src/client/features/entries/url'
import { RECORD_LIMITS, type RecordData } from '../../src/client/features/entries/record'

const rec = (title: string, extra: Partial<RecordData> = {}): RecordData => ({ title, username: 'user', password: 'synthetic-pw', url: '', notes: '', ...extra })
const encode = (value: unknown) => new TextEncoder().encode(JSON.stringify(value))
const base = { format: 'kitty-manager-backup', v: 1, createdAt: '2026-11-26T10:00:00.000Z', records: [rec('A')] }

describe('backup payload', () => {
  test('round trips exactly the five record fields and nothing else', () => {
    const bytes = encodeBackupPayload([rec('Mail', { url: 'https://example.com', notes: 'n' }), rec('Bank')], new Date('2026-11-26T10:00:00Z'))
    const parsed = parseBackupPayload(bytes)
    expect(parsed).toEqual({ ok: true, payload: { createdAt: '2026-11-26T10:00:00.000Z', records: [rec('Mail', { url: 'https://example.com', notes: 'n' }), rec('Bank')] } })
    const json = JSON.parse(new TextDecoder().decode(bytes))
    expect(Object.keys(json).sort()).toEqual(['createdAt', 'format', 'records', 'v'])
    expect(Object.keys(json.records[0]).sort()).toEqual(['notes', 'password', 'title', 'url', 'username'])
  })

  test('extra properties on records are never exported (no ids, revisions or state leak into backups)', () => {
    const dirty = { ...rec('X'), id: 'record-id', revision: 7, vaultId: 'v' } as RecordData
    expect(new TextDecoder().decode(encodeBackupPayload([dirty]))).not.toMatch(/record-id|revision|vaultId/)
  })

  test('is strict: anything unexpected rejects the whole backup', () => {
    const bad = (value: unknown) => parseBackupPayload(encode(value))
    expect(bad(base).ok).toBe(true)
    expect(bad({ ...base, format: 'other' })).toEqual({ ok: false, reason: 'invalid' })
    expect(bad({ ...base, v: 2 })).toEqual({ ok: false, reason: 'unsupported' })
    expect(bad({ ...base, extra: 1 })).toEqual({ ok: false, reason: 'invalid' })
    expect(bad({ ...base, createdAt: 'yesterday' })).toEqual({ ok: false, reason: 'invalid' })
    expect(bad({ ...base, createdAt: 5 })).toEqual({ ok: false, reason: 'invalid' })
    expect(bad({ ...base, records: 'x' })).toEqual({ ok: false, reason: 'invalid' })
    expect(bad({ ...base, records: [{ ...rec('A'), extra: 'x' }] })).toEqual({ ok: false, reason: 'invalid' })
    expect(bad({ ...base, records: [{ title: 'A' }] })).toEqual({ ok: false, reason: 'invalid' })
    expect(bad({ ...base, records: [{ ...rec('A'), password: 5 }] })).toEqual({ ok: false, reason: 'invalid' })
    expect(bad({ ...base, records: [rec('')] })).toEqual({ ok: false, reason: 'invalid' }) // empty title
    expect(bad({ ...base, records: [rec('A', { notes: 'x'.repeat(RECORD_LIMITS.notes + 1) })] })).toEqual({ ok: false, reason: 'invalid' })
    expect(bad({ ...base, records: Array.from({ length: MAX_BACKUP_RECORDS + 1 }, (_, i) => rec(`r${i}`)) })).toEqual({ ok: false, reason: 'too_many' })
    for (const junk of [null, 5, 'text', [], [rec('A')]]) expect(bad(junk).ok).toBe(false)
    expect(parseBackupPayload(new TextEncoder().encode('{not json')).ok).toBe(false)
    expect(parseBackupPayload(new Uint8Array([0xff, 0xfe, 0xfd])).ok).toBe(false) // invalid UTF-8
  })

  test('markup in records stays inert text (no parsing, no HTML)', () => {
    const evil = rec('<img src=x onerror=alert(1)>', { notes: '<script>alert(1)</script>' })
    const parsed = parseBackupPayload(encodeBackupPayload([evil]))
    expect(parsed.ok && parsed.payload.records[0]).toEqual(evil)
  })
})

describe('imported content is never trusted', () => {
  test('a dangerous URL from a backup stays inert text and can never be opened', () => {
    for (const url of ['javascript:alert(1)', 'data:text/html,<script>1</script>', 'file:///etc/passwd', 'intent://x#Intent;end', 'tg://resolve?domain=x']) {
      const parsed = parseBackupPayload(encodeBackupPayload([rec('Evil', { url })]))
      expect(parsed.ok && parsed.payload.records[0]!.url).toBe(url) // stored verbatim as text
      expect([url, isOpenable(url)]).toEqual([url, false]) // but the open action re-validates and refuses
    }
  })
})

describe('import plan', () => {
  const existing = [rec('Mail', { username: 'me' }), rec('Bank')]

  test('classifies new, identical, similar and in-backup duplicates', () => {
    const incoming = [rec('Shop'), rec('Mail', { username: 'me' }), rec('mail ', { username: 'ME', password: 'other' }), rec('Shop'), rec('Bank')]
    const plan = planImport(existing, incoming)
    expect(plan.map((p) => p.status)).toEqual(['new', 'identical', 'similar', 'duplicate_in_backup', 'identical'])
    expect(summarize(plan)).toEqual({ total: 5, new: 1, identical: 2, similar: 1, duplicateInBackup: 1 })
  })

  test('similar records are kept (never overwritten) or skipped, by explicit choice; identical ones never written', () => {
    const plan = planImport(existing, [rec('Mail', { username: 'me', password: 'changed' }), rec('Shop'), rec('Bank')])
    expect(selectForImport(plan, 'keep_both').map((r) => r.title)).toEqual(['Mail', 'Shop'])
    expect(selectForImport(plan, 'skip').map((r) => r.title)).toEqual(['Shop'])
  })

  test('into an empty vault everything is new, and a later same-identity record is flagged', () => {
    const plan = planImport([], [rec('A'), rec('A', { password: 'different' })])
    expect(plan.map((p) => p.status)).toEqual(['new', 'similar'])
  })
})
