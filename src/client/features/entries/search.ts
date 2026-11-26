// Local search over decrypted records. Runs entirely in the browser: the query and the records
// never leave the device, and the password field is deliberately not searchable.

import type { RecordData } from './record'

export interface Searchable {
  data: RecordData | null
}

export function matchesQuery(record: RecordData, query: string): boolean {
  const q = query.trim().toLocaleLowerCase()
  if (q === '') return true
  return [record.title, record.username, record.url, record.notes].some((field) => field.toLocaleLowerCase().includes(q))
}

/** Records sorted by title; undecryptable ones are listed last and never match a query. */
export function filterAndSort<T extends Searchable & { id: string }>(items: readonly T[], query: string): T[] {
  const q = query.trim()
  return items
    .filter((item) => (item.data ? matchesQuery(item.data, q) : q === ''))
    .sort((a, b) => {
      if (!a.data || !b.data) return a.data ? -1 : b.data ? 1 : a.id.localeCompare(b.id)
      return a.data.title.localeCompare(b.data.title, undefined, { sensitivity: 'base' })
    })
}

/** Up to two initials for the local avatar. */
export function initials(title: string): string {
  const words = title.trim().split(/\s+/).filter(Boolean)
  if (words.length === 0) return '?'
  const letters = words.length === 1 ? [...words[0]!].slice(0, 2) : [[...words[0]!][0]!, [...words[1]!][0]!]
  return letters.join('').toLocaleUpperCase()
}

/** Deterministic hue (pink to rose range) so the same service always gets the same avatar colour. */
export function avatarTone(title: string): number {
  let hash = 0
  for (const char of title.toLocaleLowerCase()) hash = (hash * 31 + char.codePointAt(0)!) >>> 0
  return hash % 5
}
