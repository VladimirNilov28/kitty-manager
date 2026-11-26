// Import preview: classifies the records of a backup against what the vault already holds, and
// decides what would be written. Pure and deterministic; nothing here writes, overwrites or deletes.
//
//   new                 not in the vault
//   identical           every field equals an existing record (skipped: importing it again is pointless)
//   similar             same title and username as an existing record but other content (the user
//                       chooses: keep both, the default, or skip; never an overwrite)
//   duplicate_in_backup an earlier record of the same backup is identical (skipped)

import { recordsEqual, type RecordData } from '../entries/record'

export type ItemStatus = 'new' | 'identical' | 'similar' | 'duplicate_in_backup'
export type SimilarPolicy = 'keep_both' | 'skip'

export interface PlanItem {
  record: RecordData
  status: ItemStatus
}

const identity = (r: RecordData): string => `${r.title.trim().toLowerCase()}\u0000${r.username.trim().toLowerCase()}`

export function planImport(existing: readonly RecordData[], incoming: readonly RecordData[]): PlanItem[] {
  const identities = new Set(existing.map(identity))
  const earlier: RecordData[] = []
  return incoming.map((record) => {
    let status: ItemStatus
    if (earlier.some((r) => recordsEqual(r, record))) status = 'duplicate_in_backup'
    else if (existing.some((r) => recordsEqual(r, record))) status = 'identical'
    else if (identities.has(identity(record))) status = 'similar'
    else status = 'new'
    earlier.push(record)
    if (status === 'new' || status === 'similar') identities.add(identity(record))
    return { record, status }
  })
}

/** The records that will actually be created. */
export function selectForImport(plan: readonly PlanItem[], similar: SimilarPolicy): RecordData[] {
  return plan.filter((p) => p.status === 'new' || (p.status === 'similar' && similar === 'keep_both')).map((p) => p.record)
}

export interface PlanSummary {
  total: number
  new: number
  identical: number
  similar: number
  duplicateInBackup: number
}

export function summarize(plan: readonly PlanItem[]): PlanSummary {
  const count = (s: ItemStatus) => plan.filter((p) => p.status === s).length
  return { total: plan.length, new: count('new'), identical: count('identical'), similar: count('similar'), duplicateInBackup: count('duplicate_in_backup') }
}
