// Shared by the server (verification) and the client (signing): the exact text a bulk-import
// signature covers. One definition, so the two sides cannot drift apart.

/** Entries per signed batch; the 128 KiB request cap bounds the byte size as well. */
export const MAX_BATCH_ENTRIES = 50

/** Per entry the id, a line feed and the envelope, in order, entries separated by a line feed. */
export const batchPayload = (entries: readonly { id: string; envelope: string }[]): string =>
  entries.map((e) => `${e.id}\n${e.envelope}`).join('\n')
