import type { RequestMap, RequestType, WorkerErrorCode, WorkerRequest, WorkerResponse } from '../workers/protocol'

/** The subset of the Worker API the client uses (lets tests inject a fake worker). */
export interface WorkerLike {
  postMessage(message: WorkerRequest): void
  terminate(): void
  onmessage: ((event: { data: WorkerResponse }) => void) | null
  onerror: ((event: unknown) => void) | null
  onmessageerror: ((event: unknown) => void) | null
}

export type WorkerFactory = () => WorkerLike

export class CryptoClientError extends Error {
  readonly code: WorkerErrorCode | 'cancelled' | 'worker_failed'
  constructor(code: CryptoClientError['code']) {
    super(code)
    this.name = 'CryptoClientError'
    this.code = code
  }
}

export function createBrowserWorker(): WorkerLike {
  return new Worker(new URL('../workers/crypto.worker.ts', import.meta.url), { type: 'module' }) as unknown as WorkerLike
}

interface Pending {
  resolve(value: unknown): void
  reject(error: CryptoClientError): void
}

/**
 * Client side of the crypto worker protocol.
 *
 * - `reset()` terminates the worker (dropping the DEK and any in-flight Argon2id run), rejects
 *   every pending call with `cancelled` and bumps `epoch`. A fresh worker is created lazily.
 * - Responses are only accepted from the current worker instance and only for known request ids,
 *   so a late response from a terminated worker can never resolve anything.
 * - A worker crash rejects all pending calls with `worker_failed` and discards the worker.
 * - Callers compare `epoch` before and after an await to detect a lock that happened meanwhile.
 */
export class CryptoClient {
  readonly #factory: WorkerFactory
  #worker: WorkerLike | null = null
  #nextId = 1
  #pending = new Map<number, Pending>()
  #epoch = 0

  constructor(factory: WorkerFactory) {
    this.#factory = factory
  }

  get epoch(): number {
    return this.#epoch
  }

  call<K extends RequestType>(type: K, params: RequestMap[K]['params']): Promise<RequestMap[K]['result']> {
    const worker = this.#ensureWorker()
    const id = this.#nextId++
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve: resolve as (value: unknown) => void, reject })
      try {
        worker.postMessage({ id, type, params } as WorkerRequest)
      } catch {
        // e.g. DataCloneError: the request never reached the worker, so settle it here.
        this.#pending.delete(id)
        reject(new CryptoClientError('worker_failed'))
        this.#discardWorker(new CryptoClientError('worker_failed'))
      }
    })
  }

  /** Terminates the worker and cancels all pending operations. */
  reset(): void {
    this.#epoch++
    this.#discardWorker(new CryptoClientError('cancelled'))
  }

  #ensureWorker(): WorkerLike {
    if (this.#worker) return this.#worker
    const worker = this.#factory()
    worker.onmessage = (event) => {
      if (this.#worker !== worker) return // stale: from a terminated worker
      const response = event.data
      const pending = this.#pending.get(response.id)
      if (!pending) return
      this.#pending.delete(response.id)
      if (response.ok) pending.resolve(response.result)
      else pending.reject(new CryptoClientError(response.code))
    }
    const failed = () => {
      if (this.#worker === worker) {
        this.#epoch++
        this.#discardWorker(new CryptoClientError('worker_failed'))
      }
    }
    worker.onerror = failed
    worker.onmessageerror = failed
    this.#worker = worker
    return worker
  }

  #discardWorker(reason: CryptoClientError): void {
    const worker = this.#worker
    this.#worker = null
    if (worker) {
      worker.onmessage = null
      worker.onerror = null
      worker.onmessageerror = null
      worker.terminate()
    }
    const pending = [...this.#pending.values()]
    this.#pending.clear()
    for (const entry of pending) entry.reject(reason)
  }
}
