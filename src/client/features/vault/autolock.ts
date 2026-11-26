// Inactivity timer for auto-lock. Pure logic with injectable clock/timers so it is unit-testable.
//
// `poke()` only moves a deadline (cheap enough to call on every pointer event); a single timer
// wakes up at the deadline. `check()` re-evaluates the deadline immediately, which covers
// background tabs where timers are throttled or frozen.

export interface Clock {
  now(): number
  setTimeout(callback: () => void, ms: number): unknown
  clearTimeout(handle: unknown): void
}

const realClock: Clock = {
  now: () => Date.now(),
  setTimeout: (callback, ms) => setTimeout(callback, ms),
  clearTimeout: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
}

export class InactivityTimer {
  readonly #timeoutMs: () => number
  readonly #onTimeout: () => void
  readonly #clock: Clock
  #deadline = 0
  #handle: unknown = null
  #running = false

  constructor(timeoutMs: () => number, onTimeout: () => void, clock: Clock = realClock) {
    this.#timeoutMs = timeoutMs
    this.#onTimeout = onTimeout
    this.#clock = clock
  }

  get running(): boolean {
    return this.#running
  }

  start(): void {
    this.#running = true
    this.poke()
  }

  stop(): void {
    this.#running = false
    if (this.#handle !== null) this.#clock.clearTimeout(this.#handle)
    this.#handle = null
  }

  /** Records user activity: the lock is now due `timeoutMs` from now. */
  poke(): void {
    if (!this.#running) return
    this.#deadline = this.#clock.now() + this.#timeoutMs()
    this.#schedule(this.#timeoutMs())
  }

  /** Locks right away if the deadline has passed (call when the page becomes visible again). */
  check(): void {
    if (this.#running && this.#clock.now() >= this.#deadline) this.#fire()
  }

  #schedule(ms: number): void {
    if (this.#handle !== null) return // one timer; it re-arms itself if the deadline moved
    this.#handle = this.#clock.setTimeout(() => {
      this.#handle = null
      const remaining = this.#deadline - this.#clock.now()
      if (remaining <= 0) this.#fire()
      else if (this.#running) this.#schedule(remaining)
    }, ms)
  }

  #fire(): void {
    this.stop()
    this.#onTimeout()
  }
}
