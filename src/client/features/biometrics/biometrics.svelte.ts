// Biometric unlock state machine. Separate from the vault store (cryptographic lock state) and the
// session (Telegram authentication): this module only coordinates the native prompt, Telegram's
// token slot and the device-local enrollment record, and hands the resulting token to the worker.
//
// Invariants:
// - A successful native prompt never unlocks anything by itself: the worker must open the
//   biometric envelope with the token (AES-GCM, bound to account/vault/device/enrollment).
// - Every await re-checks the vault's lifecycle generation and the signed-in account; a result that
//   arrives after a lock, logout or account switch is discarded and its token dropped.
// - Enrollment fails closed: partial progress is rolled back, and anything that cannot be rolled back
//   leaves no usable enrollment.
// - The token lives in a local variable only for as long as it takes to hand it over.

import { session } from '../auth/session.svelte'
import { vault } from '../vault/vault.svelte'
import { biometricService, type BiometricService, type BiometricType } from '../../services/biometric'
import { getWebApp } from '../../services/telegram'
import { checkEnrollment, EnrollmentStore, type Enrollment, type EnrollmentProblem } from './enrollment'

export type BiometricStatus =
  /** Not checked yet. */
  | 'loading'
  /** This Telegram client has no BiometricManager (older version, desktop, Telegram Web). */
  | 'unsupported'
  /** The device reports no usable biometrics. */
  | 'unavailable'
  /** Biometric access was refused or revoked for Kitty Manager. */
  | 'denied'
  | 'not_enrolled'
  /** A local enrollment exists but cannot be used (other vault/device, interrupted, token gone). */
  | 'invalid'
  | 'enrolled'

export type InvalidReason = EnrollmentProblem | 'token_missing' | 'token_mismatch'

export type UnlockOutcome = 'ok' | 'cancelled' | 'failed' | 'unavailable' | 'stale'

export type EnrollResult =
  | { ok: true }
  | {
      ok: false
      reason:
        | 'wrong_password'
        | 'denied'
        | 'unavailable'
        | 'cancelled'
        | 'confirm_replace'
        | 'token_failed'
        | 'storage_failed'
        | 'inconsistent'
        | 'locked'
        | 'server'
    }

export type DisableResult = { local: boolean; token: boolean }

const REASON_UNLOCK = 'Unlock your Kitty Manager vault'
const REASON_ACCESS = 'Allow Kitty Manager to unlock your vault with biometrics on this device'
const REASON_ENROLL = 'Confirm to enable biometric unlock on this device'

export class BiometricStore {
  status = $state<BiometricStatus>('loading')
  type = $state<BiometricType | null>(null)
  invalidReason = $state<InvalidReason | null>(null)
  busy = $state<'idle' | 'unlocking' | 'enrolling' | 'disabling'>('idle')
  /** Result of the last unlock attempt, for the unlock screen. */
  lastUnlock = $state<UnlockOutcome | null>(null)
  /** A token is stored in Telegram that this account does not own an enrollment for. */
  foreignToken = $state(false)

  /** Enrollment whose token failed to open its envelope in this session: not offered again until re-enrolled. */
  #mismatched: string | null = null

  readonly #svc: BiometricService
  readonly #store: EnrollmentStore

  constructor(svc: BiometricService = biometricService, store: EnrollmentStore = new EnrollmentStore()) {
    this.#svc = svc
    this.#store = store
  }

  get platform(): string | undefined {
    return getWebApp()?.platform
  }

  /** Re-reads capability, permission and enrollment state. Safe to call at any time. */
  async refresh(): Promise<void> {
    const user = session.user
    const gen = vault.generation
    if (!this.#svc.supported) {
      this.status = 'unsupported'
      return
    }
    const snap = await this.#svc.init()
    if (gen !== vault.generation || session.user?.id !== user?.id) return
    if (!snap) {
      this.status = 'unavailable'
      return
    }
    this.type = snap.type
    if (!snap.available) {
      this.status = 'unavailable'
      return
    }
    const enrollment: Enrollment | null = user ? this.#store.load(user.telegramId) : null
    this.foreignToken = snap.tokenSaved && enrollment === null
    if (snap.accessRequested && !snap.accessGranted) {
      this.status = 'denied'
      return
    }
    if (!enrollment) {
      this.status = 'not_enrolled'
      this.invalidReason = null
      return
    }
    if (!snap.accessGranted) {
      this.status = 'denied'
      return
    }
    const meta = vault.meta
    const problem =
      user && meta
        ? checkEnrollment(enrollment, { telegramId: user.telegramId, vaultId: meta.id, deviceId: snap.deviceId })
        : 'other_vault'
    if (problem) {
      this.status = 'invalid'
      this.invalidReason = problem
    } else if (!snap.tokenSaved) {
      this.status = 'invalid'
      this.invalidReason = 'token_missing'
    } else if (enrollment.enrollmentId === this.#mismatched) {
      this.status = 'invalid'
      this.invalidReason = 'token_mismatch'
    } else {
      this.status = 'enrolled'
      this.invalidReason = null
    }
  }

  /** Subscribes to Telegram's biometric state events. Returns the unsubscribe function. */
  watch(subscribe: (handler: () => void) => () => void): () => void {
    return subscribe(() => void this.refresh())
  }

  /**
   * Native prompt -> token -> worker. Explicit user action only: nothing calls this automatically.
   * Returns without effect (and without a prompt) unless the vault is locked and enrolled.
   */
  async unlock(): Promise<UnlockOutcome> {
    const user = session.user
    const meta = vault.meta
    if (!user || !meta || vault.status !== 'locked' || this.status !== 'enrolled' || this.busy !== 'idle') return 'unavailable'
    const gen = vault.generation
    const enrollment = this.#store.load(user.telegramId)
    const snap = this.#svc.snapshot()
    if (
      !enrollment ||
      !snap ||
      checkEnrollment(enrollment, { telegramId: user.telegramId, vaultId: meta.id, deviceId: snap.deviceId }) !== null
    ) {
      await this.refresh()
      return this.#done('unavailable')
    }
    this.busy = 'unlocking'
    this.lastUnlock = null
    const auth = await this.#svc.authenticate(REASON_UNLOCK)
    // Anything that happened while the native prompt was open (lock, background, logout,
    // account switch) invalidates this attempt: drop the token and stay locked.
    if (gen !== vault.generation || session.user?.id !== user.id || vault.status !== 'locked') return this.#done('stale')
    if (!auth.ok) return this.#done('cancelled')
    if (auth.token === null) {
      this.invalidReason = 'token_missing'
      this.status = 'invalid'
      return this.#done('failed')
    }
    let token: string | null = auth.token
    const outcome = await vault.unlockWithBiometric(token, enrollment.envelope, {
      telegramId: user.telegramId,
      deviceId: snap.deviceId,
      enrollmentId: enrollment.enrollmentId,
    })
    token = null
    if (outcome === 'ok') return this.#done('ok')
    if (outcome === 'failed') {
      // The token did not open this enrollment's envelope: replaced by another account, reset, or stale.
      this.#mismatched = enrollment.enrollmentId
      this.status = 'invalid'
      this.invalidReason = 'token_mismatch'
      return this.#done('failed')
    }
    return this.#done('stale')
  }

  #done(outcome: UnlockOutcome): UnlockOutcome {
    this.busy = 'idle'
    this.lastUnlock = outcome
    return outcome
  }

  /**
   * Enrollment. The master password is re-verified inside the worker; Telegram's token slot is
   * never overwritten without `replaceConfirmed` when it holds a token this account does not own.
   */
  async enroll(password: string, replaceConfirmed = false): Promise<EnrollResult> {
    const user = session.user
    const meta = vault.meta
    if (!user || !meta || vault.status !== 'unlocked') return { ok: false, reason: 'locked' }
    if (this.busy !== 'idle') return { ok: false, reason: 'unavailable' }
    const gen = vault.generation
    const alive = () => gen === vault.generation && session.user?.id === user.id && vault.status === 'unlocked'
    this.busy = 'enrolling'
    let token: string | null = null
    let tokenMayBeWritten = false
    const finish = (result: EnrollResult): EnrollResult => {
      token = null
      this.busy = 'idle'
      return result
    }
    const rollback = async (removeToken: boolean): Promise<void> => {
      this.#store.remove(user.telegramId)
      if (removeToken) await this.#svc.updateToken('')
    }

    try {
      if (!this.#store.available) return finish({ ok: false, reason: 'storage_failed' })
      let snap = await this.#svc.init()
      if (!alive()) return finish({ ok: false, reason: 'locked' })
      if (!snap || !snap.available) return finish({ ok: false, reason: 'unavailable' })
      if (!snap.accessGranted) {
        const granted = await this.#svc.requestAccess(REASON_ACCESS)
        snap = this.#svc.snapshot()
        if (!alive()) return finish({ ok: false, reason: 'locked' })
        if (!granted || !snap?.accessGranted) {
          this.status = 'denied'
          return finish({ ok: false, reason: 'denied' })
        }
      }

      const existing = this.#store.load(user.telegramId)
      const ownsToken =
        existing !== null &&
        checkEnrollment(existing, { telegramId: user.telegramId, vaultId: meta.id, deviceId: snap.deviceId }) === null
      if (snap.tokenSaved && !ownsToken && !replaceConfirmed) return finish({ ok: false, reason: 'confirm_replace' })

      const binding = { telegramId: user.telegramId, deviceId: snap.deviceId, enrollmentId: crypto.randomUUID() }
      const built = await vault.enrollBiometric(password, binding)
      if (!built.ok) return finish({ ok: false, reason: built.reason === 'readonly' ? 'server' : built.reason })
      token = built.token
      if (!alive()) return finish({ ok: false, reason: 'locked' })

      // Native biometric confirmation before anything is written.
      const proof = await this.#svc.authenticate(REASON_ENROLL)
      if (!alive()) return finish({ ok: false, reason: 'locked' })
      if (!proof.ok) return finish({ ok: false, reason: 'cancelled' })

      const pending: Enrollment = {
        v: 1,
        state: 'pending',
        telegramId: user.telegramId,
        vaultId: meta.id,
        deviceId: snap.deviceId,
        enrollmentId: binding.enrollmentId,
        envelope: built.envelope,
        createdAt: new Date().toISOString(),
      }
      if (!this.#store.save(pending)) return finish({ ok: false, reason: 'storage_failed' })

      tokenMayBeWritten = true
      const stored = await this.#svc.updateToken(token)
      token = null
      if (!alive()) {
        await rollback(tokenMayBeWritten)
        return finish({ ok: false, reason: 'locked' })
      }
      if (!stored) {
        await rollback(!snap.tokenSaved) // never delete a token we did not create unless the slot was empty before
        await this.refresh()
        return finish({ ok: false, reason: 'token_failed' })
      }

      const active: Enrollment = { ...pending, state: 'active' }
      if (!this.#store.save(active)) {
        await rollback(true)
        return finish({ ok: false, reason: 'storage_failed' })
      }
      const check = this.#store.load(user.telegramId)
      const after = this.#svc.snapshot()
      if (!check || check.envelope !== built.envelope || check.state !== 'active' || !after?.tokenSaved) {
        await rollback(true)
        await this.refresh()
        return finish({ ok: false, reason: 'inconsistent' })
      }
      this.#mismatched = null
      await this.refresh()
      return finish({ ok: true })
    } catch {
      await rollback(tokenMayBeWritten)
      return finish({ ok: false, reason: 'server' })
    }
  }

  /**
   * Disables biometric unlock on this device: the local enrollment is deleted FIRST (so the unlock
   * path is closed immediately), then the token in Telegram's storage is removed. Both outcomes are
   * reported; a leftover token alone cannot unlock anything without the envelope.
   */
  async disable(): Promise<DisableResult> {
    const user = session.user
    if (!user) return { local: false, token: false }
    this.busy = 'disabling'
    this.#mismatched = null
    const local = this.#store.remove(user.telegramId)
    if (local && this.status !== 'unsupported') this.status = 'not_enrolled'
    const token = await this.#svc.updateToken('')
    this.busy = 'idle'
    await this.refresh()
    return { local, token }
  }

  /** Master password changed: this device's enrollment is invalidated and must be re-created. */
  invalidateAfterPasswordChange(): Promise<DisableResult> {
    return this.disable()
  }

  openSettings(): void {
    this.#svc.openSettings()
  }
}

export const biometrics = new BiometricStore()
