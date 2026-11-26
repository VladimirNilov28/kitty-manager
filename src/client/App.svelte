<script lang="ts">
  import { onMount, untrack } from 'svelte'
  import { Tooltip } from 'bits-ui'
  import { Toaster } from 'svelte-sonner'
  import AppShell from './components/layout/AppShell.svelte'
  import type { Tab } from './components/layout/tabs'
  import StatusScreen from './components/shared/StatusScreen.svelte'
  import Button from './components/ui/Button.svelte'
  import { checkCapabilities } from './features/auth/capabilities'
  import { session } from './features/auth/session.svelte'
  import { biometrics } from './features/biometrics/biometrics.svelte'
  import { prefs } from './features/settings/prefs.svelte'
  import { InactivityTimer } from './features/vault/autolock'
  import Onboarding from './features/vault/Onboarding.svelte'
  import Unlock from './features/vault/Unlock.svelte'
  import { vault } from './features/vault/vault.svelte'
  import GeneratorPage from './pages/GeneratorPage.svelte'
  import SettingsPage from './pages/SettingsPage.svelte'
  import VaultPage from './pages/VaultPage.svelte'
  import { colorScheme, initTelegram, onTelegramEvent, setTelegramChrome } from './services/telegram'

  const capabilities = checkCapabilities()
  let tab = $state<Tab>('vault')

  // ---- Theme: Kitty Manager's own palette in light or dark; "Telegram" only picks which one. ----
  const media = window.matchMedia('(prefers-color-scheme: dark)')
  let systemDark = $state(media.matches)
  let telegramScheme = $state(colorScheme())
  const scheme = $derived(prefs.theme === 'telegram' ? (telegramScheme ?? (systemDark ? 'dark' : 'light')) : prefs.theme)

  $effect(() => {
    document.documentElement.dataset.theme = scheme
    setTelegramChrome(scheme === 'dark' ? '#20191e' : '#fff7fa')
  })

  // ---- Account / session changes reset everything secret-bearing. ----
  let lastUserId: string | null = null
  $effect(() => {
    const id = session.user?.id ?? null
    if (id === lastUserId) return
    const hadUser = lastUserId !== null
    lastUserId = id
    untrack(() => {
      if (hadUser) vault.reset() // different account, expired or signed-out session
      if (id) void vault.check()
    })
  })

  // Biometric state follows the signed-in account and the vault it can unlock.
  $effect(() => {
    void session.user?.id
    void vault.meta?.id
    void vault.status
    untrack(() => void biometrics.refresh())
  })

  // ---- Auto-lock ----
  const timer = new InactivityTimer(
    () => prefs.autoLockMinutes * 60_000,
    () => vault.lock('auto'),
  )

  $effect(() => {
    if (vault.status === 'unlocked') untrack(() => timer.start())
    else {
      timer.stop()
      tab = 'vault' // a locked app always reopens on the vault
    }
  })

  $effect(() => {
    void prefs.autoLockMinutes // a changed setting re-arms the timer
    untrack(() => timer.poke())
  })

  function toBackground() {
    if (prefs.lockOnBackground && (vault.status === 'unlocked' || vault.status === 'unlocking')) vault.lock('background')
    // A locked vault has nothing to lock, but a pending biometric prompt must not complete in the
    // background: invalidate it (fail closed). No exception is made for the native prompt itself.
    else vault.cancelPending()
  }

  function toForeground() {
    timer.check()
    void session.refresh()
  }

  onMount(() => {
    if (capabilities.ok) {
      initTelegram()
      void session.start()
    }
    const activity = () => timer.poke()
    const events = ['pointerdown', 'keydown', 'touchstart', 'wheel', 'input'] as const
    for (const name of events) window.addEventListener(name, activity, { passive: true, capture: true })
    const onVisibility = () => (document.visibilityState === 'hidden' ? toBackground() : toForeground())
    document.addEventListener('visibilitychange', onVisibility)
    const onMedia = () => (systemDark = media.matches)
    media.addEventListener('change', onMedia)
    const offs = [
      onTelegramEvent('themeChanged', () => (telegramScheme = colorScheme())),
      onTelegramEvent('deactivated', toBackground),
      onTelegramEvent('activated', toForeground),
      onTelegramEvent('biometricManagerUpdated', () => void biometrics.refresh()),
    ]
    return () => {
      for (const name of events) window.removeEventListener(name, activity, { capture: true })
      document.removeEventListener('visibilitychange', onVisibility)
      media.removeEventListener('change', onMedia)
      for (const off of offs) off()
      timer.stop()
    }
  })

  const sessionState = $derived(session.state)
</script>

<Tooltip.Provider delayDuration={400}>
  {#if !capabilities.ok}
    <StatusScreen title="Unsupported browser" tone="danger" message={'Kitty Manager needs ' + capabilities.missing.join(', ') + ', which this environment does not provide. Update Telegram or open the app in a current browser.'} />
  {:else if sessionState.status === 'loading'}
    <StatusScreen title="Kitty Manager" message="Signing you in…" busy />
  {:else if sessionState.status === 'outside-telegram'}
    <StatusScreen title="Open in Telegram" message="Kitty Manager only works as a Telegram Mini App. Open it from your bot inside Telegram." />
  {:else if sessionState.status === 'expired'}
    <StatusScreen title="Session ended" message="Your session has expired and your vault was locked. Close the app and open it again from Telegram." />
  {:else if sessionState.status === 'signed-out'}
    <StatusScreen title="Signed out" message="Close the app and open it again from Telegram to sign in." />
  {:else if sessionState.status === 'error'}
    <StatusScreen title="Can’t sign in" tone="danger" message={sessionState.message}>
      {#if sessionState.retryable}<Button onclick={() => session.start()}>Try again</Button>{/if}
    </StatusScreen>
  {:else if vault.status === 'idle' || vault.status === 'checking'}
    <StatusScreen title="Kitty Manager" message="Opening your vault…" busy />
  {:else if vault.status === 'error'}
    <StatusScreen title="Can’t reach your vault" tone="danger" message={vault.checkError === 'network' ? 'Check your connection and try again.' : 'The server returned an unexpected response. Please try again.'}>
      <Button onclick={() => vault.check()}>Try again</Button>
    </StatusScreen>
  {:else if vault.status === 'none'}
    <Onboarding />
  {:else if vault.status === 'locked' || vault.status === 'unlocking'}
    <Unlock />
  {:else}
    <AppShell {tab} onselect={(next) => (tab = next)} onlock={() => vault.lock('manual')}>
      <div hidden={tab !== 'vault'}><VaultPage /></div>
      <div hidden={tab !== 'generator'}><GeneratorPage /></div>
      <div hidden={tab !== 'settings'}><SettingsPage /></div>
    </AppShell>
  {/if}
</Tooltip.Provider>

<Toaster position="top-center" theme={scheme} offset="calc(12px + var(--safe-top))" />
