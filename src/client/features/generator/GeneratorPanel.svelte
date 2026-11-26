<script lang="ts">
  import { onMount } from 'svelte'
  import { Slider } from 'bits-ui'
  import Copy from '@lucide/svelte/icons/copy'
  import RefreshCw from '@lucide/svelte/icons/refresh-cw'
  import Check from '@lucide/svelte/icons/check'
  import { generatePassword, type PasswordOptions } from '../../../crypto'
  import Button from '../../components/ui/Button.svelte'
  import SwitchRow from '../../components/ui/SwitchRow.svelte'
  import { copyText, notify } from '../../services/notify'

  interface Props {
    /** When set, shows a button that hands the generated password to the caller (record editor). */
    onuse?: (password: string) => void
  }

  let { onuse }: Props = $props()

  const MIN = 8
  const MAX = 64

  let length = $state(20)
  let lowercase = $state(true)
  let uppercase = $state(true)
  let digits = $state(true)
  let symbols = $state(true)
  let avoidAmbiguous = $state(false)
  let password = $state('')
  let hint = $state('')

  function regenerate() {
    const options: PasswordOptions = { length, lowercase, uppercase, digits, symbols, excludeAmbiguous: avoidAmbiguous }
    try {
      password = generatePassword(options) // CSPRNG with rejection sampling (src/crypto/password.ts)
      hint = ''
    } catch {
      hint = 'Enable at least one character type.'
    }
  }

  /** Keeps at least one character class enabled. */
  function toggle(set: (value: boolean) => void, value: boolean) {
    set(value)
    if (!lowercase && !uppercase && !digits && !symbols) {
      set(true)
      hint = 'At least one character type must stay enabled.'
      return
    }
    regenerate()
  }

  async function copy() {
    if (await copyText(password)) notify.success('Password copied')
    else notify.error('Could not copy to the clipboard')
  }

  onMount(regenerate)
</script>

<div class="stack" data-testid="generator">
  <div class="output card">
    <output class="mono" aria-live="polite" data-testid="generated-password">{password}</output>
  </div>

  <div class="row">
    <Button variant="secondary" onclick={regenerate} class="grow">
      <RefreshCw size={18} aria-hidden="true" /> Generate
    </Button>
    <Button variant="secondary" onclick={copy} disabled={password === ''} class="grow">
      <Copy size={18} aria-hidden="true" /> Copy
    </Button>
    {#if onuse}
      <Button onclick={() => onuse?.(password)} disabled={password === ''} class="grow">
        <Check size={18} aria-hidden="true" /> Use
      </Button>
    {/if}
  </div>

  <div class="field">
    <div class="row">
      <label class="field-label" for="gen-length">Length</label>
      <span class="spacer"></span>
      <span class="field-label" data-testid="gen-length-value">{length}</span>
    </div>
    <Slider.Root
      type="single"
      class="slider"
      min={MIN}
      max={MAX}
      step={1}
      bind:value={length}
      onValueChange={regenerate}
    >
      <span class="slider-track"><Slider.Range class="slider-range" /></span>
      <Slider.Thumb index={0} class="slider-thumb" id="gen-length" aria-label="Password length" />
    </Slider.Root>
  </div>

  <div class="card">
    <SwitchRow label="Lowercase letters" description="a–z" bind:checked={lowercase} onchange={(v) => toggle((x) => (lowercase = x), v)} />
    <SwitchRow label="Uppercase letters" description="A–Z" bind:checked={uppercase} onchange={(v) => toggle((x) => (uppercase = x), v)} />
    <SwitchRow label="Digits" description="0–9" bind:checked={digits} onchange={(v) => toggle((x) => (digits = x), v)} />
    <SwitchRow label="Symbols" description="! @ # $ % …" bind:checked={symbols} onchange={(v) => toggle((x) => (symbols = x), v)} />
    <SwitchRow label="Avoid look-alikes" description="Skips 0 O 1 l I |" bind:checked={avoidAmbiguous} onchange={() => regenerate()} />
  </div>
  {#if hint}<p class="field-error" role="alert">{hint}</p>{/if}
</div>

<style>
  .output {
    min-height: 72px;
    display: flex;
    align-items: center;
    justify-content: center;
    text-align: center;
  }

  output {
    font-size: 1.2rem;
    overflow-wrap: anywhere;
    user-select: all;
  }

  :global(.grow) {
    flex: 1;
  }
</style>
