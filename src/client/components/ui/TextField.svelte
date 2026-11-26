<script lang="ts">
  import Eye from '@lucide/svelte/icons/eye'
  import EyeOff from '@lucide/svelte/icons/eye-off'

  interface Props {
    label: string
    value: string
    error?: string
    hint?: string
    type?: 'text' | 'password' | 'search' | 'url'
    multiline?: boolean
    /** Shows a show/hide toggle (for password inputs). */
    reveal?: boolean
    id?: string
    class?: string
    inputEl?: HTMLInputElement | HTMLTextAreaElement | null
    [key: string]: unknown
  }

  let {
    label,
    value = $bindable(),
    error = '',
    hint = '',
    type = 'text',
    multiline = false,
    reveal = false,
    id,
    class: klass = '',
    inputEl = $bindable(null),
    ...rest
  }: Props = $props()

  const uid = $props.id()
  const fieldId = $derived(id ?? uid)
  let shown = $state(false)
  const effectiveType = $derived(reveal && shown ? 'text' : type)
  const describedBy = $derived([error && `${fieldId}-error`, hint && `${fieldId}-hint`].filter(Boolean).join(' ') || undefined)
</script>

<div class={['field', klass]}>
  <label class="field-label" for={fieldId}>{label}</label>
  <div class="input-wrap">
    {#if multiline}
      <textarea
        bind:this={inputEl as HTMLTextAreaElement | null}
        id={fieldId}
        class="input"
        bind:value
        aria-invalid={error ? 'true' : undefined}
        aria-describedby={describedBy}
        {...rest}
      ></textarea>
    {:else}
      <input
        bind:this={inputEl as HTMLInputElement | null}
        id={fieldId}
        class={['input', reveal && 'input-with-action']}
        type={effectiveType}
        bind:value
        aria-invalid={error ? 'true' : undefined}
        aria-describedby={describedBy}
        {...rest}
      />
      {#if reveal}
        <button
          type="button"
          class="btn btn-ghost btn-icon btn-sm input-action"
          aria-label={shown ? 'Hide ' + label.toLowerCase() : 'Show ' + label.toLowerCase()}
          aria-pressed={shown}
          onclick={() => (shown = !shown)}
        >
          {#if shown}<EyeOff size={18} aria-hidden="true" />{:else}<Eye size={18} aria-hidden="true" />{/if}
        </button>
      {/if}
    {/if}
  </div>
  {#if hint && !error}<p class="field-hint" id="{fieldId}-hint">{hint}</p>{/if}
  {#if error}<p class="field-error" id="{fieldId}-error" role="alert">{error}</p>{/if}
</div>
