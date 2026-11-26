<script lang="ts">
  import { Switch } from 'bits-ui'

  interface Props {
    label: string
    description?: string
    checked: boolean
    onchange?: (checked: boolean) => void
  }

  let { label, description = '', checked = $bindable(), onchange }: Props = $props()
  const uid = $props.id()
</script>

<div class="setting-row">
  <div class="label">
    <span id="{uid}-label" class="field-label">{label}</span>
    {#if description}<span id="{uid}-desc" class="field-hint">{description}</span>{/if}
  </div>
  <Switch.Root
    class="switch"
    bind:checked
    onCheckedChange={(value) => onchange?.(value)}
    aria-labelledby="{uid}-label"
    aria-describedby={description ? `${uid}-desc` : undefined}
  >
    <Switch.Thumb class="switch-thumb" />
  </Switch.Root>
</div>
