<script lang="ts">
  import { Progress } from 'bits-ui'
  import { estimateStrength } from '../../features/auth/strength'

  let { password }: { password: string } = $props()
  const strength = $derived(estimateStrength(password))
</script>

<div class="field" aria-live="polite">
  <div class="row">
    <span class="field-label">Strength</span>
    <span class="spacer"></span>
    <span class="field-hint" data-testid="strength-label">{strength.label}</span>
  </div>
  <Progress.Root class="progress" value={strength.percent} max={100} aria-label="Password strength">
    <div class="progress-bar" data-level={strength.level} style:width="{strength.percent}%"></div>
  </Progress.Root>
  {#if strength.hint}<p class="field-hint">{strength.hint}</p>{/if}
</div>
