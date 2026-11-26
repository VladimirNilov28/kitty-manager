<script lang="ts">
  import GeneratorPanel from '../features/generator/GeneratorPanel.svelte'
</script>

<section class="stack page" data-testid="generator-page">
  <h1>Password generator</h1>
  <p class="muted">Passwords are generated on this device with a cryptographically secure random generator. They are never saved or sent anywhere.</p>
  <GeneratorPanel />
</section>

<style>
  .page {
    width: min(100%, 640px);
    margin: 0 auto;
  }
</style>
