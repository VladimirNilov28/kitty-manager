<script lang="ts">
  let { width = '100%', height = '16px', class: klass = '' }: { width?: string; height?: string; class?: string } = $props()
</script>

<div class={['skeleton', klass]} style:width style:height aria-hidden="true"></div>
