<script lang="ts">
  import { avatarTone, initials } from '../../features/entries/search'

  let { title, size = 44 }: { title: string; size?: number } = $props()
  const tone = $derived(avatarTone(title))
</script>

<!-- Locally generated avatar: initials on a pastel tone. No favicon or network request is ever made. -->
<span class="avatar" data-tone={tone} style:width="{size}px" style:height="{size}px" style:font-size="{size * 0.38}px" aria-hidden="true">
  {initials(title)}
</span>

<style>
  .avatar {
    display: inline-flex;
    flex: none;
    align-items: center;
    justify-content: center;
    border-radius: 30%;
    font-weight: 700;
    color: #49343d;
    background: #f5b8cc;
  }
  .avatar[data-tone='1'] {
    background: #f8c9b8;
  }
  .avatar[data-tone='2'] {
    background: #e7bde0;
  }
  .avatar[data-tone='3'] {
    background: #fbd5e3;
  }
  .avatar[data-tone='4'] {
    background: #efb0b8;
  }
</style>
