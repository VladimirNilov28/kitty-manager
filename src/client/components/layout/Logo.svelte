<script lang="ts">
  let { size = 48, title = '' }: { size?: number; title?: string } = $props()
</script>

<!-- Original mark: a rounded cat head whose nose is a keyhole. Decorative unless a title is given. -->
<svg
  width={size}
  height={size}
  viewBox="0 0 64 64"
  fill="none"
  role={title ? 'img' : undefined}
  aria-label={title || undefined}
  aria-hidden={title ? undefined : 'true'}
>
  <path
    d="M10 31V9.5c0-1.6 1.8-2.4 3-1.4l13 10.2c3.7-1 7.3-1 11 0l13-10.2c1.2-1 3 -.2 3 1.4V31c3.2 3.6 4.5 7.6 3.6 11.6C52.8 52.2 43.8 58 32 58S11.2 52.2 6.4 42.6C5.5 38.6 6.8 34.6 10 31Z"
    fill="var(--km-primary)"
    stroke="var(--accent-strong)"
    stroke-width="3"
    stroke-linejoin="round"
  />
  <path d="M15 17v10l8-6.5L15 17Zm34 0v10l-8-6.5L49 17Z" fill="var(--km-secondary)" />
  <ellipse cx="22.5" cy="35" rx="3" ry="3.6" fill="#49343d" />
  <ellipse cx="41.5" cy="35" rx="3" ry="3.6" fill="#49343d" />
  <circle cx="32" cy="42.5" r="2.7" fill="var(--accent-strong)" />
  <path d="M30.6 44.2h2.8l1 5h-4.8l1-5Z" fill="var(--accent-strong)" />
  <path d="M11 41.5 4 40M11 46l-6.5 2.5M53 41.5l7-1.5M53 46l6.5 2.5" stroke="var(--accent-strong)" stroke-width="2" stroke-linecap="round" />
</svg>
