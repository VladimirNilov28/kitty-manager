import { toast } from 'svelte-sonner'
import { haptic } from './telegram'

/**
 * Toast helpers. Messages must be fixed, generic strings: never pass a password, a record field
 * or an error object here (toasts end up in the DOM and in screen-reader announcements).
 */
export const notify = {
  success(message: string): void {
    haptic.notify('success')
    toast.success(message)
  },
  error(message: string): void {
    haptic.notify('error')
    toast.error(message)
  },
  info(message: string): void {
    toast(message)
  },
}

/** Copies text to the clipboard. Returns false when the platform refuses (no permission, no gesture). */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    // Fall back to the legacy path some webviews still rely on.
  }
  const area = document.createElement('textarea')
  area.value = text
  area.setAttribute('readonly', '')
  area.style.position = 'fixed'
  area.style.opacity = '0'
  area.style.pointerEvents = 'none'
  document.body.append(area)
  area.select()
  let ok = false
  try {
    ok = document.execCommand('copy')
  } catch {
    ok = false
  }
  area.value = ''
  area.remove()
  return ok
}
