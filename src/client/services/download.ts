// Saves bytes or text as a file through the browser (Blob URL + download attribute). Nothing is
// uploaded: the data never leaves the device. Whether a given Telegram client honours the
// download is platform behaviour (docs/backup-format.md); callers always offer a fallback.

export function saveFile(data: BlobPart, filename: string, mime = 'application/octet-stream'): void {
  const url = URL.createObjectURL(new Blob([data], { type: mime }))
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.rel = 'noopener'
  link.style.display = 'none'
  document.body.append(link)
  link.click()
  link.remove()
  // Revoke after the browser had a chance to start the download.
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}
