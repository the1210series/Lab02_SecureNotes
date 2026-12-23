export function formatBytes(n) {
  if (!n && n !== 0) return ''
  const u = ['B', 'KB', 'MB', 'GB']
  let i = 0
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++ }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`
}

export function formatTime(sec) {
  if (!sec) return ''
  return new Date(sec * 1000).toLocaleString('vi-VN', {
    hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit', year: 'numeric',
  })
}

export function timeLeft(expiresAt) {
  const d = expiresAt - Math.floor(Date.now() / 1000)
  if (d <= 0) return 'đã hết hạn'
  if (d < 60) return `còn ${d} giây`
  if (d < 3600) return `còn ${Math.floor(d / 60)} phút`
  if (d < 86400) return `còn ${Math.floor(d / 3600)} giờ ${Math.floor((d % 3600) / 60)} phút`
  return `còn ${Math.floor(d / 86400)} ngày`
}

export function saveBytes(filename, data) {
  const url = URL.createObjectURL(new Blob([data]))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 2000)
}

const EXT_KIND = {
  txt: 'text', md: 'text', json: 'text', csv: 'text', log: 'text', cpp: 'code', h: 'code', js: 'code',
  py: 'code', go: 'code', rs: 'code', ts: 'code', html: 'code', css: 'code', sh: 'code',
  png: 'image', jpg: 'image', jpeg: 'image', gif: 'image', webp: 'image', svg: 'image',
  pdf: 'pdf', zip: 'archive', rar: 'archive', '7z': 'archive', mp4: 'video', mp3: 'audio',
}

export function fileKind(name) {
  const ext = (name.split('.').pop() || '').toLowerCase()
  return EXT_KIND[ext] || 'file'
}

export function isTextLike(name, data) {
  const k = fileKind(name)
  if (k === 'text' || k === 'code') return true
  if (k !== 'file') return false
  // Doan nhanh: khong co byte 0 trong 2KB dau
  const n = Math.min(data.length, 2048)
  for (let i = 0; i < n; i++) if (data[i] === 0) return false
  return true
}

export function imageMime(name) {
  const ext = (name.split('.').pop() || '').toLowerCase()
  return { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', svg: 'image/svg+xml' }[ext]
}
