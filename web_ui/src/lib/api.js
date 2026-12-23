// Goi API FastAPI qua proxy /api cua Vite. Moi viec ma hoa/giai ma lam o day, tren trinh duyet.
import * as C from './crypto.js'
import { keystoreLoad, keystoreSave } from './keystore.js'
import { sandboxHandle } from './sandboxServer.js'

/* global __NOTES_SERVER__ */
export const SERVER_URL = typeof __NOTES_SERVER__ !== 'undefined' ? __NOTES_SERVER__ : 'http://127.0.0.1:8080'
const BASE = '/api'
const MODE_KEY = 'securenotes.backend.user_choice'

// Đổi chế độ ở tab khác không được chuyển các yêu cầu của phiên hiện tại.
let currentMode = localStorage.getItem(MODE_KEY) === 'sandbox' ? 'sandbox' : 'fastapi'

export function getBackendMode() {
  return currentMode
}

export function setBackendMode(mode) {
  currentMode = mode === 'sandbox' ? 'sandbox' : 'fastapi'
  localStorage.setItem(MODE_KEY, currentMode)
}

export async function probeServer(publicLink = false) {
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), 1800)
  try {
    // /notes vẫn trả 401 khi FastAPI chưa nạp router đăng nhập.
    const res = await fetch(BASE + '/openapi.json', { cache: 'no-store', signal: ctrl.signal })
    if (!res.ok) return false
    const { paths } = await res.json()
    if (publicLink) return Boolean(paths?.['/s/{token}']?.get)
    return Boolean(paths?.['/login']?.post && paths['/register']?.post && paths['/notes']?.get)
  } catch {
    return false
  } finally {
    clearTimeout(timer)
  }
}

export class ApiError extends Error {
  constructor(message, status = 0) {
    super(message)
    this.status = status
  }
}

async function request(method, path, { body, token } = {}) {
  if (getBackendMode() === 'sandbox') {
    const r = await sandboxHandle(method, path, { body, token })
    if (!r.ok) throw new ApiError(r.data?.error || `HTTP ${r.status}`, r.status)
    return r.data
  }
  const headers = {}
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (token) headers.Authorization = 'Bearer ' + token
  let res
  try {
    res = await fetch(BASE + path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: 'no-store',
    })
  } catch {
    throw new ApiError('Không kết nối được FastAPI (' + SERVER_URL + ')')
  }
  let data = null
  const text = await res.text()
  try { data = text ? JSON.parse(text) : null } catch { data = null }
  if (!res.ok) {
    let msg = (data && data.error) || `HTTP ${res.status}`
    if ([502, 503, 504].includes(res.status)) msg = 'Không kết nối được FastAPI tại ' + SERVER_URL
    throw new ApiError(msg, res.status)
  }
  return data
}

// Phien lam viec: giu JWT va master_key trong bo nho (tai lai trang la phai dang nhap lai)
export function createSession(username, token, masterKey, x25519Priv) {
  return { username, token, masterKey, x25519Priv }
}

export async function register(username, password, onStage) {
  onStage?.('derive')
  const { authKey, masterKey } = await C.deriveUserKeys(username, password)
  onStage?.('keygen')
  const kp = C.x25519Keygen()
  onStage?.('send')
  try {
    await request('POST', '/register', {
      body: { username, auth_key: C.b64url(authKey), pubkey: C.b64url(kp.pub) },
    })
  } finally {
    C.wipe(authKey)
  }
  // Luu khoa bi mat X25519 da ma hoa bang master_key (cung dinh dang tep .key cua CLI)
  await keystoreSave(username, masterKey, kp.priv)
  C.wipe(masterKey)
  return { pub: kp.pub, priv: kp.priv }
}

export async function login(username, password, onStage) {
  onStage?.('derive')
  const { authKey, masterKey } = await C.deriveUserKeys(username, password)
  onStage?.('send')
  let data
  try {
    data = await request('POST', '/login', { body: { username, auth_key: C.b64url(authKey) } })
  } catch (e) {
    C.wipe(masterKey)
    throw e
  } finally {
    C.wipe(authKey)
  }
  const token = data?.token || data?.jwt
  if (!token) throw new ApiError('Phản hồi đăng nhập thiếu token')
  onStage?.('unlock')
  const priv = await keystoreLoad(username, masterKey)
  return createSession(username, token, masterKey, priv)
}

export async function listNotes(s) {
  const data = await request('GET', '/notes', { token: s.token })
  const arr = Array.isArray(data) ? data : data?.notes || []
  return arr.sort((a, b) => b.created_at - a.created_at)
}

export function noteAad(owner, filename) {
  // Giữ định dạng của các ghi chú Sandbox đã lưu trong trình duyệt.
  if (getBackendMode() === 'sandbox') return filename
  if (!owner) throw new ApiError('Phản hồi thiếu chủ sở hữu ghi chú')
  return `${owner}|${filename}`
}

export async function uploadFile(s, file) {
  const filename = file.name
  const plaintext = new Uint8Array(await file.arrayBuffer())
  const kNote = C.randomBytes(32)
  const blob = await C.aesGcmEncrypt(kNote, plaintext, noteAad(s.username, filename))
  const wrapped = await C.aesGcmEncrypt(s.masterKey, kNote, 'wrap|' + s.username)
  C.wipe(plaintext); C.wipe(kNote)
  const data = await request('POST', '/notes', {
    token: s.token,
    body: { filename, blob: C.b64url(blob), wrapped_key: C.b64url(wrapped) },
  })
  return { id: data.id ?? data.note_id, created_at: data.created_at, filename, cipherPreview: blob.subarray(0, 48) }
}

async function fetchNoteAndKey(s, noteId) {
  const j = await request('GET', `/notes/${noteId}`, { token: s.token })
  const kNote = await C.aesGcmDecrypt(s.masterKey, C.unb64url(j.wrapped_key), 'wrap|' + s.username)
  if (!kNote) throw new ApiError('Không giải mã được khóa ghi chú (sai mật khẩu?)')
  return { j, kNote }
}

export async function downloadNote(s, noteId) {
  const { j, kNote } = await fetchNoteAndKey(s, noteId)
  const pt = await C.aesGcmDecrypt(kNote, C.unb64url(j.blob), noteAad(s.username, j.filename))
  C.wipe(kNote)
  if (!pt) throw new ApiError('Dữ liệu bị sửa hoặc hỏng (tag GCM không khớp)')
  return { filename: j.filename, data: pt }
}

export async function removeNote(s, noteId) {
  await request('DELETE', `/notes/${noteId}`, { token: s.token })
}

export async function listShares(s, noteId) {
  const data = await request('GET', `/notes/${noteId}/shares`, { token: s.token })
  return data?.shares || []
}

export async function unshare(s, shareId) {
  await request('DELETE', `/shares/${shareId}`, { token: s.token })
}

function serverAuthority() {
  return SERVER_URL.replace(/^https?:\/\//, '').replace(/\/+$/, '')
}

// Tao link cong khai: khoa K_note nam sau dau '#', server khong bao gio nhan duoc
export async function shareLink(s, noteId, { expiresIn, maxViews, requireAuth }) {
  const { kNote } = await fetchNoteAndKey(s, noteId)
  const data = await request('POST', `/notes/${noteId}/share`, {
    token: s.token,
    body: { expires_in: expiresIn, max_views: maxViews, require_auth: requireAuth },
  })
  const key = C.b64url(kNote)
  C.wipe(kNote)
  return {
    id: data.id,
    expiresAt: data.expires_at,
    cliUrl: `http://${serverAuthority()}/s/${data.token}#${key}`,
    webUrl: `${location.origin}/#/open/${data.token}/${key}`,
  }
}

// Chia se E2E: boc K_note bang khoa phien X25519 cho dung nguoi nhan
export async function shareTo(s, noteId, recipient, { expiresIn, maxViews }) {
  const { kNote } = await fetchNoteAndKey(s, noteId)
  let pkt
  try {
    const pk = await request('GET', `/users/${encodeURIComponent(recipient)}/pubkey`, { token: s.token })
    const pub = C.unb64url(pk.pubkey)
    if (pub.length !== 32) throw new ApiError('Khóa công khai người nhận không hợp lệ')
    const context = `${s.username}->${recipient}|note:${noteId}`
    pkt = await C.e2eSeal(kNote, pub, context)
  } finally {
    C.wipe(kNote)
  }
  const data = await request('POST', `/notes/${noteId}/share`, {
    token: s.token,
    body: {
      expires_in: expiresIn,
      max_views: maxViews,
      require_auth: true,
      recipient,
      eph_pub: C.b64url(pkt.ephPub),
      e2e_wrapped: C.b64url(pkt.wrapped),
    },
  })
  return {
    id: data.id,
    expiresAt: data.expires_at,
    cliUrl: `http://${serverAuthority()}/s/${data.token}`,
    webUrl: `${location.origin}/#/open/${data.token}`,
  }
}

// Nhan link dang CLI (http://host:port/s/<token>#<key>) hoac link web (/#/open/<token>/<key>)
export function parseShareInput(input) {
  const s = input.trim()
  let m = s.match(/#\/open\/([A-Za-z0-9_-]{16,128})(?:\/([A-Za-z0-9_-]+))?\s*$/)
  if (m) return { token: m[1], key: m[2] || '' }
  m = s.match(/\/s\/([A-Za-z0-9_-]{16,128})(?:#([A-Za-z0-9_-]+))?\s*$/)
  if (m) return { token: m[1], key: m[2] || '' }
  return null
}

export async function openShare(token, key, session) {
  const j = await request('GET', `/s/${token}`, { token: session?.token })
  let kNote
  let mode = 'link'
  if (key) {
    kNote = C.unb64url(key)
  } else {
    mode = 'e2e'
    if (!session) throw new ApiError('Link E2E: cần đăng nhập đúng người nhận', 401)
    if (!session.x25519Priv) throw new ApiError('Chưa có khóa bí mật X25519 trên trình duyệt này (nhập tệp .key)')
    if (!j.eph_pub || !j.e2e_wrapped) throw new ApiError('Phản hồi E2E thiếu dữ liệu')
    const context = `${j.owner}->${session.username}|note:${j.note_id}`
    kNote = await C.e2eOpen(
      { ephPub: C.unb64url(j.eph_pub), wrapped: C.unb64url(j.e2e_wrapped) },
      session.x25519Priv,
      context,
    )
    if (!kNote) throw new ApiError('Không mở được khóa E2E')
  }
  const pt = await C.aesGcmDecrypt(kNote, C.unb64url(j.blob), noteAad(j.owner, j.filename))
  C.wipe(kNote)
  if (!pt) throw new ApiError('Giải mã thất bại: khóa sai hoặc dữ liệu bị sửa')
  return { filename: j.filename, owner: j.owner, data: pt, mode }
}
