// Mo phong notes_server ngay trong trinh duyet (Zero-Knowledge Sandbox) de demo giao dien
// ngay ca khi chua bien dich/chay notes_server C++.
// Giong het C++ server: chi luu ban ma (blob), wrapped_key, pubkey, salt+hash va SHA-256(token).
import * as C from './crypto.js'

const DB_KEY = 'securenotes.sandbox.db.v1'
const PEPPER = 'sandbox_pepper_lab02'
const JWT_SECRET = 'sandbox_jwt_secret_lab02'

function loadDb() {
  try {
    const raw = localStorage.getItem(DB_KEY)
    if (raw) return JSON.parse(raw)
  } catch { /* ignore */ }
  return { users: [], notes: [], shares: [], nextNoteId: 1, nextShareId: 1 }
}

function saveDb(db) {
  localStorage.setItem(DB_KEY, JSON.stringify(db))
}

export function resetSandboxDb() {
  localStorage.removeItem(DB_KEY)
}

const nowSec = () => Math.floor(Date.now() / 1000)
const validUsername = (u) => typeof u === 'string' && /^[a-z0-9_]{3,32}$/.test(u)

async function hmacSha256(secret, dataBytes) {
  const key = await crypto.subtle.importKey(
    'raw', C.utf8(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  )
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, dataBytes))
}

async function hashAuthKey(authKeyStr, saltB64) {
  const salt = saltB64 ? C.unb64url(saltB64) : C.randomBytes(16)
  const k = await crypto.subtle.importKey('raw', C.utf8(authKeyStr), 'PBKDF2', false, ['deriveBits'])
  const derived = new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 10000 }, k, 256),
  )
  const mac = await hmacSha256(PEPPER, derived)
  return { salt: C.b64url(salt), hash: C.b64url(mac) }
}

async function jwtIssue(username) {
  const now = nowSec()
  const hdr = C.b64url(C.utf8(JSON.stringify({ alg: 'HS256', typ: 'JWT' })))
  const pay = C.b64url(C.utf8(JSON.stringify({ sub: username, iat: now, exp: now + 3600 })))
  const sig = C.b64url(await hmacSha256(JWT_SECRET, C.utf8(`${hdr}.${pay}`)))
  return { token: `${hdr}.${pay}.${sig}`, expires_at: now + 3600 }
}

async function jwtVerify(authHeader) {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null
  const parts = authHeader.slice(7).split('.')
  if (parts.length !== 3) return null
  try {
    const expect = C.b64url(await hmacSha256(JWT_SECRET, C.utf8(`${parts[0]}.${parts[1]}`)))
    if (expect !== parts[2]) return null
    const payload = JSON.parse(C.fromUtf8(C.unb64url(parts[1])))
    if (!payload.sub || payload.exp <= nowSec()) return null
    return payload.sub
  } catch {
    return null
  }
}

function err(status, msg) {
  return { ok: false, status, data: { error: msg } }
}
function ok(status, data) {
  return { ok: true, status, data }
}

function exhausted(s, now) {
  return now >= s.expires_at || (s.max_views > 0 && s.views >= s.max_views)
}

export async function sandboxHandle(method, path, { body, token } = {}) {
  const db = loadDb()
  const authHeader = token ? `Bearer ${token}` : ''
  const now = nowSec()

  // Luong don rac tu dong tren cac share da het han
  db.shares = db.shares.filter((s) => !(now > s.expires_at + 300))

  // POST /register
  if (method === 'POST' && path === '/register') {
    const { username, auth_key, pubkey } = body || {}
    if (!validUsername(username)) return err(400, 'username phai dai 3-32 ky tu [a-z0-9_]')
    if (!auth_key || C.unb64url(auth_key).length !== 32) return err(400, 'auth_key khong hop le')
    if (!pubkey || C.unb64url(pubkey).length !== 32) return err(400, 'pubkey X25519 phai dai 32 byte')
    if (db.users.some((u) => u.username === username)) return err(409, 'username da ton tai')
    const rec = await hashAuthKey(auth_key)
    db.users.push({ username, salt: rec.salt, pw_hash: rec.hash, pubkey })
    saveDb(db)
    return ok(201, { ok: true, username })
  }

  // POST /login
  if (method === 'POST' && path === '/login') {
    const { username, auth_key } = body || {}
    if (!username || !auth_key) return err(400, 'thieu username hoac auth_key')
    const u = validUsername(username) ? db.users.find((x) => x.username === username) : null
    if (!u) {
      await hashAuthKey(auth_key)
      return err(401, 'sai username hoac mat khau')
    }
    const rec = await hashAuthKey(auth_key, u.salt)
    if (rec.hash !== u.pw_hash) return err(401, 'sai username hoac mat khau')
    return ok(200, await jwtIssue(username))
  }

  // GET /users/:name/pubkey
  let m = path.match(/^\/users\/([^/]+)\/pubkey$/)
  if (method === 'GET' && m) {
    const me = await jwtVerify(authHeader)
    if (!me) return err(401, 'can dang nhap (JWT thieu, sai hoac het han)')
    const target = decodeURIComponent(m[1])
    const u = validUsername(target) ? db.users.find((x) => x.username === target) : null
    if (!u) return err(404, 'khong tim thay nguoi dung')
    return ok(200, { username: u.username, pubkey: u.pubkey })
  }

  // POST /notes
  if (method === 'POST' && path === '/notes') {
    const me = await jwtVerify(authHeader)
    if (!me) return err(401, 'can dang nhap (JWT thieu, sai hoac het han)')
    const { filename, blob, wrapped_key } = body || {}
    if (!filename || filename.length > 255 || filename.includes('/') || filename.includes('\\')) {
      return err(400, 'ten tep khong hop le')
    }
    if (!blob || C.unb64url(blob).length < 28) return err(400, 'blob ban ma khong hop le')
    if (!wrapped_key || C.unb64url(wrapped_key).length !== 60) return err(400, 'wrapped_key khong hop le')
    const id = db.nextNoteId++
    const created_at = now
    db.notes.push({ id, owner: me, filename, blob, wrapped_key, created_at })
    saveDb(db)
    return ok(201, { id, created_at })
  }

  // GET /notes
  if (method === 'GET' && path === '/notes') {
    const me = await jwtVerify(authHeader)
    if (!me) return err(401, 'can dang nhap (JWT thieu, sai hoac het han)')
    const notes = db.notes
      .filter((n) => n.owner === me)
      .map(({ id, filename, created_at }) => ({ id, filename, created_at }))
    return ok(200, { notes })
  }

  // GET / DELETE /notes/:id
  m = path.match(/^\/notes\/(\d+)$/)
  if (m) {
    const me = await jwtVerify(authHeader)
    if (!me) return err(401, 'can dang nhap (JWT thieu, sai hoac het han)')
    const id = Number(m[1])
    const idx = db.notes.findIndex((n) => n.id === id && n.owner === me)
    if (idx < 0) return err(404, 'khong tim thay ghi chu')
    if (method === 'GET') {
      const n = db.notes[idx]
      return ok(200, { id: n.id, filename: n.filename, created_at: n.created_at, blob: n.blob, wrapped_key: n.wrapped_key })
    }
    if (method === 'DELETE') {
      db.notes.splice(idx, 1)
      db.shares = db.shares.filter((s) => s.note_id !== id)
      saveDb(db)
      return ok(200, { ok: true })
    }
  }

  // POST / GET /notes/:id/share(s)
  m = path.match(/^\/notes\/(\d+)\/share(s?)$/)
  if (m) {
    const me = await jwtVerify(authHeader)
    if (!me) return err(401, 'can dang nhap (JWT thieu, sai hoac het han)')
    const noteId = Number(m[1])
    const note = db.notes.find((n) => n.id === noteId && n.owner === me)
    if (!note) return err(404, 'khong tim thay ghi chu')

    if (method === 'GET' && m[2] === 's') {
      const shares = db.shares
        .filter((s) => s.note_id === noteId && !exhausted(s, now))
        .map((s) => ({
          id: s.id, note_id: s.note_id, expires_at: s.expires_at,
          max_views: s.max_views, views: s.views,
          require_auth: s.require_auth, recipient: s.recipient, e2e: Boolean(s.eph_pub),
        }))
      return ok(200, { shares })
    }

    if (method === 'POST' && m[2] === '') {
      const expiresIn = Number(body?.expires_in ?? 3600)
      const maxViews = Number(body?.max_views ?? 0)
      let requireAuth = Boolean(body?.require_auth)
      if (!(expiresIn > 0 && expiresIn <= 7 * 86400)) return err(400, 'expires_in phai tu 1 giay den 7 ngay')
      if (!(maxViews >= 0 && maxViews <= 1000000)) return err(400, 'max_views khong hop le')

      let recipient = '', eph_pub = '', e2e_wrapped = ''
      if (body?.recipient !== undefined) {
        recipient = body.recipient
        if (!validUsername(recipient)) return err(400, 'recipient khong hop le')
        if (!db.users.some((u) => u.username === recipient)) return err(404, 'nguoi nhan khong ton tai')
        if (!body.eph_pub || C.unb64url(body.eph_pub).length !== 32) return err(400, 'eph_pub phai dai 32 byte')
        if (!body.e2e_wrapped || C.unb64url(body.e2e_wrapped).length !== 60) return err(400, 'e2e_wrapped khong hop le')
        eph_pub = body.eph_pub
        e2e_wrapped = body.e2e_wrapped
        requireAuth = true
      }

      const rawTok = C.randomBytes(32)
      const tokStr = C.b64url(rawTok)
      const tokHash = C.b64url(await C.sha256(rawTok))
      C.wipe(rawTok)
      const id = db.nextShareId++
      const expires_at = now + expiresIn
      db.shares.push({
        id, note_id: noteId, token_hash: tokHash, expires_at,
        max_views: maxViews, views: 0, require_auth: requireAuth,
        recipient, eph_pub, e2e_wrapped,
      })
      saveDb(db)
      return ok(201, { id, token: tokStr, expires_at })
    }
  }

  // DELETE /shares/:id
  m = path.match(/^\/shares\/(\d+)$/)
  if (method === 'DELETE' && m) {
    const me = await jwtVerify(authHeader)
    if (!me) return err(401, 'can dang nhap (JWT thieu, sai hoac het han)')
    const sid = Number(m[1])
    const sIdx = db.shares.findIndex((s) => {
      if (s.id !== sid) return false
      const note = db.notes.find((n) => n.id === s.note_id)
      return note && note.owner === me
    })
    if (sIdx < 0) return err(404, 'khong tim thay link chia se')
    db.shares.splice(sIdx, 1)
    saveDb(db)
    return ok(200, { ok: true })
  }

  // GET /s/:token
  m = path.match(/^\/s\/([A-Za-z0-9_-]{1,128})$/)
  if (method === 'GET' && m) {
    let rawTok
    try { rawTok = C.unb64url(m[1]) } catch { return err(404, 'link khong ton tai') }
    const tokHash = C.b64url(await C.sha256(rawTok))
    const sIdx = db.shares.findIndex((s) => s.token_hash === tokHash)
    if (sIdx < 0) return err(404, 'link khong ton tai hoac da bi huy')
    const share = db.shares[sIdx]
    if (exhausted(share, now)) {
      db.shares.splice(sIdx, 1)
      saveDb(db)
      return err(410, 'link da het han hoac het luot xem')
    }
    if (share.require_auth) {
      const me = await jwtVerify(authHeader)
      if (!me) return err(401, 'link nay yeu cau dang nhap')
      if (share.recipient && me !== share.recipient) return err(403, 'link nay khong danh cho ban')
    }
    share.views += 1
    saveDb(db)
    const note = db.notes.find((n) => n.id === share.note_id)
    if (!note) return err(404, 'ghi chu da bi xoa')
    const out = { note_id: note.id, owner: note.owner, filename: note.filename, blob: note.blob }
    if (share.eph_pub) {
      out.eph_pub = share.eph_pub
      out.e2e_wrapped = share.e2e_wrapped
    }
    return ok(200, out)
  }

  return err(404, 'duong dan khong ton tai')
}
