// Tang mat ma phia trinh duyet - khop tung byte voi common/crypto.cpp de dung chung tai khoan/ghi chu voi CLI.
//   derive_user_keys : PBKDF2-SHA256(pw, SHA256("lab02|"+user), 600000) -> HKDF "lab02 auth" / "lab02 master"
//   AES-256-GCM      : nonce(12) | ban ma | tag(16), AAD la chuoi
//   E2E              : X25519(eph, pub) -> HKDF("lab02 e2e|"+ctx) -> AES-GCM(K_note, aad=ctx)
import { x25519 } from '@noble/curves/ed25519'

const subtle = globalThis.crypto.subtle
const enc = new TextEncoder()
const dec = new TextDecoder()

export const PBKDF2_ITER = 600000

export const utf8 = (s) => enc.encode(s)
export const fromUtf8 = (b) => dec.decode(b)

export function randomBytes(n) {
  const b = new Uint8Array(n)
  globalThis.crypto.getRandomValues(b)
  return b
}

export function wipe(b) {
  if (b && b.fill) b.fill(0)
}

// ---- base64url khong padding (giong b64url_encode cua C++) ----
export function b64url(bytes) {
  let s = ''
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000))
  }
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function unb64url(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) {
    throw new Error('base64url khong hop le')
  }
  const pad = str.length % 4 ? '='.repeat(4 - (str.length % 4)) : ''
  const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/') + pad)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')

export async function sha256(data) {
  return new Uint8Array(await subtle.digest('SHA-256', data))
}

async function pbkdf2(password, salt, iter) {
  const k = await subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveBits'])
  const bits = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, k, 256)
  return new Uint8Array(bits)
}

// HKDF-SHA256 khong salt (OpenSSL khong dat salt => salt rong, tuong duong RFC 5869)
export async function hkdf(ikm, info, len = 32) {
  const k = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits'])
  const bits = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: utf8(info) },
    k,
    len * 8,
  )
  return new Uint8Array(bits)
}

export async function deriveUserKeys(username, password, iter = PBKDF2_ITER) {
  const salt = await sha256(utf8('lab02|' + username))
  const base = await pbkdf2(password, salt, iter)
  const authKey = await hkdf(base, 'lab02 auth')
  const masterKey = await hkdf(base, 'lab02 master')
  wipe(base)
  return { authKey, masterKey }
}

async function aesKey(raw, usage) {
  if (raw.length !== 32) throw new Error('khoa AES phai dai 32 byte')
  return subtle.importKey('raw', raw, 'AES-GCM', false, [usage])
}

export async function aesGcmEncrypt(key, plaintext, aad) {
  const nonce = randomBytes(12)
  const k = await aesKey(key, 'encrypt')
  const ct = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: utf8(aad), tagLength: 128 }, k, plaintext),
  )
  const out = new Uint8Array(12 + ct.length)
  out.set(nonce, 0)
  out.set(ct, 12)
  return out
}

// Tra ve null neu sai khoa / du lieu bi sua (tag GCM khong khop)
export async function aesGcmDecrypt(key, blob, aad) {
  if (key.length !== 32 || blob.length < 28) return null
  try {
    const k = await aesKey(key, 'decrypt')
    const pt = await subtle.decrypt(
      { name: 'AES-GCM', iv: blob.subarray(0, 12), additionalData: utf8(aad), tagLength: 128 },
      k,
      blob.subarray(12),
    )
    return new Uint8Array(pt)
  } catch {
    return null
  }
}

// ---- X25519 ----
export function x25519Keygen() {
  const priv = x25519.utils.randomPrivateKey()
  return { priv, pub: x25519.getPublicKey(priv) }
}

export async function e2eSeal(kNote, recipientPub, context) {
  const eph = x25519Keygen()
  const ss = x25519.getSharedSecret(eph.priv, recipientPub)
  const session = await hkdf(ss, 'lab02 e2e|' + context)
  const wrapped = await aesGcmEncrypt(session, kNote, context)
  const packet = { ephPub: eph.pub, wrapped }
  wipe(eph.priv); wipe(ss); wipe(session) // huy khoa phien ngay sau khi dung
  return packet
}

export async function e2eOpen(packet, recipientPriv, context) {
  const ss = x25519.getSharedSecret(recipientPriv, packet.ephPub)
  const session = await hkdf(ss, 'lab02 e2e|' + context)
  const kNote = await aesGcmDecrypt(session, packet.wrapped, context)
  wipe(ss); wipe(session)
  return kNote
}

// Dau van tay ngan de nguoi dung so khoa cong khai
export async function fingerprint(pub) {
  const h = toHex(await sha256(pub)).slice(0, 24).toUpperCase()
  return h.match(/.{4}/g).join(' ')
}
