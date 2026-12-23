// Dang nhap Google / Gmail qua Firebase Authentication (firebase/auth) ket hop Zero-Knowledge Vault:
// - Ho tro Firebase GoogleAuthProvider + signInWithPopup that (doc tu .env.local hoac dan truc tiep firebaseConfig trong UI).
// - Ho tro che do Demo Gmail cuc bo khi chua gan Firebase Project (de cham bai / demo offline van chay muot).
// - Anh xa email Gmail -> username hop le [a-z0-9_]{3,32} cua notes_server C++ va dan xuat khoa PBKDF2 600K + HKDF.
import { initializeApp, getApps, deleteApp } from 'firebase/app'
import { getAuth, GoogleAuthProvider, signInWithPopup, signOut } from 'firebase/auth'
import * as C from './crypto.js'
import * as Api from './api.js'

const ACCOUNTS_KEY = 'securenotes.google.accounts.v1'
const FIREBASE_CFG_KEY = 'securenotes.firebase.config.v1'
const APP_NAME = 'securenotes-firebase-auth'

function envFirebaseConfig() {
  const env = import.meta.env || {}
  if (!env.VITE_FIREBASE_API_KEY || !env.VITE_FIREBASE_AUTH_DOMAIN) return null
  return {
    apiKey: env.VITE_FIREBASE_API_KEY,
    authDomain: env.VITE_FIREBASE_AUTH_DOMAIN,
    projectId: env.VITE_FIREBASE_PROJECT_ID || '',
    storageBucket: env.VITE_FIREBASE_STORAGE_BUCKET || '',
    messagingSenderId: env.VITE_FIREBASE_MESSAGING_SENDER_ID || '',
    appId: env.VITE_FIREBASE_APP_ID || '',
    measurementId: env.VITE_FIREBASE_MEASUREMENT_ID || '',
    fromEnv: true,
  }
}

export function hasLocalFirebaseOverride() {
  return Boolean(localStorage.getItem(FIREBASE_CFG_KEY))
}

export function getFirebaseConfig() {
  try {
    const raw = localStorage.getItem(FIREBASE_CFG_KEY)
    if (raw) {
      const parsed = JSON.parse(raw)
      if (parsed?.apiKey && parsed?.authDomain) return parsed
    }
  } catch { /* ignore */ }
  return envFirebaseConfig()
}

// Chap nhan ca doan code JS copy tu Firebase Console (const firebaseConfig = { apiKey: "...", ... }), JSON, hoac .env
export function parseFirebaseConfigInput(input) {
  const text = (input || '').trim()
  if (!text) return null
  try {
    const j = JSON.parse(text)
    if (j?.apiKey && j?.authDomain) return j
  } catch { /* tiep tuc thu regex */ }

  const pick = (keys) => {
    for (const k of keys) {
      const re = new RegExp(`(?:${k})\\s*[:=]\\s*["'\`]([^"'\`\\s,;}]+)["'\`]?`, 'i')
      const m = text.match(re)
      if (m?.[1]) return m[1].trim()
    }
    return ''
  }

  const apiKey = pick(['apiKey', 'VITE_FIREBASE_API_KEY'])
  const authDomain = pick(['authDomain', 'VITE_FIREBASE_AUTH_DOMAIN'])
  const projectId = pick(['projectId', 'VITE_FIREBASE_PROJECT_ID'])
  const appId = pick(['appId', 'VITE_FIREBASE_APP_ID'])
  const storageBucket = pick(['storageBucket'])
  const messagingSenderId = pick(['messagingSenderId'])

  if (!apiKey || !authDomain) return null
  return { apiKey, authDomain, projectId, appId, storageBucket, messagingSenderId }
}

export async function saveFirebaseConfig(cfg) {
  for (const a of getApps()) {
    if (a.name === APP_NAME) await deleteApp(a).catch(() => {})
  }
  if (!cfg) {
    localStorage.removeItem(FIREBASE_CFG_KEY)
    return
  }
  localStorage.setItem(FIREBASE_CFG_KEY, JSON.stringify(cfg))
}

function getFirebaseAuthInstance() {
  const cfg = getFirebaseConfig()
  if (!cfg) throw new Error('Chưa cấu hình Firebase Project')
  const existing = getApps().find((a) => a.name === APP_NAME)
  const app = existing || initializeApp(cfg, APP_NAME)
  return getAuth(app)
}

function friendlyFirebaseError(err) {
  const code = err?.code || ''
  if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
    return 'Bạn đã đóng cửa sổ đăng nhập Google.'
  }
  if (code === 'auth/popup-blocked') {
    return 'Trình duyệt đã chặn cửa sổ popup. Hãy cho phép popup trên localhost rồi thử lại.'
  }
  if (code === 'auth/unauthorized-domain') {
    return 'Tên miền chưa được cấp phép trong Firebase Console → Authentication → Settings → Authorized domains.'
  }
  if (code === 'auth/operation-not-allowed') {
    return 'Chưa bật Google Sign-In trong Firebase Console → Authentication → Sign-in method.'
  }
  if (code.includes('api-key-not-valid') || code === 'auth/invalid-api-key') {
    return 'Firebase apiKey không hợp lệ. Hãy kiểm tra lại đoạn firebaseConfig đã dán.'
  }
  return err?.message || 'Lỗi xác thực Firebase Google'
}

// Mo popup Google Sign-In that qua Firebase Authentication
export async function signInWithFirebaseGooglePopup() {
  const auth = getFirebaseAuthInstance()
  const provider = new GoogleAuthProvider()
  provider.addScope('email')
  provider.addScope('profile')
  provider.setCustomParameters({ prompt: 'select_account' })
  try {
    const cred = await signInWithPopup(auth, provider)
    const u = cred.user
    if (!u?.email) throw new Error('Tài khoản Google không trả về địa chỉ email.')
    return {
      email: u.email.toLowerCase(),
      name: u.displayName || u.email.split('@')[0],
      picture: u.photoURL || '',
      sub: u.uid,
      provider: 'firebase',
    }
  } catch (err) {
    throw new Error(friendlyFirebaseError(err))
  }
}

export async function signOutFirebase() {
  try {
    const existing = getApps().find((a) => a.name === APP_NAME)
    if (existing) await signOut(getAuth(existing))
  } catch { /* ignore */ }
}

export function getSavedGoogleAccounts() {
  try {
    const raw = localStorage.getItem(ACCOUNTS_KEY)
    return raw ? JSON.parse(raw) : []
  } catch {
    return []
  }
}

export function saveGoogleAccountProfile(profile) {
  const list = getSavedGoogleAccounts().filter((a) => a.email !== profile.email)
  list.unshift({
    email: profile.email,
    name: profile.name || profile.email.split('@')[0],
    picture: profile.picture || '',
    sub: profile.sub,
    username: profile.username,
    provider: profile.provider || 'demo',
    hasCustomPin: Boolean(profile.hasCustomPin),
  })
  localStorage.setItem(ACCOUNTS_KEY, JSON.stringify(list.slice(0, 6)))
}

export function removeSavedGoogleAccount(email) {
  const list = getSavedGoogleAccounts().filter((a) => a.email !== email)
  localStorage.setItem(ACCOUNTS_KEY, JSON.stringify(list))
}

// Chuyen email bat ky (vd: khiem.nguyen@gmail.com) -> username 3..32 ky tu [a-z0-9_]
export async function emailToVaultUsername(email) {
  const norm = email.trim().toLowerCase()
  const local = (norm.split('@')[0] || 'user').replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '') || 'user'
  const digest = C.toHex(await C.sha256(C.utf8('lab02-gmail-user|' + norm))).slice(0, 4)
  const base = `gm_${local}`.slice(0, 27).replace(/_+$/g, '')
  return `${base}_${digest}`
}

async function deriveGooglePassword(profile, vaultPin = '') {
  const material = `lab02-google-zk|${profile.email.toLowerCase()}|${profile.sub}|pin:${vaultPin}`
  return C.b64url(await C.sha256(C.utf8(material)))
}

// Dang nhap (hoac tu dong dang ky lan dau) vao notes_server C++ / Sandbox bang tai khoan Gmail
export async function loginWithGoogleProfile(profile, vaultPin = '', onStage) {
  const email = profile.email.trim().toLowerCase()
  const username = await emailToVaultUsername(email)
  const sub = profile.sub || C.toHex(await C.sha256(C.utf8('google-sub|' + email))).slice(0, 24)
  const fullProfile = { ...profile, email, sub, username }
  const derivedPw = await deriveGooglePassword(fullProfile, vaultPin)

  let session
  try {
    session = await Api.login(username, derivedPw, onStage)
  } catch (err) {
    if (err.status === 401) {
      try {
        await Api.register(username, derivedPw, onStage)
      } catch (regErr) {
        if (regErr.status === 409) {
          throw new Api.ApiError('Tài khoản Gmail này đã đặt Mật khẩu két riêng. Vui lòng bật và nhập đúng mật khẩu két 2 lớp.', 401)
        }
        throw regErr
      }
      session = await Api.login(username, derivedPw, onStage)
    } else {
      throw err
    }
  }

  saveGoogleAccountProfile({ ...fullProfile, hasCustomPin: Boolean(vaultPin) })
  return {
    ...session,
    googleProfile: {
      email,
      name: fullProfile.name || email.split('@')[0],
      picture: fullProfile.picture || '',
      provider: fullProfile.provider || 'demo',
    },
  }
}
