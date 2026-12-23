// Kho khoa tren trinh duyet: khoa bi mat X25519 duoc ma hoa AES-GCM bang master_key,
// AAD "keystore|<user>" - giong het tep ~/.securenotes/<user>.key cua CLI, nen nhap/xuat qua lai duoc.
import * as C from './crypto.js'

const slot = (user) => `securenotes.key.${user}`
const aad = (user) => `keystore|${user}`

export async function keystoreSave(user, masterKey, priv) {
  const blob = await C.aesGcmEncrypt(masterKey, priv, aad(user))
  localStorage.setItem(slot(user), C.b64url(blob))
  return blob
}

export async function keystoreLoad(user, masterKey) {
  const s = localStorage.getItem(slot(user))
  if (!s) return null
  try {
    const priv = await C.aesGcmDecrypt(masterKey, C.unb64url(s), aad(user))
    return priv && priv.length === 32 ? priv : null
  } catch {
    return null
  }
}

export function keystoreBlob(user) {
  const s = localStorage.getItem(slot(user))
  return s ? C.unb64url(s) : null
}

// Nhap tep .key cua CLI: chi chap nhan neu giai ma duoc bang master_key cua phien hien tai
export async function keystoreImport(user, masterKey, fileBytes) {
  const priv = await C.aesGcmDecrypt(masterKey, fileBytes, aad(user))
  if (!priv || priv.length !== 32) return null
  localStorage.setItem(slot(user), C.b64url(fileBytes))
  return priv
}
