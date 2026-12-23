import { useEffect, useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import {
  Mail, User, Lock, Settings2, Check, Loader2, Trash2, Plus, ShieldCheck, Sparkles, Flame,
} from 'lucide-react'
import Modal from './Modal.jsx'
import { Switch } from './Controls.jsx'
import { useToast } from './Toast.jsx'
import {
  emailToVaultUsername,
  getFirebaseConfig,
  getSavedGoogleAccounts,
  hasLocalFirebaseOverride,
  loginWithGoogleProfile,
  parseFirebaseConfigInput,
  removeSavedGoogleAccount,
  saveFirebaseConfig,
  signInWithFirebaseGooglePopup,
} from '../lib/googleAuth.js'

export function GoogleLogo({ size = 18 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 48 48" aria-hidden="true" style={{ flexShrink: 0 }}>
      <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
      <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
      <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
      <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
    </svg>
  )
}

export default function GoogleAuthModal({ open, onClose, onSuccess }) {
  const toast = useToast()
  const [fbCfg, setFbCfg] = useState(() => getFirebaseConfig())
  const [cfgInput, setCfgInput] = useState('')
  const [showConfig, setShowConfig] = useState(false)
  const [accounts, setAccounts] = useState([])
  const [addingNew, setAddingNew] = useState(false)
  const [email, setEmail] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [previewHandle, setPreviewHandle] = useState('')
  const [usePin, setUsePin] = useState(false)
  const [vaultPin, setVaultPin] = useState('')
  const [busy, setBusy] = useState(false)
  const [stage, setStage] = useState('')

  useEffect(() => {
    if (!open) return
    const cfg = getFirebaseConfig()
    setFbCfg(cfg)
    setCfgInput(cfg && !cfg.fromEnv ? JSON.stringify(cfg, null, 2) : '')
    const saved = getSavedGoogleAccounts()
    setAccounts(saved)
    setAddingNew(!cfg && saved.length === 0)
    setBusy(false)
    setStage('')
    setVaultPin('')
  }, [open])

  useEffect(() => {
    const clean = email.trim().toLowerCase()
    if (!clean || !clean.includes('@')) { setPreviewHandle(''); return }
    emailToVaultUsername(clean).then(setPreviewHandle)
  }, [email])

  const finishSignIn = async (profile) => {
    if (usePin && vaultPin.length < 4) {
      toast('error', 'Mật khẩu két quá ngắn', 'Mật khẩu két 2 lớp cần ít nhất 4 ký tự.')
      return
    }
    setBusy(true)
    setStage('derive')
    try {
      const sess = await loginWithGoogleProfile(profile, usePin ? vaultPin : '', setStage)
      toast(
        'success',
        profile.provider === 'firebase' ? 'Xác thực Firebase Google thành công' : 'Đăng nhập Gmail thành công',
        `${profile.email} → @${sess.username}`,
      )
      onSuccess(sess)
      onClose()
    } catch (err) {
      toast('error', 'Không đăng nhập được bằng Gmail', err.message)
    } finally {
      setBusy(false)
      setStage('')
    }
  }

  const handleFirebasePopup = async () => {
    if (usePin && vaultPin.length < 4) {
      toast('error', 'Nhập mật khẩu két trước', 'Bạn đang bật khóa 2 lớp, hãy nhập mật khẩu két (≥ 4 ký tự) trước khi mở Google.')
      return
    }
    setBusy(true)
    setStage('popup')
    try {
      const profile = await signInWithFirebaseGooglePopup()
      await finishSignIn(profile)
    } catch (err) {
      toast('error', 'Firebase Google Auth', err.message)
      setBusy(false)
      setStage('')
    }
  }

  const handleManualGmail = async (e) => {
    e.preventDefault()
    const clean = email.trim().toLowerCase()
    if (!/^[a-z0-9._%+-]+@(gmail\.com|googlemail\.com|[a-z0-9.-]+\.[a-z]{2,})$/.test(clean)) {
      toast('error', 'Email không hợp lệ', 'Vui lòng nhập đúng địa chỉ Gmail (vd: tenban@gmail.com).')
      return
    }
    await finishSignIn({
      email: clean,
      name: displayName.trim() || clean.split('@')[0],
      provider: 'demo',
    })
  }

  const handleSaveFirebase = async () => {
    if (!cfgInput.trim()) {
      await saveFirebaseConfig(null)
      setFbCfg(null)
      setShowConfig(false)
      toast('info', 'Đã xóa cấu hình Firebase', 'Đang dùng chế độ Demo Gmail cục bộ.')
      return
    }
    const parsed = parseFirebaseConfigInput(cfgInput)
    if (!parsed) {
      toast('error', 'Không đọc được firebaseConfig', 'Hãy dán nguyên khối const firebaseConfig = { apiKey: "...", authDomain: "..." } từ Firebase Console.')
      return
    }
    await saveFirebaseConfig(parsed)
    setFbCfg(parsed)
    setShowConfig(false)
    toast('success', 'Đã kết nối Firebase Auth', `Project: ${parsed.projectId || parsed.authDomain}`)
  }

  return (
    <Modal
      open={open}
      onClose={() => !busy && onClose()}
      title="Đăng nhập Google (Firebase Auth)"
      subtitle="Kết hợp xác thực Firebase Google OAuth với kho khóa Zero-Knowledge PBKDF2 + X25519."
    >
      <div className="stack">
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
          <span className="badge" style={fbCfg ? { borderColor: 'rgba(251,191,36,0.45)', background: 'rgba(251,191,36,0.1)', color: '#fde68a' } : undefined}>
            <Flame size={14} style={{ color: '#fbbf24' }} />
            {fbCfg
              ? `Firebase · ${fbCfg.projectId || fbCfg.authDomain}${fbCfg.fromEnv ? ' (.env.local)' : ''}`
              : 'Firebase · Chưa gắn khóa (Chế độ Demo Gmail)'}
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setShowConfig((v) => !v)}
            disabled={busy}
          >
            <Settings2 size={14} /> {fbCfg ? 'Đổi Firebase Config' : 'Gắn Firebase Config'}
          </button>
        </div>

        <AnimatePresence initial={false}>
          {showConfig && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              exit={{ opacity: 0, height: 0 }}
              style={{ overflow: 'hidden' }}
            >
              <div className="stack glass" style={{ padding: 14, gap: 10 }}>
                <div className="callout" style={{ fontSize: 12.5 }}>
                  <Sparkles size={15} />
                  <span>
                    Vào <b>Firebase Console</b> → tạo Web App → bật <b>Authentication → Google</b> rồi dán nguyên đoạn{' '}
                    <code className="mono">const firebaseConfig = &#123; ... &#125;</code> vào đây (<code className="mono">localhost</code> được Firebase cho phép sẵn).
                  </span>
                </div>
                <textarea
                  className="input no-icon mono"
                  style={{ minHeight: 120, fontSize: 12 }}
                  placeholder={'const firebaseConfig = {\n  apiKey: "<FIREBASE_API_KEY>",\n  authDomain: "ten-project.firebaseapp.com",\n  projectId: "ten-project",\n  appId: "1:123456:web:abcdef"\n};'}
                  value={cfgInput}
                  onChange={(e) => setCfgInput(e.target.value)}
                />
                <div className="row" style={{ justifyContent: 'flex-end' }}>
                  {hasLocalFirebaseOverride() && (
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={async () => {
                        setCfgInput('')
                        await saveFirebaseConfig(null)
                        setFbCfg(getFirebaseConfig())
                        setShowConfig(false)
                        toast('info', 'Đã khôi phục cấu hình mặc định (.env.local)')
                      }}
                    >
                      Khôi phục .env.local
                    </button>
                  )}
                  <button type="button" className="btn btn-sm btn-primary" onClick={handleSaveFirebase}>
                    <Check size={14} /> Lưu Firebase Config
                  </button>
                </div>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        <Switch
          checked={usePin}
          onChange={setUsePin}
          label="Khóa 2 lớp bằng Mật khẩu két riêng (Zero-Knowledge)"
          hint="Tùy chọn: kết hợp UID Firebase với mật khẩu riêng để ngay cả Google/Firebase cũng không suy ra được Master Key."
        />

        <AnimatePresence initial={false}>
          {usePin && (
            <motion.div
              className="field"
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              exit={{ opacity: 0, height: 0 }}
              style={{ overflow: 'hidden' }}
            >
              <label>Mật khẩu két 2 lớp</label>
              <div className="input-wrap">
                <Lock size={17} />
                <input
                  className="input"
                  type="password"
                  placeholder="Nhập mật khẩu két riêng (≥ 4 ký tự)..."
                  value={vaultPin}
                  onChange={(e) => setVaultPin(e.target.value)}
                  disabled={busy}
                />
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {fbCfg && (
          <button
            type="button"
            className="btn btn-primary btn-block"
            style={{ height: 48, fontSize: 15 }}
            onClick={handleFirebasePopup}
            disabled={busy}
          >
            {busy && stage === 'popup' ? (
              <><Loader2 size={18} className="spin" /> Đang chờ cửa sổ Firebase Google...</>
            ) : (
              <><GoogleLogo size={18} /> Mở cửa sổ Google Sign-In (Firebase)</>
            )}
          </button>
        )}

        {fbCfg && <div className="or-divider">hoặc chọn nhanh tài khoản Gmail Demo</div>}

        {accounts.length > 0 && !addingNew && (
          <div className="stack" style={{ gap: 9 }}>
            <span className="muted" style={{ fontSize: 12, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.04em' }}>
              Tài khoản Gmail gần đây trên máy này
            </span>
            {accounts.map((acc) => (
              <motion.div
                key={acc.email}
                whileHover={{ scale: 1.01 }}
                className="gmail-acc glass"
                onClick={() => {
                  if (busy) return
                  if (acc.hasCustomPin && !usePin) {
                    setUsePin(true)
                    toast('info', 'Tài khoản có Mật khẩu két 2 lớp', 'Hãy nhập mật khẩu két ở ô phía trên rồi bấm lại tài khoản.')
                    return
                  }
                  finishSignIn(acc)
                }}
              >
                <div className="gmail-avatar">
                  {acc.picture ? <img src={acc.picture} alt="" /> : acc.name.slice(0, 1).toUpperCase()}
                </div>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="row" style={{ gap: 6 }}>
                    <b style={{ fontSize: 14.5 }}>{acc.name}</b>
                    {acc.provider === 'firebase' && <span className="tag pub">Firebase</span>}
                    {acc.hasCustomPin && <span className="tag auth">2FA Key</span>}
                  </div>
                  <div className="muted" style={{ fontSize: 12.5, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {acc.email} · <span className="mono" style={{ color: 'var(--cyan)' }}>@{acc.username}</span>
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-ghost btn-icon btn-danger"
                  style={{ width: 32, height: 32 }}
                  onClick={(e) => {
                    e.stopPropagation()
                    removeSavedGoogleAccount(acc.email)
                    const next = getSavedGoogleAccounts()
                    setAccounts(next)
                    if (!next.length && !fbCfg) setAddingNew(true)
                  }}
                  title="Gỡ tài khoản khỏi danh sách"
                >
                  <Trash2 size={14} />
                </button>
              </motion.div>
            ))}

            <button type="button" className="btn btn-sm" onClick={() => setAddingNew(true)} disabled={busy}>
              <Plus size={15} /> Nhập một địa chỉ Gmail khác (Demo nhanh)
            </button>
          </div>
        )}

        {(addingNew || (!fbCfg && accounts.length === 0)) && (
          <form className="stack" onSubmit={handleManualGmail}>
            <div className="field">
              <label>Địa chỉ Gmail (Demo nhanh trên localhost)</label>
              <div className="input-wrap">
                <Mail size={17} />
                <input
                  className="input"
                  type="email"
                  placeholder="khiem.hcmus@gmail.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  disabled={busy}
                  required
                />
              </div>
              {previewHandle && (
                <span className="hint">
                  Định danh trên <code className="mono">notes_server</code>:{' '}
                  <b className="mono" style={{ color: 'var(--cyan)' }}>@{previewHandle}</b> (nhận chia sẻ E2E từ CLI/Web)
                </span>
              )}
            </div>

            <div className="field">
              <label>Tên hiển thị (tuỳ chọn)</label>
              <div className="input-wrap">
                <User size={17} />
                <input
                  className="input"
                  placeholder="Khiêm Nguyễn"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  disabled={busy}
                />
              </div>
            </div>

            <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
              {(accounts.length > 0 || fbCfg) && (
                <button type="button" className="btn" onClick={() => setAddingNew(false)} disabled={busy}>
                  Ẩn biểu mẫu Demo
                </button>
              )}
              <button className="btn btn-primary" style={{ flex: 1, height: 44 }} disabled={busy}>
                {busy && stage !== 'popup' ? (
                  <><Loader2 size={17} className="spin" /> Đang dẫn xuất khóa PBKDF2 600K...</>
                ) : (
                  <><GoogleLogo size={17} /> Tiếp tục với Gmail</>
                )}
              </button>
            </div>
          </form>
        )}

        {busy && stage !== 'popup' && (
          <div className="derive-box">
            <div className={`derive-step ${stage === 'derive' ? 'active' : 'done'}`}>
              {stage === 'derive' ? <Loader2 size={14} className="spin" /> : <Check size={14} />}
              <span>PBKDF2-SHA256 (600.000 vòng) từ định danh Google → Master Key</span>
            </div>
            <div className={`derive-step ${stage === 'send' || stage === 'keygen' ? 'active' : stage === 'unlock' ? 'done' : ''}`}>
              {stage === 'send' || stage === 'keygen' ? <Loader2 size={14} className="spin" /> : <ShieldCheck size={14} />}
              <span>Đồng bộ JWT & mở khóa cặp khóa X25519</span>
            </div>
          </div>
        )}
      </div>
    </Modal>
  )
}
