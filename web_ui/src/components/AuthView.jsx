import { useMemo, useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import {
  Lock, User, KeyRound, Eye, EyeOff, ShieldCheck, Sparkles,
  Share2, Timer, Cpu, ArrowRight, Link2, Server, HardDrive, Loader2, Check,
} from 'lucide-react'
import { Segmented } from './Controls.jsx'
import ScrambleText from './Scramble.jsx'
import TiltCard from './TiltCard.jsx'
import GoogleAuthModal, { GoogleLogo } from './GoogleAuthModal.jsx'
import { useToast } from './Toast.jsx'
import * as Api from '../lib/api.js'

function pwScore(pw) {
  if (!pw) return 0
  let s = 0
  if (pw.length >= 6) s++
  if (pw.length >= 10) s++
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw) && /\d/.test(pw)) s++
  if (/[^A-Za-z0-9]/.test(pw) || pw.length >= 14) s++
  return Math.min(4, Math.max(1, s))
}

const SCORE_COLORS = ['#fb7185', '#fbbf24', '#22d3ee', '#34d399']
const SCORE_LABELS = ['Chưa nhập', 'Yếu', 'Trung bình', 'Mạnh', 'Rất mạnh']

export default function AuthView({ onAuth, onOpenGuestLink, backendMode, onChangeBackendMode, serverReady }) {
  const toast = useToast()
  const [tab, setTab] = useState('login')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [showPw, setShowPw] = useState(false)
  const [busy, setBusy] = useState(false)
  const [stage, setStage] = useState('')
  const [googleOpen, setGoogleOpen] = useState(false)

  const score = useMemo(() => pwScore(password), [password])

  const submit = async (e) => {
    e.preventDefault()
    const u = username.trim()
    if (!/^[a-z0-9_]{3,32}$/.test(u)) {
      toast('error', 'Username không hợp lệ', 'Chỉ dùng 3–32 ký tự chữ thường, số hoặc dấu gạch dưới (_).')
      return
    }
    if (!password) {
      toast('error', 'Thiếu mật khẩu', 'Vui lòng nhập mật khẩu.')
      return
    }
    if (tab === 'register' && password !== confirmPw) {
      toast('error', 'Mật khẩu xác nhận không khớp', 'Vui lòng kiểm tra lại mật khẩu nhập lại.')
      return
    }

    setBusy(true)
    setStage('derive')
    try {
      if (tab === 'register') {
        await Api.register(u, password, setStage)
        toast('success', 'Đăng ký thành công', `Đã tạo khóa X25519 cho @${u}. Đang đăng nhập...`)
      }
      const sess = await Api.login(u, password, setStage)
      toast('success', 'Mở khóa két thành công', `Chào mừng @${u} — Master Key đã sẵn sàng trong bộ nhớ.`)
      onAuth(sess)
    } catch (err) {
      toast('error', tab === 'register' ? 'Đăng ký thất bại' : 'Đăng nhập thất bại', err.message)
    } finally {
      setBusy(false)
      setStage('')
    }
  }

  const steps = tab === 'register'
    ? [
        { key: 'derive', label: 'PBKDF2-SHA256 (600.000 vòng) → HKDF auth_key / master_key' },
        { key: 'keygen', label: 'Sinh cặp khóa bất đối xứng X25519 (32-byte Curve25519)' },
        { key: 'send', label: 'Gửi auth_key & pubkey lên server + bọc khóa bí mật (.key)' },
      ]
    : [
        { key: 'derive', label: 'PBKDF2-SHA256 (600.000 vòng) → tách auth_key & master_key' },
        { key: 'send', label: 'Xác thực auth_key nhận JWT HS256 (server không biết master_key)' },
        { key: 'unlock', label: 'Giải mã AES-256-GCM kho khóa X25519 cục bộ' },
      ]

  const stageIdx = steps.findIndex((s) => s.key === stage)

  return (
    <div className="auth-page">
      <motion.div
        className="hero-side"
        initial={{ opacity: 0, x: -28 }}
        animate={{ opacity: 1, x: 0 }}
        transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }}
      >
        <div className="row" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div className="logo">
            <span className="logo-mark"><Lock size={19} strokeWidth={2.4} /></span>
            <span>SecureNotes <span className="grad-text">Cyber Vault</span></span>
          </div>
          <span className="badge">
            <span className="dot" style={backendMode === 'cpp' && !serverReady ? { background: 'var(--amber)', boxShadow: '0 0 12px var(--amber)' } : undefined} />
            {backendMode === 'sandbox'
              ? 'Sandbox Trình Duyệt (Zero-Knowledge)'
              : serverReady ? 'FastAPI · Online' : 'FastAPI · Chưa sẵn sàng'}
          </span>
        </div>

        <h1>
          Kho ghi chú mật mã{' '}
          <ScrambleText text="Zero-Knowledge" className="grad-text" duration={1100} trigger={tab} />
        </h1>

        <p className="lead">
          Mọi tệp và ghi chú được mã hóa <b>ngay trên trình duyệt</b> bằng chuẩn{' '}
          <span className="mono" style={{ color: 'var(--cyan)' }}>AES-256-GCM</span> trước khi chạm tới mạng.
          Ở chế độ Sandbox, dữ liệu chỉ được lưu trong trình duyệt này.
        </p>

        <div className="feature-list">
          <TiltCard className="feature" tilt={6}>
            <div className="ico"><ShieldCheck size={18} /></div>
            <div>
              <b>AES-256-GCM + Tag 128-bit</b>
              <span>Mỗi ghi chú 1 khóa ngẫu nhiên 32 byte, sửa 1 bit phát hiện ngay.</span>
            </div>
          </TiltCard>
          <TiltCard className="feature" tilt={6}>
            <div className="ico" style={{ color: 'var(--cyan)', background: 'rgba(34,211,238,0.12)' }}><Cpu size={18} /></div>
            <div>
              <b>PBKDF2 600K + HKDF</b>
              <span>Tách riêng auth_key đăng nhập và master_key giữ tại máy khách.</span>
            </div>
          </TiltCard>
          <TiltCard className="feature" tilt={6}>
            <div className="ico" style={{ color: 'var(--pink)', background: 'rgba(244,114,182,0.12)' }}><Share2 size={18} /></div>
            <div>
              <b>Chia sẻ E2E X25519</b>
              <span>Thỏa thuận khóa phiên Diffie-Hellman tạm thời, xóa trắng sau khi bọc.</span>
            </div>
          </TiltCard>
          <TiltCard className="feature" tilt={6}>
            <div className="ico" style={{ color: 'var(--green)', background: 'rgba(52,211,153,0.12)' }}><Timer size={18} /></div>
            <div>
              <b>Link tự hủy & Mã QR</b>
              <span>Khóa nằm sau dấu #, giới hạn thời gian & số lượt mở, tự dọn rác.</span>
            </div>
          </TiltCard>
        </div>

        <div className="row" style={{ marginTop: 26, flexWrap: 'wrap' }}>
          <button type="button" className="btn" onClick={onOpenGuestLink}>
            <Link2 size={16} /> Mở link chia sẻ không cần đăng nhập
          </button>
        </div>
      </motion.div>

      <motion.div
        className="auth-card glass glow-border"
        initial={{ opacity: 0, y: 26, scale: 0.97 }}
        animate={{ opacity: 1, y: 0, scale: 1 }}
        transition={{ duration: 0.55, ease: [0.22, 1, 0.36, 1] }}
      >
        <div className="row" style={{ justifyContent: 'space-between', marginBottom: 16, flexWrap: 'wrap' }}>
          <Segmented
            id="auth"
            value={tab}
            onChange={(v) => !busy && setTab(v)}
            options={[
              { value: 'login', label: 'Đăng nhập' },
              { value: 'register', label: 'Đăng ký' },
            ]}
          />
          <button
            type="button"
            className="btn btn-sm"
            title="Chuyển giữa FastAPI thật và Sandbox mô phỏng ngay trên trình duyệt"
            onClick={() => onChangeBackendMode(backendMode === 'cpp' ? 'sandbox' : 'cpp')}
          >
            {backendMode === 'cpp' ? <><Server size={14} /> FastAPI</> : <><HardDrive size={14} /> Sandbox</>}
          </button>
        </div>

        {backendMode === 'cpp' && !serverReady && (
          <div className="callout warn" style={{ marginBottom: 14 }}>
            <Sparkles size={16} />
            <div>
              <b>Chưa kết nối được API đăng nhập tại {Api.SERVER_URL}.</b>{' '}
              Bạn có thể kiểm tra server hoặc bấm{' '}
              <button
                type="button"
                onClick={() => onChangeBackendMode('sandbox')}
                style={{ background: 'none', border: 0, padding: 0, color: 'var(--cyan)', textDecoration: 'underline', cursor: 'pointer', fontWeight: 600 }}
              >
                chuyển sang Sandbox trình duyệt
              </button>{' '}
              để trải nghiệm đầy đủ mã hóa WebCrypto ngay lập tức.
            </div>
          </div>
        )}

        <h2>{tab === 'login' ? 'Mở khóa Két Mật Mã' : 'Khởi tạo Định Danh Mới'}</h2>
        <p className="muted" style={{ margin: 0, fontSize: 13.5 }}>
          {tab === 'login'
            ? 'Nhập mật khẩu để dẫn xuất lại Master Key trên trình duyệt.'
            : 'Cặp khóa X25519 sẽ được sinh cục bộ và bảo vệ bằng mật khẩu của bạn.'}
        </p>

        <form className="auth-form" onSubmit={submit}>
          <button
            type="button"
            className="btn btn-google"
            onClick={() => setGoogleOpen(true)}
            disabled={busy}
          >
            <GoogleLogo size={19} />
            <span>Tiếp tục với Google (Firebase Auth)</span>
          </button>

          <div className="or-divider">hoặc dùng tài khoản mật mã</div>

          <div className="field">
            <label>Tên người dùng</label>
            <div className="input-wrap">
              <User size={17} />
              <input
                className="input mono"
                placeholder="vd: alice_01"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value.toLowerCase())}
                disabled={busy}
              />
            </div>
            <span className="hint">3–32 ký tự chữ thường [a-z], số [0-9] hoặc gạch dưới (_).</span>
          </div>

          <div className="field">
            <label>Mật khẩu chủ (Master Password)</label>
            <div className="input-wrap">
              <KeyRound size={17} />
              <input
                className="input"
                type={showPw ? 'text' : 'password'}
                placeholder="••••••••••••"
                autoComplete={tab === 'login' ? 'current-password' : 'new-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={busy}
              />
              <button
                type="button"
                className="btn btn-ghost btn-icon input-suffix"
                style={{ width: 34, height: 34 }}
                onClick={() => setShowPw((v) => !v)}
                tabIndex={-1}
                aria-label="Hiện/ẩn mật khẩu"
              >
                {showPw ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
            {tab === 'register' && (
              <>
                <div className="strength">
                  {[1, 2, 3, 4].map((i) => (
                    <i key={i} style={{ background: score >= i ? SCORE_COLORS[score - 1] : undefined }} />
                  ))}
                </div>
                <span className="hint">Độ mạnh: <b style={{ color: score ? SCORE_COLORS[score - 1] : 'var(--dim)' }}>{SCORE_LABELS[score]}</b> · Không thể khôi phục nếu quên mật khẩu.</span>
              </>
            )}
          </div>

          <AnimatePresence initial={false}>
            {tab === 'register' && (
              <motion.div
                className="field"
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: 'auto' }}
                exit={{ opacity: 0, height: 0 }}
                style={{ overflow: 'hidden' }}
              >
                <label>Nhập lại mật khẩu</label>
                <div className="input-wrap">
                  <Lock size={17} />
                  <input
                    className="input"
                    type={showPw ? 'text' : 'password'}
                    placeholder="••••••••••••"
                    autoComplete="new-password"
                    value={confirmPw}
                    onChange={(e) => setConfirmPw(e.target.value)}
                    disabled={busy}
                  />
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          <AnimatePresence>
            {busy && (
              <motion.div
                className="derive-box"
                initial={{ opacity: 0, y: -6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -6 }}
              >
                {steps.map((s, idx) => {
                  const st = idx < stageIdx ? 'done' : idx === stageIdx ? 'active' : ''
                  return (
                    <div key={s.key} className={`derive-step ${st}`}>
                      {st === 'done' ? <Check size={14} /> : st === 'active' ? <Loader2 size={14} className="spin" /> : <span style={{ width: 14 }} />}
                      <span>{s.label}</span>
                    </div>
                  )
                })}
                <div className="progress">
                  <motion.div
                    initial={{ width: '12%' }}
                    animate={{ width: `${Math.min(96, (stageIdx + 1) * 34)}%` }}
                    transition={{ duration: 0.35 }}
                  />
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          <button className="btn btn-primary btn-block" style={{ height: 46, marginTop: 4 }} disabled={busy}>
            {busy ? (
              <><Loader2 size={18} className="spin" /> Đang xử lý mật mã...</>
            ) : (
              <>{tab === 'login' ? 'Giải mã & Vào Két' : 'Tạo Khóa & Đăng Ký'} <ArrowRight size={17} /></>
            )}
          </button>

          <button type="button" className="btn btn-ghost btn-block btn-sm" onClick={onOpenGuestLink} disabled={busy}>
            <Link2 size={15} /> Chỉ cần mở một đường link được chia sẻ?
          </button>
        </form>

        <GoogleAuthModal
          open={googleOpen}
          onClose={() => setGoogleOpen(false)}
          onSuccess={onAuth}
        />
      </motion.div>
    </div>
  )
}
