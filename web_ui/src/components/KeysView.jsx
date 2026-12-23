import { useEffect, useRef, useState } from 'react'
import { x25519 } from '@noble/curves/ed25519'
import {
  KeyRound, Download, Upload, Copy, Check, ShieldCheck, AlertTriangle, Cpu,
} from 'lucide-react'
import TiltCard from './TiltCard.jsx'
import { useToast } from './Toast.jsx'
import * as C from '../lib/crypto.js'
import { keystoreBlob, keystoreImport } from '../lib/keystore.js'
import { saveBytes } from '../lib/format.js'

export default function KeysView({ session, onUpdatePriv }) {
  const toast = useToast()
  const inputRef = useRef(null)
  const [fp, setFp] = useState('')
  const [pubB64, setPubB64] = useState('')
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!session.x25519Priv) {
      setFp('')
      setPubB64('')
      return
    }
    const pub = x25519.getPublicKey(session.x25519Priv)
    setPubB64(C.b64url(pub))
    C.fingerprint(pub).then(setFp)
  }, [session.x25519Priv])

  const exportKeyFile = () => {
    const blob = keystoreBlob(session.username)
    if (!blob) {
      toast('error', 'Không có tệp khóa để xuất', 'Tài khoản này chưa lưu khóa X25519 trên trình duyệt.')
      return
    }
    saveBytes(`${session.username}.key`, blob)
    toast('success', `Đã xuất ${session.username}.key`, 'Có thể đặt vào ~/.securenotes/ để dùng trực tiếp với CLI C++.')
  }

  const importKeyFile = async (file) => {
    if (!file) return
    const bytes = new Uint8Array(await file.arrayBuffer())
    const priv = await keystoreImport(session.username, session.masterKey, bytes)
    if (!priv) {
      toast('error', 'Giải mã tệp .key thất bại', 'Tệp không khớp mật khẩu hiện tại hoặc khác tên người dùng (sai AAD).')
      return
    }
    onUpdatePriv(priv)
    toast('success', 'Đã nạp khóa bí mật X25519', 'Bạn đã có thể mở các đường dẫn chia sẻ E2E trên trình duyệt này.')
  }

  const copyPub = async () => {
    if (!pubB64) return
    await navigator.clipboard.writeText(pubB64)
    setCopied(true)
    toast('info', 'Đã sao chép khóa công khai X25519')
    setTimeout(() => setCopied(false), 1800)
  }

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Kho Khóa & Kiến Trúc <span className="grad-text">Zero-Knowledge</span></h1>
          <p>Quản lý tệp khóa <code className="mono">{session.username}.key</code> tương thích hai chiều giữa trình duyệt và CLI C++.</p>
        </div>
      </div>

      <div className="key-grid">
        <TiltCard className="key-card" tilt={4}>
          <div className="row" style={{ justifyContent: 'space-between', marginBottom: 10 }}>
            <span className="row" style={{ gap: 8, fontWeight: 700, fontSize: 17 }}>
              <KeyRound size={19} style={{ color: 'var(--violet)' }} /> Cặp khóa E2E X25519
            </span>
            {session.x25519Priv ? (
              <span className="lock-tag"><ShieldCheck size={12} /> Đã mở khóa</span>
            ) : (
              <span className="tag auth"><AlertTriangle size={12} /> Thiếu tệp .key</span>
            )}
          </div>

          {session.x25519Priv ? (
            <>
              <p className="muted" style={{ margin: '0 0 8px', fontSize: 13.5 }}>
                Dấu vân tay SHA-256 (dùng để đối chiếu khóa công khai với người gửi):
              </p>
              <div className="fp grad-text">{fp || '•••• •••• ••••'}</div>

              <div className="field" style={{ marginBottom: 16 }}>
                <label>Khóa công khai X25519 (Base64URL · 32 byte)</label>
                <div className="row">
                  <input className="input no-icon mono" readOnly value={pubB64} style={{ height: 40, fontSize: 12.5 }} />
                  <button type="button" className="btn btn-sm" style={{ height: 40 }} onClick={copyPub}>
                    {copied ? <Check size={15} /> : <Copy size={15} />}
                  </button>
                </div>
              </div>
            </>
          ) : (
            <div className="callout warn" style={{ marginBottom: 16 }}>
              <AlertTriangle size={17} />
              <span>
                Tài khoản <b>@{session.username}</b> được đăng ký từ máy khác hoặc từ CLI C++. Hãy nhập tệp{' '}
                <code className="mono">~/.securenotes/{session.username}.key</code> để giải mã các link chia sẻ E2E.
              </span>
            </div>
          )}

          <input
            ref={inputRef}
            type="file"
            accept=".key,application/octet-stream"
            hidden
            onChange={(e) => { importKeyFile(e.target.files?.[0]); e.target.value = '' }}
          />
          <div className="row" style={{ flexWrap: 'wrap' }}>
            <button type="button" className="btn" onClick={() => inputRef.current?.click()}>
              <Upload size={15} /> Nhập tệp .key từ CLI
            </button>
            {session.x25519Priv && (
              <button type="button" className="btn btn-primary" onClick={exportKeyFile}>
                <Download size={15} /> Xuất {session.username}.key cho CLI
              </button>
            )}
          </div>
          <p className="hint" style={{ marginTop: 12, marginBottom: 0 }}>
            Định dạng nhị phân chuẩn của đồ án: <code className="mono">AES-256-GCM(master_key, x25519_priv, AAD=&quot;keystore|{session.username}&quot;)</code> (60 byte).
          </p>
        </TiltCard>

        <TiltCard className="key-card" tilt={4}>
          <div className="row" style={{ gap: 8, fontWeight: 700, fontSize: 17, marginBottom: 14 }}>
            <Cpu size={19} style={{ color: 'var(--cyan)' }} /> Chuỗi dẫn xuất mật mã (Client-side)
          </div>
          <div className="flow">
            <div className="flow-step">
              <div className="n">1</div>
              <div>
                <b>Dẫn xuất khóa gốc từ mật khẩu</b>
                <span>
                  <code>base = PBKDF2-HMAC-SHA256(pw, SHA256(&quot;lab02|{session.username}&quot;), 600000)</code>
                </span>
              </div>
            </div>
            <div className="flow-step">
              <div className="n">2</div>
              <div>
                <b>Tách khóa bằng HKDF-SHA256 (RFC 5869)</b>
                <span>
                  <code>auth_key = HKDF(base, &quot;lab02 auth&quot;)</code> gửi lên server;<br />
                  <code>master_key = HKDF(base, &quot;lab02 master&quot;)</code> chỉ nằm trong RAM trình duyệt.
                </span>
              </div>
            </div>
            <div className="flow-step">
              <div className="n">3</div>
              <div>
                <b>Bọc khóa từng ghi chú (Key Wrapping)</b>
                <span>
                  Mỗi tệp sinh <code>K_note</code> ngẫu nhiên 32 byte → mã hóa tệp với <code>AAD = filename</code> → bọc{' '}
                  <code>K_note</code> bằng <code>master_key</code> với <code>AAD = &quot;wrap|{session.username}&quot;</code>.
                </span>
              </div>
            </div>
            <div className="flow-step">
              <div className="n">4</div>
              <div>
                <b>Thỏa thuận khóa phiên E2E tự hủy</b>
                <span>
                  Sinh cặp khóa tạm <code>eph</code> → <code>K_session = HKDF(X25519(eph.priv, recipient.pub))</code> → bọc{' '}
                  <code>K_note</code> rồi xóa trắng <code>eph.priv</code> và <code>K_session</code> ngay lập tức.
                </span>
              </div>
            </div>
          </div>
        </TiltCard>
      </div>
    </div>
  )
}
