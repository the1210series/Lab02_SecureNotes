import { useEffect, useState } from 'react'
import QRCode from 'qrcode'
import {
  Link2, Shield, Copy, Check, Trash2, ExternalLink, UserCheck,
  Loader2, Sparkles, Clock, Eye,
} from 'lucide-react'
import Modal from './Modal.jsx'
import { Segmented, Chips, Switch } from './Controls.jsx'
import { useToast } from './Toast.jsx'
import * as Api from '../lib/api.js'
import { timeLeft } from '../lib/format.js'

const EXPIRY_OPTS = [
  { value: 60, label: '1 phút' },
  { value: 900, label: '15 phút' },
  { value: 3600, label: '1 giờ' },
  { value: 86400, label: '24 giờ' },
  { value: 604800, label: '7 ngày' },
]

const VIEW_OPTS = [
  { value: 1, label: '1 lượt (Tự hủy)' },
  { value: 3, label: '3 lượt' },
  { value: 10, label: '10 lượt' },
  { value: 0, label: 'Không giới hạn' },
]

export default function ShareModal({ open, onClose, note, session, onTryOpen }) {
  const toast = useToast()
  const [mode, setMode] = useState('link')
  const [expiresIn, setExpiresIn] = useState(3600)
  const [maxViews, setMaxViews] = useState(1)
  const [requireAuth, setRequireAuth] = useState(false)
  const [recipient, setRecipient] = useState('')
  const [busy, setBusy] = useState(false)
  const [created, setCreated] = useState(null)
  const [urlFmt, setUrlFmt] = useState('web')
  const [qrUrl, setQrUrl] = useState('')
  const [copied, setCopied] = useState(false)
  const [shares, setShares] = useState([])
  const [shareError, setShareError] = useState('')
  const [loadingShares, setLoadingShares] = useState(false)

  const refreshShares = async () => {
    if (!note) return
    setLoadingShares(true)
    setShareError('')
    try {
      setShares(await Api.listShares(session, note.id))
    } catch (err) {
      setShares([])
      setShareError(err.status === 404 ? 'Server chưa hỗ trợ liệt kê liên kết.' : err.message)
    } finally {
      setLoadingShares(false)
    }
  }

  useEffect(() => {
    if (open && note) {
      setCreated(null)
      setCopied(false)
      refreshShares()
    }
  }, [open, note?.id])

  const displayUrl = created ? (urlFmt === 'web' ? created.webUrl : created.cliUrl) : ''

  useEffect(() => {
    if (!displayUrl) { setQrUrl(''); return }
    QRCode.toDataURL(displayUrl, {
      width: 260,
      margin: 1,
      color: { dark: '#0b0817', light: '#ffffff' },
    }).then(setQrUrl).catch(() => setQrUrl(''))
  }, [displayUrl])

  const handleCreate = async (e) => {
    e.preventDefault()
    if (!note) return
    if (mode === 'e2e' && !/^[a-z0-9_]{3,32}$/.test(recipient.trim())) {
      toast('error', 'Người nhận không hợp lệ', 'Nhập đúng username 3–32 ký tự [a-z0-9_] của người nhận.')
      return
    }
    setBusy(true)
    try {
      const res = mode === 'link'
        ? await Api.shareLink(session, note.id, { expiresIn, maxViews, requireAuth })
        : await Api.shareTo(session, note.id, recipient.trim(), { expiresIn, maxViews })
      setCreated({ ...res, mode, recipient: recipient.trim() })
      toast('success', 'Đã tạo link chia sẻ', mode === 'e2e'
        ? `Khóa ghi chú đã bọc E2E X25519 cho @${recipient.trim()}.`
        : 'Khóa giải mã được gắn sau dấu # (không gửi lên server).')
      refreshShares()
    } catch (err) {
      toast('error', 'Không tạo được link', err.message)
    } finally {
      setBusy(false)
    }
  }

  const copyUrl = async () => {
    if (!displayUrl) return
    await navigator.clipboard.writeText(displayUrl)
    setCopied(true)
    toast('info', 'Đã sao chép đường dẫn', urlFmt === 'cli' ? 'Định dạng tương thích notes_client open' : 'Định dạng mở trực tiếp trên Web')
    setTimeout(() => setCopied(false), 1800)
  }

  const revoke = async (sid) => {
    try {
      await Api.unshare(session, sid)
      setShares((xs) => xs.filter((x) => x.id !== sid))
      if (created?.id === sid) setCreated(null)
      toast('success', 'Đã thu hồi link', `Share #${sid} không thể truy cập được nữa.`)
    } catch (err) {
      toast('error', 'Thu hồi thất bại', err.message)
    }
  }

  // Tach phan truoc va sau khoa de to mau
  const renderColoredUrl = (u) => {
    const hashIdx = u.indexOf('#')
    if (hashIdx < 0) return u
    // Voi webUrl: /#/open/<token>/<key>
    const openMatch = u.match(/^(.*#\/open\/[A-Za-z0-9_-]+\/)([A-Za-z0-9_-]+)$/)
    if (openMatch) return <>{openMatch[1]}<span className="key">{openMatch[2]}</span></>
    return <>{u.slice(0, hashIdx)}<span className="key">{u.slice(hashIdx)}</span></>
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      wide
      title="Chia sẻ ghi chú có kiểm soát"
      subtitle={note ? `#${note.id} · ${note.filename}` : ''}
    >
      <div className="stack">
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
          <Segmented
            id="share-mode"
            value={mode}
            onChange={(v) => { setMode(v); setCreated(null) }}
            options={[
              { value: 'link', label: 'Link có khóa #Fragment', icon: <Link2 size={14} /> },
              { value: 'e2e', label: 'Chia sẻ E2E (X25519)', icon: <Shield size={14} /> },
            ]}
          />
        </div>

        <div className="callout">
          <Sparkles size={16} />
          {mode === 'link' ? (
            <span>
              Server chỉ lưu <code className="mono">SHA-256(token)</code>, còn khóa <code className="mono" style={{ color: 'var(--pink)' }}>#K_note</code> nằm ở phần fragment URL — trình duyệt không bao giờ gửi phần này qua HTTP.
            </span>
          ) : (
            <span>
              Trình duyệt tải khóa công khai X25519 của người nhận, sinh cặp khóa tạm thời để tính <code className="mono">HKDF(X25519(eph, pub))</code> bọc <code className="mono">K_note</code> rồi xóa trắng khóa phiên ngay lập tức.
            </span>
          )}
        </div>

        <form className="stack" onSubmit={handleCreate}>
          {mode === 'e2e' && (
            <div className="field">
              <label>Người nhận (Username)</label>
              <div className="input-wrap">
                <UserCheck size={17} />
                <input
                  className="input mono"
                  placeholder="vd: bob"
                  value={recipient}
                  onChange={(e) => setRecipient(e.target.value.toLowerCase())}
                />
              </div>
              <span className="hint">Chỉ tài khoản này (có khóa bí mật X25519 tương ứng) mới giải mã được.</span>
            </div>
          )}

          <div className="row-2">
            <div className="field">
              <label>Thời hạn tự hủy</label>
              <Chips value={expiresIn} onChange={setExpiresIn} options={EXPIRY_OPTS} />
            </div>
            <div className="field">
              <label>Giới hạn số lượt mở</label>
              <Chips value={maxViews} onChange={setMaxViews} options={VIEW_OPTS} />
            </div>
          </div>

          {mode === 'link' && (
            <Switch
              checked={requireAuth}
              onChange={setRequireAuth}
              label="Yêu cầu người mở phải đăng nhập"
              hint="Server kiểm tra JWT hợp lệ trước khi trả bản mã."
            />
          )}

          <button className="btn btn-primary" disabled={busy}>
            {busy ? <><Loader2 size={17} className="spin" /> Đang đóng gói mật mã...</> : <><Share2Icon mode={mode} /> Tạo đường dẫn bảo mật</>}
          </button>
        </form>

        {created && (
          <div className="link-result">
            <div className="stack" style={{ gap: 10, minWidth: 0 }}>
              <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
                <span className="lock-tag">
                  <Check size={12} /> Share #{created.id} · {timeLeft(created.expiresAt)}
                </span>
                <Segmented
                  id="url-fmt"
                  value={urlFmt}
                  onChange={setUrlFmt}
                  options={[
                    { value: 'web', label: 'Link Web' },
                    { value: 'cli', label: 'Link CLI C++' },
                  ]}
                />
              </div>
              <div className="link-box">{renderColoredUrl(displayUrl)}</div>
              <div className="row" style={{ flexWrap: 'wrap' }}>
                <button type="button" className="btn btn-sm btn-primary" onClick={copyUrl}>
                  {copied ? <><Check size={14} /> Đã chép</> : <><Copy size={14} /> Sao chép link</>}
                </button>
                <button type="button" className="btn btn-sm" onClick={() => onTryOpen?.(created.cliUrl)}>
                  <ExternalLink size={14} /> Thử mở & giải mã
                </button>
              </div>
            </div>
            {qrUrl && (
              <div className="qr" title="Quét mã QR để mở ghi chú">
                <img src={qrUrl} alt="QR Share Link" />
              </div>
            )}
          </div>
        )}

        <div style={{ borderTop: '1px solid var(--border)', paddingTop: 14 }}>
          <div className="row" style={{ justifyContent: 'space-between', marginBottom: 10 }}>
            <span className="muted" style={{ fontSize: 12.5, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.04em' }}>
              Các link đang hoạt động {!shareError && !loadingShares && `(${shares.length})`}
            </span>
            {loadingShares && <Loader2 size={14} className="spin muted" />}
          </div>
          {shareError ? (
            <div className="muted">
              {shareError}{' '}
              {created && <button type="button" className="btn btn-sm btn-danger" onClick={() => revoke(created.id)}>
                Thu hồi link vừa tạo
              </button>}
            </div>
          ) : shares.length === 0 ? (
            <div className="muted" style={{ fontSize: 13 }}>Chưa có link chia sẻ nào đang mở cho ghi chú này.</div>
          ) : (
            <div className="share-list">
              {shares.map((s) => (
                <div key={s.id} className="share-item">
                  <div className="grow">
                    <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
                      <b className="mono">#{s.id}</b>
                      {s.e2e ? (
                        <span className="tag e2e"><Shield size={11} /> E2E → @{s.recipient}</span>
                      ) : s.require_auth ? (
                        <span className="tag auth">Cần JWT</span>
                      ) : (
                        <span className="tag pub">Công khai</span>
                      )}
                      <span className="muted" style={{ fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        <Eye size={12} /> {s.views}{s.max_views > 0 ? `/${s.max_views}` : ''} lượt
                      </span>
                      <span className="muted" style={{ fontSize: 12, display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        <Clock size={12} /> {timeLeft(s.expires_at)}
                      </span>
                    </div>
                  </div>
                  <button type="button" className="btn btn-sm btn-danger" onClick={() => revoke(s.id)}>
                    <Trash2 size={14} /> Thu hồi
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </Modal>
  )
}

function Share2Icon({ mode }) {
  return mode === 'e2e' ? <Shield size={16} /> : <Link2 size={16} />
}
