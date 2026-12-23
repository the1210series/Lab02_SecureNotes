import { useEffect, useMemo, useState } from 'react'
import { Download, Lock, ShieldCheck, Copy, Check, Sparkles, FileText, Loader2 } from 'lucide-react'
import Modal from './Modal.jsx'
import ScrambleText from './Scramble.jsx'
import { useToast } from './Toast.jsx'
import * as C from '../lib/crypto.js'
import { formatBytes, imageMime, isTextLike, saveBytes } from '../lib/format.js'

// Modal soan nhanh ghi chu van ban / markdown ngay tren trinh duyet roi ma hoa tai len
export function ComposeModal({ open, onClose, onSubmit, busy }) {
  const [title, setTitle] = useState('ghi-chu-mat.md')
  const [content, setContent] = useState('')

  useEffect(() => {
    if (open) {
      const stamp = new Date().toTimeString().slice(0, 5).replace(':', '')
      setTitle(`ghi-chu-${stamp}.md`)
      setContent('')
    }
  }, [open])

  const handleSave = (e) => {
    e.preventDefault()
    const clean = (title.trim() || 'note.txt').replace(/[/\\]/g, '-')
    const file = new File([C.utf8(content)], clean, { type: 'text/plain;charset=utf-8' })
    onSubmit(file)
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      wide
      title="Soạn ghi chú mật mới"
      subtitle="Nội dung được mã hóa AES-256-GCM ngay trong bộ nhớ trình duyệt trước khi tải lên."
    >
      <form className="stack" onSubmit={handleSave}>
        <div className="field">
          <label>Tên tệp ghi chú (đồng thời làm AAD chống đổi tên)</label>
          <div className="input-wrap">
            <FileText size={17} />
            <input
              className="input mono"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="ghi-chu-bi-mat.md"
              required
            />
          </div>
        </div>
        <div className="field">
          <label>Nội dung bí mật</label>
          <textarea
            className="input no-icon"
            style={{ minHeight: 210 }}
            placeholder="Nhập mật khẩu, khóa API, nhật ký hoặc tài liệu mật tại đây..."
            value={content}
            onChange={(e) => setContent(e.target.value)}
            required
          />
          <span className="hint">{formatBytes(C.utf8(content).length)} bản rõ → +28 byte (12B Nonce + 16B GCM Tag)</span>
        </div>
        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="btn" onClick={onClose} disabled={busy}>Hủy</button>
          <button className="btn btn-primary" disabled={busy || !content.trim()}>
            {busy ? <><Loader2 size={16} className="spin" /> Đang mã hóa...</> : <><Lock size={16} /> Mã hóa & Lưu vào Két</>}
          </button>
        </div>
      </form>
    </Modal>
  )
}

// Modal xem truoc & giai ma ghi chu ngay tren trinh duyet
export function PreviewModal({ open, onClose, item }) {
  const toast = useToast()
  const [copied, setCopied] = useState(false)
  const [showCipher, setShowCipher] = useState(false)

  const text = useMemo(() => {
    if (!item?.data) return null
    if (!isTextLike(item.filename, item.data)) return null
    try { return C.fromUtf8(item.data) } catch { return null }
  }, [item])

  const imgUrl = useMemo(() => {
    if (!item?.data) return null
    const mime = imageMime(item.filename)
    if (!mime) return null
    return URL.createObjectURL(new Blob([item.data], { type: mime }))
  }, [item])

  useEffect(() => () => { if (imgUrl) URL.revokeObjectURL(imgUrl) }, [imgUrl])
  useEffect(() => { setShowCipher(false); setCopied(false) }, [item])

  const fakeHex = useMemo(() => {
    if (!item?.data) return ''
    return C.toHex(item.data.subarray(0, 256)).match(/.{1,2}/g)?.join(' ') || ''
  }, [item])

  const copyText = async () => {
    if (!text) return
    await navigator.clipboard.writeText(text)
    setCopied(true)
    toast('info', 'Đã chép nội dung đã giải mã')
    setTimeout(() => setCopied(false), 1800)
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      wide
      title={item ? item.filename : 'Đang giải mã...'}
      subtitle={item ? `${formatBytes(item.data.length)} · Tag AES-256-GCM hợp lệ` : ''}
    >
      {item && (
        <div className="stack">
          <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap' }}>
            <span className="lock-tag"><ShieldCheck size={13} /> Đã xác thực toàn vẹn 128-bit GCM</span>
            <div className="row">
              {text !== null && (
                <>
                  <button type="button" className="btn btn-sm" onClick={() => setShowCipher((v) => !v)}>
                    <Sparkles size={14} /> {showCipher ? 'Xem bản rõ' : 'Xem dạng Byte'}
                  </button>
                  <button type="button" className="btn btn-sm" onClick={copyText}>
                    {copied ? <><Check size={14} /> Đã chép</> : <><Copy size={14} /> Sao chép</>}
                  </button>
                </>
              )}
              <button type="button" className="btn btn-sm btn-primary" onClick={() => saveBytes(item.filename, item.data)}>
                <Download size={14} /> Tải tệp về máy
              </button>
            </div>
          </div>

          <div className="preview" style={{ marginTop: 0 }}>
            <div className="preview-head">
              <span className="mono muted">{showCipher ? 'HEX DUMP (256B ĐẦU)' : item.filename}</span>
              <span className="muted">{formatBytes(item.data.length)}</span>
            </div>
            {imgUrl && !showCipher ? (
              <div style={{ padding: 16 }}>
                <img src={imgUrl} alt={item.filename} />
              </div>
            ) : text !== null && !showCipher ? (
              <pre>
                {text.length <= 800
                  ? <ScrambleText text={text} duration={650} trigger={item.filename} />
                  : text}
              </pre>
            ) : (
              <pre style={{ color: 'var(--cyan)' }}>{fakeHex || '(Tệp rỗng)'}</pre>
            )}
          </div>
        </div>
      )}
    </Modal>
  )
}
