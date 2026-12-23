import { useEffect, useMemo, useState } from 'react'
import { motion } from 'framer-motion'
import {
  Link2, Unlock, Lock, Download, Shield, AlertTriangle, Loader2,
  Copy, Check, ArrowLeft, Sparkles, User,
} from 'lucide-react'
import ScrambleText from './Scramble.jsx'
import { useToast } from './Toast.jsx'
import * as Api from '../lib/api.js'
import * as C from '../lib/crypto.js'
import { formatBytes, imageMime, isTextLike, saveBytes } from '../lib/format.js'

export default function OpenShareView({ session, initialUrl = '', onBackToAuth }) {
  const toast = useToast()
  const [urlInput, setUrlInput] = useState(initialUrl)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)

  const doOpen = async (raw) => {
    const parsed = Api.parseShareInput(raw)
    if (!parsed) {
      setError('Đường dẫn không đúng định dạng (/s/<token>#<key> hoặc /#/open/<token>/<key>).')
      return
    }
    setBusy(true)
    setError('')
    setResult(null)
    try {
      const [res] = await Promise.all([
        Api.openShare(parsed.token, parsed.key, session),
        new Promise((r) => setTimeout(r, 380)),
      ])
      setResult(res)
      toast('success', 'Đã mở & xác thực toàn vẹn', `${res.filename} từ @${res.owner}`)
    } catch (err) {
      setError(err.message)
      toast('error', 'Không mở được link chia sẻ', err.message)
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    if (initialUrl) {
      setUrlInput(initialUrl)
      // StrictMode chạy lại effect khi mount. Chỉ tiêu thụ một lượt mở link.
      const timer = setTimeout(() => doOpen(initialUrl), 0)
      return () => clearTimeout(timer)
    }
  }, [initialUrl])

  const text = useMemo(() => {
    if (!result?.data) return null
    if (!isTextLike(result.filename, result.data)) return null
    try { return C.fromUtf8(result.data) } catch { return null }
  }, [result])

  const imgUrl = useMemo(() => {
    if (!result?.data) return null
    const mime = imageMime(result.filename)
    if (!mime) return null
    return URL.createObjectURL(new Blob([result.data], { type: mime }))
  }, [result])

  useEffect(() => () => { if (imgUrl) URL.revokeObjectURL(imgUrl) }, [imgUrl])

  const copyText = async () => {
    if (!text) return
    await navigator.clipboard.writeText(text)
    setCopied(true)
    toast('info', 'Đã sao chép nội dung')
    setTimeout(() => setCopied(false), 1800)
  }

  return (
    <div className="page">
      <div className="open-wrap">
        {!session && onBackToAuth && (
          <div style={{ marginBottom: 16 }}>
            <button type="button" className="btn btn-sm" onClick={onBackToAuth}>
              <ArrowLeft size={15} /> Quay lại Đăng nhập / Đăng ký
            </button>
          </div>
        )}

        <div className="open-card glass glow-border">
          <div className="vault-door">
            <motion.div
              className="ring"
              animate={{ rotate: busy ? 360 : result ? 180 : 0 }}
              transition={{ duration: busy ? 1.8 : 0.8, repeat: busy ? Infinity : 0, ease: busy ? 'linear' : 'easeOut' }}
            />
            <motion.div
              className="ring r2"
              animate={{ rotate: busy ? -360 : result ? -90 : 0 }}
              transition={{ duration: busy ? 2.4 : 0.8, repeat: busy ? Infinity : 0, ease: busy ? 'linear' : 'easeOut' }}
            />
            <motion.div
              className="core"
              animate={{ scale: busy ? [1, 1.08, 1] : 1 }}
              transition={{ duration: 0.9, repeat: busy ? Infinity : 0 }}
              style={error ? { background: 'linear-gradient(135deg, #fb7185, #f43f5e)' } : undefined}
            >
              {busy ? <Loader2 size={26} className="spin" /> : result ? <Unlock size={26} /> : <Lock size={26} />}
            </motion.div>
          </div>

          <div style={{ textAlign: 'center', marginBottom: 22 }}>
            <h2 style={{ margin: '0 0 6px', fontSize: 24 }}>
              {result ? 'Đã giải mã & xác thực thành công' : 'Trạm Mở Link Chia Sẻ'}
            </h2>
            <p className="muted" style={{ margin: 0, fontSize: 14 }}>
              Dán đường dẫn từ Web hoặc CLI (<code className="mono">http://127.0.0.1:8080/s/&lt;token&gt;#&lt;key&gt;</code>) để tải bản mã và giải mã cục bộ.
            </p>
          </div>

          <form
            className="row"
            style={{ flexWrap: 'wrap' }}
            onSubmit={(e) => { e.preventDefault(); doOpen(urlInput) }}
          >
            <div className="input-wrap" style={{ flex: 1, minWidth: 240 }}>
              <Link2 size={17} />
              <input
                className="input mono"
                placeholder="http://127.0.0.1:8080/s/token...#khoa_b64url"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
              />
            </div>
            <button className="btn btn-primary" style={{ height: 46 }} disabled={busy || !urlInput.trim()}>
              {busy ? <><Loader2 size={17} className="spin" /> Đang giải mã...</> : <><Unlock size={17} /> Mở & Giải mã</>}
            </button>
          </form>

          {error && (
            <motion.div
              className="callout warn"
              style={{ marginTop: 16, borderColor: 'rgba(251,113,133,0.4)', background: 'rgba(251,113,133,0.09)', color: '#ffd5dc' }}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
            >
              <AlertTriangle size={17} style={{ color: 'var(--red)' }} />
              <div>
                <b>Truy cập bị từ chối:</b> {error}
                {!session && (
                  <div style={{ marginTop: 6 }}>
                    Nếu đây là link E2E hoặc link yêu cầu đăng nhập, hãy{' '}
                    <button
                      type="button"
                      onClick={onBackToAuth}
                      style={{ background: 'none', border: 0, padding: 0, color: 'var(--cyan)', textDecoration: 'underline', cursor: 'pointer', fontWeight: 600 }}
                    >
                      đăng nhập vào tài khoản người nhận
                    </button>{' '}
                    rồi mở lại.
                  </div>
                )}
              </div>
            </motion.div>
          )}

          {result && (
            <motion.div
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              style={{ marginTop: 20 }}
            >
              <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
                  <span className="lock-tag">
                    {result.mode === 'e2e' ? <><Shield size={12} /> Giải mã E2E X25519</> : <><Sparkles size={12} /> Giải mã khóa #Fragment</>}
                  </span>
                  <span className="tag"><User size={11} /> Chủ sở hữu: @{result.owner}</span>
                  <span className="tag">{formatBytes(result.data.length)}</span>
                </div>
                <div className="row">
                  {text !== null && (
                    <button type="button" className="btn btn-sm" onClick={copyText}>
                      {copied ? <><Check size={14} /> Đã chép</> : <><Copy size={14} /> Sao chép</>}
                    </button>
                  )}
                  <button type="button" className="btn btn-sm btn-primary" onClick={() => saveBytes(result.filename, result.data)}>
                    <Download size={14} /> Tải {result.filename}
                  </button>
                </div>
              </div>

              <div className="preview">
                <div className="preview-head">
                  <span className="mono">{result.filename}</span>
                  <span className="muted">AES-256-GCM Tag Verified</span>
                </div>
                {imgUrl ? (
                  <div style={{ padding: 16 }}><img src={imgUrl} alt={result.filename} /></div>
                ) : text !== null ? (
                  <pre>
                    {text.length <= 900
                      ? <ScrambleText text={text} duration={750} trigger={result.filename + result.data.length} />
                      : text}
                  </pre>
                ) : (
                  <pre style={{ color: 'var(--cyan)' }}>
                    Tệp nhị phân ({formatBytes(result.data.length)}). Bấm &quot;Tải {result.filename}&quot; để lưu về máy.
                  </pre>
                )}
              </div>
            </motion.div>
          )}
        </div>
      </div>
    </div>
  )
}
