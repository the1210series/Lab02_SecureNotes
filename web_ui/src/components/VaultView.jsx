import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import {
  Upload, Plus, Search, RefreshCw, Eye, Download, Share2, Trash2,
  FileText, FileCode, Image, Archive, Film, Music, File, Lock,
  ShieldCheck, KeyRound, Loader2, Sparkles,
} from 'lucide-react'
import TiltCard from './TiltCard.jsx'
import ScrambleText, { CipherStream } from './Scramble.jsx'
import ShareModal from './ShareModal.jsx'
import { ComposeModal, PreviewModal } from './NoteModals.jsx'
import { useToast } from './Toast.jsx'
import * as Api from '../lib/api.js'
import * as C from '../lib/crypto.js'
import { fileKind, formatTime, saveBytes } from '../lib/format.js'

const KIND_STYLE = {
  text: { Icon: FileText, color: '#a78bfa', bg: 'rgba(167,139,250,0.12)' },
  code: { Icon: FileCode, color: '#22d3ee', bg: 'rgba(34,211,238,0.12)' },
  image: { Icon: Image, color: '#f472b6', bg: 'rgba(244,114,182,0.12)' },
  archive: { Icon: Archive, color: '#fbbf24', bg: 'rgba(251,191,36,0.12)' },
  video: { Icon: Film, color: '#fb7185', bg: 'rgba(251,113,133,0.12)' },
  audio: { Icon: Music, color: '#34d399', bg: 'rgba(52,211,153,0.12)' },
  pdf: { Icon: FileText, color: '#fb7185', bg: 'rgba(251,113,133,0.12)' },
  file: { Icon: File, color: '#9a97b8', bg: 'rgba(154,151,184,0.12)' },
}

export default function VaultView({ session, onGoOpenLink, onGoKeys }) {
  const toast = useToast()
  const fileInputRef = useRef(null)
  const [notes, setNotes] = useState([])
  const [loading, setLoading] = useState(true)
  const [query, setQuery] = useState('')
  const [drag, setDrag] = useState(false)
  const [uploading, setUploading] = useState(null) // { name, seed }
  const [busyId, setBusyId] = useState(null)
  const [composeOpen, setComposeOpen] = useState(false)
  const [previewItem, setPreviewItem] = useState(null)
  const [shareNote, setShareNote] = useState(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setNotes(await Api.listNotes(session))
    } catch (err) {
      toast('error', 'Không tải được danh sách ghi chú', err.message)
    } finally {
      setLoading(false)
    }
  }, [session, toast])

  useEffect(() => { load() }, [load])

  const handleFiles = async (fileList) => {
    const files = Array.from(fileList || [])
    if (!files.length) return
    for (const f of files) {
      setUploading({ name: f.name, seed: C.toHex(C.randomBytes(32)) })
      try {
        // Cho hieu ung cipher stream hien ro ~320ms cho muot mat
        const [res] = await Promise.all([
          Api.uploadFile(session, f),
          new Promise((r) => setTimeout(r, 340)),
        ])
        setUploading({ name: f.name, seed: C.toHex(res.cipherPreview) })
        toast('success', 'Đã mã hóa & tải lên', `#${res.id} · ${res.filename}`)
      } catch (err) {
        toast('error', `Tải lên thất bại (${f.name})`, err.message)
      }
    }
    setUploading(null)
    setComposeOpen(false)
    load()
  }

  const onPreview = async (n) => {
    setBusyId(n.id)
    try {
      const res = await Api.downloadNote(session, n.id)
      setPreviewItem(res)
    } catch (err) {
      toast('error', 'Giải mã thất bại', err.message)
    } finally {
      setBusyId(null)
    }
  }

  const onDownload = async (n) => {
    setBusyId(n.id)
    try {
      const res = await Api.downloadNote(session, n.id)
      saveBytes(res.filename, res.data)
      toast('success', 'Đã giải mã & tải về', res.filename)
    } catch (err) {
      toast('error', 'Tải về thất bại', err.message)
    } finally {
      setBusyId(null)
    }
  }

  const onDelete = async (n) => {
    setBusyId(n.id)
    try {
      await Api.removeNote(session, n.id)
      setNotes((xs) => xs.filter((x) => x.id !== n.id))
      toast('info', 'Đã xóa ghi chú', `#${n.id} · ${n.filename} cùng mọi link chia sẻ liên quan.`)
    } catch (err) {
      toast('error', 'Xóa thất bại', err.message)
    } finally {
      setBusyId(null)
    }
  }

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return notes
    return notes.filter((n) => n.filename.toLowerCase().includes(q) || String(n.id) === q)
  }, [notes, query])

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Két Ghi Chú <span className="grad-text">@{session.username}</span></h1>
          <p>
            {session.googleProfile
              ? <>Đăng nhập qua Gmail <b>{session.googleProfile.email}</b> (định danh E2E: <code className="mono">@{session.username}</code>) — server chỉ thấy bản mã.</>
              : 'Mọi ghi chú dưới đây đang được khóa bằng Master Key trong RAM — server chỉ thấy bản mã.'}
          </p>
        </div>
        <div className="row" style={{ flexWrap: 'wrap' }}>
          <button type="button" className="btn" onClick={() => fileInputRef.current?.click()}>
            <Upload size={16} /> Tải tệp lên
          </button>
          <button type="button" className="btn btn-primary" onClick={() => setComposeOpen(true)}>
            <Plus size={17} /> Soạn ghi chú mật
          </button>
        </div>
      </div>

      <div className="stats">
        <TiltCard className="stat" tilt={5}>
          <div className="ico" style={{ background: 'rgba(167,139,250,0.14)', color: 'var(--violet)' }}>
            <Lock size={20} />
          </div>
          <div>
            <b>{notes.length}</b>
            <span>Ghi chú đang mã hóa trong két</span>
          </div>
        </TiltCard>
        <TiltCard className="stat" tilt={5}>
          <div className="ico" style={{ background: 'rgba(34,211,238,0.14)', color: 'var(--cyan)' }}>
            <ShieldCheck size={20} />
          </div>
          <div>
            <b className="mono" style={{ fontSize: 19 }}>AES-256-GCM</b>
            <span>Khóa riêng 256-bit mỗi tệp + Tag 128-bit</span>
          </div>
        </TiltCard>
        <TiltCard
          className="stat"
          tilt={5}
          style={{ cursor: 'pointer' }}
          onClick={onGoKeys}
        >
          <div
            className="ico"
            style={{
              background: session.x25519Priv ? 'rgba(52,211,153,0.14)' : 'rgba(251,191,36,0.14)',
              color: session.x25519Priv ? 'var(--green)' : 'var(--amber)',
            }}
          >
            <KeyRound size={20} />
          </div>
          <div>
            <b style={{ fontSize: 18 }}>{session.x25519Priv ? 'X25519 Sẵn sàng' : 'Chưa nạp .key'}</b>
            <span>{session.x25519Priv ? 'Nhận & mở được chia sẻ E2E' : 'Bấm để nhập tệp .key từ CLI'}</span>
          </div>
        </TiltCard>
      </div>

      <motion.div
        className={`dropzone ${drag ? 'drag' : ''}`}
        onDragOver={(e) => { e.preventDefault(); setDrag(true) }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => { e.preventDefault(); setDrag(false); handleFiles(e.dataTransfer.files) }}
        onClick={() => !uploading && fileInputRef.current?.click()}
        whileHover={{ y: -2 }}
      >
        <motion.div
          className="scanline"
          animate={{ top: ['-40%', '110%'] }}
          transition={{ duration: 4.2, repeat: Infinity, ease: 'linear' }}
        />
        <input
          ref={fileInputRef}
          type="file"
          multiple
          hidden
          onChange={(e) => { handleFiles(e.target.files); e.target.value = '' }}
        />
        <div className="orb">
          {uploading ? <Loader2 size={28} className="spin" /> : <Upload size={28} strokeWidth={2.2} />}
        </div>
        <h3>
          {uploading
            ? <>Đang mã hóa <span className="mono grad-text">{uploading.name}</span> bằng khóa ngẫu nhiên 256-bit...</>
            : 'Kéo & thả tệp bất kỳ vào đây để mã hóa ngay trên trình duyệt'}
        </h3>
        <p>Hỗ trợ văn bản, Markdown, hình ảnh, PDF, mã nguồn, tệp nén (tối đa 64 MB) — hoặc bấm để chọn tệp.</p>

        <AnimatePresence>
          {uploading && (
            <motion.div
              className="encrypting glass"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: 8 }}
              onClick={(e) => e.stopPropagation()}
            >
              <div className="row" style={{ justifyContent: 'space-between', marginBottom: 6, fontSize: 12.5 }}>
                <span className="row" style={{ gap: 6, color: 'var(--violet)' }}>
                  <Sparkles size={14} /> Luồng bản mã AES-256-GCM (Nonce 12B | Ciphertext | Tag 16B)
                </span>
                <span className="mono muted">K_note → bọc bởi Master Key</span>
              </div>
              <CipherStream seed={uploading.seed} active />
            </motion.div>
          )}
        </AnimatePresence>
      </motion.div>

      <div className="toolbar">
        <div className="input-wrap">
          <Search size={16} />
          <input
            className="input"
            style={{ height: 40 }}
            placeholder="Tìm theo tên tệp hoặc ID ghi chú..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <button type="button" className="btn btn-sm" style={{ height: 40 }} onClick={load} disabled={loading}>
          <RefreshCw size={15} className={loading ? 'spin' : ''} /> Làm mới
        </button>
      </div>

      {loading ? (
        <div className="notes-grid">
          {[1, 2, 3, 4].map((i) => <div key={i} className="skeleton" />)}
        </div>
      ) : filtered.length === 0 ? (
        <div className="empty glass">
          <div className="big"><Lock size={34} /></div>
          <h3 style={{ margin: '0 0 6px', color: 'var(--text)' }}>
            {notes.length === 0 ? 'Két của bạn đang trống' : 'Không tìm thấy ghi chú phù hợp'}
          </h3>
          <p style={{ margin: '0 auto 18px', maxWidth: 420 }}>
            {notes.length === 0
              ? 'Hãy thả một tệp vào khung phía trên hoặc soạn nhanh một ghi chú mật để trải nghiệm luồng mã hóa AES-256-GCM.'
              : 'Thử từ khóa khác hoặc xóa bộ lọc tìm kiếm.'}
          </p>
          {notes.length === 0 && (
            <button type="button" className="btn btn-primary" onClick={() => setComposeOpen(true)}>
              <Plus size={16} /> Soạn ghi chú đầu tiên
            </button>
          )}
        </div>
      ) : (
        <motion.div layout className="notes-grid">
          <AnimatePresence>
            {filtered.map((n, idx) => {
              const kind = KIND_STYLE[fileKind(n.filename)] || KIND_STYLE.file
              const Ico = kind.Icon
              const isBusy = busyId === n.id
              return (
                <TiltCard
                  key={n.id}
                  layout
                  initial={{ opacity: 0, y: 18, scale: 0.96 }}
                  animate={{ opacity: 1, y: 0, scale: 1 }}
                  exit={{ opacity: 0, scale: 0.92 }}
                  transition={{ duration: 0.28, delay: Math.min(idx * 0.04, 0.24) }}
                  className="note-card"
                  tilt={7}
                >
                  <div className="head">
                    <div className="file-ico" style={{ background: kind.bg, color: kind.color }}>
                      <Ico size={22} />
                    </div>
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div className="name">
                        <ScrambleText text={n.filename} duration={520} />
                      </div>
                      <div className="meta">
                        <span className="mono">#{n.id}</span>
                        <span>·</span>
                        <span>{formatTime(n.created_at)}</span>
                      </div>
                    </div>
                  </div>

                  <div className="row" style={{ justifyContent: 'space-between' }}>
                    <span className="lock-tag"><Lock size={11} /> AES-256-GCM</span>
                    <span className="mono dim" style={{ fontSize: 11.5 }}>AAD: {Api.noteAad(session.username, n.filename).slice(0, 18)}</span>
                  </div>

                  <div className="actions">
                    <button
                      type="button"
                      className="btn btn-sm"
                      style={{ flex: 1 }}
                      disabled={isBusy}
                      onClick={() => onPreview(n)}
                      title="Giải mã và xem ngay trên trình duyệt"
                    >
                      {isBusy ? <Loader2 size={14} className="spin" /> : <Eye size={14} />} Xem
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={isBusy}
                      onClick={() => setShareNote(n)}
                      title="Tạo link chia sẻ tạm thời / QR / E2E"
                    >
                      <Share2 size={14} /> Chia sẻ
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-icon"
                      style={{ width: 34, height: 34 }}
                      disabled={isBusy}
                      onClick={() => onDownload(n)}
                      title="Giải mã & tải tệp về máy"
                    >
                      <Download size={14} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-icon btn-danger"
                      style={{ width: 34, height: 34 }}
                      disabled={isBusy}
                      onClick={() => onDelete(n)}
                      title="Xóa ghi chú"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                </TiltCard>
              )
            })}
          </AnimatePresence>
        </motion.div>
      )}

      <ComposeModal
        open={composeOpen}
        onClose={() => setComposeOpen(false)}
        onSubmit={(file) => handleFiles([file])}
        busy={Boolean(uploading)}
      />

      <PreviewModal
        open={Boolean(previewItem)}
        onClose={() => setPreviewItem(null)}
        item={previewItem}
      />

      <ShareModal
        open={Boolean(shareNote)}
        onClose={() => setShareNote(null)}
        note={shareNote}
        session={session}
        onTryOpen={(url) => { setShareNote(null); onGoOpenLink(url) }}
      />
    </div>
  )
}
