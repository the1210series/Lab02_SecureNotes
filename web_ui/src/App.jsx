import { useCallback, useEffect, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { Lock, FolderLock, Link2, KeyRound, LogOut, Server, HardDrive } from 'lucide-react'
import Background from './components/Background.jsx'
import { ToastProvider, useToast } from './components/Toast.jsx'
import AuthView from './components/AuthView.jsx'
import VaultView from './components/VaultView.jsx'
import OpenShareView from './components/OpenShareView.jsx'
import KeysView from './components/KeysView.jsx'
import * as Api from './lib/api.js'
import * as C from './lib/crypto.js'

function parseHashShare() {
  const h = window.location.hash || ''
  if (/^#\/open\/[A-Za-z0-9_-]{16,128}/.test(h)) return window.location.href
  return ''
}

function Shell() {
  const toast = useToast()
  const [session, setSession] = useState(null)
  const [view, setView] = useState(() => (parseHashShare() ? 'open' : 'vault'))
  const [guestOpen, setGuestOpen] = useState(() => Boolean(parseHashShare()))
  const [shareUrl, setShareUrl] = useState(() => parseHashShare())
  const [backendMode, setBackendModeState] = useState(() => Api.getBackendMode())
  const [checkingServer, setCheckingServer] = useState(true)
  const [serverReady, setServerReady] = useState(false)

  useEffect(() => {
    let alive = true
    const link = Api.parseShareInput(parseHashShare())
    Api.probeServer(Boolean(link?.key)).then((online) => {
      if (!alive) return
      setServerReady(online)
      setCheckingServer(false)
    })
    return () => { alive = false }
  }, [])

  useEffect(() => {
    const onHash = () => {
      const u = parseHashShare()
      if (u) {
        setShareUrl(u)
        setGuestOpen(true)
        setView('open')
      }
    }
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  const wipeSession = useCallback((s) => {
    if (!s) return
    C.wipe(s.masterKey)
    if (s.x25519Priv) C.wipe(s.x25519Priv)
  }, [])

  const logout = () => {
    wipeSession(session)
    setSession(null)
    setGuestOpen(false)
    if (window.location.hash.startsWith('#/open/')) history.replaceState(null, '', window.location.pathname)
    toast('info', 'Đã khóa két & xóa khóa khỏi RAM')
  }

  const changeBackendMode = async (next) => {
    Api.setBackendMode(next)
    setBackendModeState(next)
    if (next === 'fastapi') {
      const online = await Api.probeServer()
      setServerReady(online)
    }
    if (session) {
      wipeSession(session)
      setSession(null)
    }
    toast(
      'info',
      next === 'fastapi' ? 'Đã chuyển sang FastAPI' : 'Đã chuyển sang Sandbox trình duyệt',
      next === 'fastapi' ? `Kết nối qua proxy tới ${Api.SERVER_URL}` : 'Mô phỏng API Zero-Knowledge ngay trên trình duyệt.',
    )
  }

  const openLinkView = (url = '') => {
    setShareUrl(url)
    setView('open')
  }

  if (checkingServer) return <div role="status">Đang kiểm tra kết nối…</div>

  if (!session && !guestOpen) {
    return (
      <AuthView
        onAuth={(s) => {
          setSession(s)
          setView(shareUrl ? 'open' : 'vault')
        }}
        onOpenGuestLink={() => {
          setShareUrl('')
          setGuestOpen(true)
          setView('open')
        }}
        backendMode={backendMode}
        onChangeBackendMode={changeBackendMode}
        serverReady={serverReady}
      />
    )
  }

  if (!session && guestOpen) {
    return (
      <OpenShareView
        session={null}
        initialUrl={shareUrl}
        onBackToAuth={() => {
          setGuestOpen(false)
          if (window.location.hash.startsWith('#/open/')) history.replaceState(null, '', window.location.pathname)
        }}
      />
    )
  }

  const navItems = [
    { id: 'vault', label: 'Két ghi chú', Icon: FolderLock },
    { id: 'open', label: 'Mở link chia sẻ', Icon: Link2 },
    { id: 'keys', label: 'Kho khóa X25519', Icon: KeyRound },
  ]

  return (
    <>
      <header className="topbar glass">
        <div className="logo" style={{ cursor: 'pointer' }} onClick={() => setView('vault')}>
          <span className="logo-mark" style={{ width: 34, height: 34, borderRadius: 10 }}>
            <Lock size={17} strokeWidth={2.4} />
          </span>
          <span>SecureNotes</span>
        </div>

        <nav className="nav">
          {navItems.map(({ id, label, Icon }) => (
            <button
              key={id}
              type="button"
              className={view === id ? 'active' : ''}
              onClick={() => {
                if (id !== 'open') setShareUrl('')
                setView(id)
              }}
            >
              {view === id && (
                <motion.span
                  layoutId="nav-pill"
                  className="nav-pill"
                  transition={{ type: 'spring', stiffness: 420, damping: 32 }}
                />
              )}
              <Icon size={16} />
              <span className="lbl">{label}</span>
            </button>
          ))}
        </nav>

        <div className="row" style={{ gap: 8 }}>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => changeBackendMode(backendMode === 'fastapi' ? 'sandbox' : 'fastapi')}
            title="Chuyển chế độ kết nối Backend"
          >
            {backendMode === 'fastapi' ? <><Server size={14} /> FastAPI</> : <><HardDrive size={14} /> Sandbox</>}
          </button>
          <div className="user-chip" title={`@${session.username}`}>
            <span className="avatar">{session.username.slice(0, 2)}</span>
            <span className="uname mono">@{session.username}</span>
            <button
              type="button"
              className="btn btn-ghost btn-icon"
              style={{ width: 32, height: 32 }}
              onClick={logout}
              title="Khóa két & xóa Master Key khỏi RAM"
            >
              <LogOut size={16} />
            </button>
          </div>
        </div>
      </header>

      <AnimatePresence mode="wait">
        <motion.main
          key={view}
          initial={{ opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -10 }}
          transition={{ duration: 0.24, ease: 'easeOut' }}
        >
          {view === 'vault' && (
            <VaultView
              session={session}
              onGoOpenLink={openLinkView}
              onGoKeys={() => setView('keys')}
            />
          )}
          {view === 'open' && (
            <OpenShareView
              session={session}
              initialUrl={shareUrl}
            />
          )}
          {view === 'keys' && (
            <KeysView
              session={session}
              onUpdatePriv={(priv) => setSession((s) => ({ ...s, x25519Priv: priv }))}
            />
          )}
        </motion.main>
      </AnimatePresence>

      <footer className="footer-note">
        Lab02 · SecureNotes Zero-Knowledge Vault · AES-256-GCM + PBKDF2-SHA256 (600K) + HKDF + X25519
      </footer>
    </>
  )
}

export default function App() {
  return (
    <ToastProvider>
      <Background />
      <div className="app">
        <Shell />
      </div>
    </ToastProvider>
  )
}
