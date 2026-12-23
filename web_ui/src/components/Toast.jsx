import { createContext, useCallback, useContext, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { CheckCircle2, AlertTriangle, Info, X } from 'lucide-react'

const ToastCtx = createContext(() => {})
export const useToast = () => useContext(ToastCtx)

const ICONS = { success: CheckCircle2, error: AlertTriangle, info: Info }

export function ToastProvider({ children }) {
  const [items, setItems] = useState([])

  const remove = useCallback((id) => setItems((xs) => xs.filter((x) => x.id !== id)), [])

  const push = useCallback((type, title, msg, ms = 4200) => {
    const id = Math.random().toString(36).slice(2)
    setItems((xs) => [...xs.slice(-3), { id, type, title, msg, ms }])
    setTimeout(() => remove(id), ms)
  }, [remove])

  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts">
        <AnimatePresence initial={false}>
          {items.map((t) => {
            const Ico = ICONS[t.type] || Info
            return (
              <motion.div
                key={t.id}
                layout
                initial={{ opacity: 0, x: 60, scale: 0.92 }}
                animate={{ opacity: 1, x: 0, scale: 1 }}
                exit={{ opacity: 0, x: 60, scale: 0.92, transition: { duration: 0.2 } }}
                transition={{ type: 'spring', stiffness: 380, damping: 30 }}
                className={`toast glass ${t.type}`}
                style={{ position: 'relative', overflow: 'hidden' }}
              >
                <Ico size={18} className="t-ico" />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <b>{t.title}</b>
                  {t.msg && <span className="muted" style={{ fontSize: 13 }}>{t.msg}</span>}
                </div>
                <button className="btn btn-ghost btn-icon" style={{ width: 26, height: 26 }} onClick={() => remove(t.id)} aria-label="Đóng">
                  <X size={14} />
                </button>
                <motion.div className="t-bar" initial={{ width: '100%' }} animate={{ width: 0 }} transition={{ duration: t.ms / 1000, ease: 'linear' }} />
              </motion.div>
            )
          })}
        </AnimatePresence>
      </div>
    </ToastCtx.Provider>
  )
}
