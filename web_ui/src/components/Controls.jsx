import { motion } from 'framer-motion'

// Nhom nut chuyen tab co "vien sang" truot qua lai (layoutId)
export function Segmented({ id, value, onChange, options }) {
  return (
    <div className="seg" role="tablist">
      {options.map((o) => (
        <button key={o.value} type="button" role="tab" aria-selected={value === o.value}
          className={value === o.value ? 'active' : ''} onClick={() => onChange(o.value)}>
          {value === o.value && (
            <motion.span layoutId={`seg-${id}`} className="seg-pill" transition={{ type: 'spring', stiffness: 420, damping: 34 }} />
          )}
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>{o.icon}{o.label}</span>
        </button>
      ))}
    </div>
  )
}

export function Switch({ checked, onChange, label, hint }) {
  return (
    <label className={`switch ${checked ? 'on' : ''}`} onClick={(e) => { e.preventDefault(); onChange(!checked) }}>
      <span className="track">
        <motion.span className="thumb" animate={{ x: checked ? 18 : 0 }} transition={{ type: 'spring', stiffness: 500, damping: 32 }} />
      </span>
      <span>
        <span style={{ fontWeight: 550 }}>{label}</span>
        {hint && <span className="hint" style={{ display: 'block' }}>{hint}</span>}
      </span>
    </label>
  )
}

export function Chips({ value, onChange, options }) {
  return (
    <div className="chips">
      {options.map((o) => (
        <motion.button whileTap={{ scale: 0.94 }} type="button" key={o.value}
          className={`chip ${value === o.value ? 'active' : ''}`} onClick={() => onChange(o.value)}>
          {o.label}
        </motion.button>
      ))}
    </div>
  )
}
