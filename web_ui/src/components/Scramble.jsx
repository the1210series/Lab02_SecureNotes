import { useEffect, useRef, useState } from 'react'

const GLYPHS = 'ABCDEF0123456789#$%&*+=<>/\\|{}[]アカサタナハマヤラワ'

// Chu bi "xao tron" roi lo dan ra tung ky tu - hieu ung ma hoa / giai ma
export function useScramble(text, { duration = 900, trigger = 0, loop = false } = {}) {
  const [out, setOut] = useState(text)
  const raf = useRef(0)

  useEffect(() => {
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    if (reduce) { setOut(text); return }
    let start = 0
    const run = (t) => {
      if (!start) start = t
      const p = Math.min(1, (t - start) / duration)
      const reveal = Math.floor(p * text.length)
      let s = ''
      for (let i = 0; i < text.length; i++) {
        const ch = text[i]
        if (ch === ' ' || i < reveal) s += ch
        else s += GLYPHS[(Math.random() * GLYPHS.length) | 0]
      }
      setOut(s)
      if (p < 1) raf.current = requestAnimationFrame(run)
      else if (loop) { start = 0; raf.current = requestAnimationFrame(run) }
    }
    raf.current = requestAnimationFrame(run)
    return () => cancelAnimationFrame(raf.current)
  }, [text, duration, trigger, loop])

  return out
}

export default function ScrambleText({ text, duration, className, as: Tag = 'span', trigger }) {
  const s = useScramble(text, { duration, trigger })
  return <Tag className={className}>{s}</Tag>
}

// Dong "ban ma" chay lien tuc (hex ngau nhien) khi dang ma hoa
export function CipherStream({ seed = '', active = true, length = 220 }) {
  const [s, setS] = useState('')
  useEffect(() => {
    if (!active) return
    const id = setInterval(() => {
      let r = seed
      while (r.length < length) r += ((Math.random() * 16) | 0).toString(16)
      setS(r.slice(0, length))
      seed = seed.slice(2)
    }, 60)
    return () => clearInterval(id)
  }, [active, length])
  return <div className="cipher-stream">{s}</div>
}
