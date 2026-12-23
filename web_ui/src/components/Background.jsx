import { useEffect, useRef } from 'react'

// Mang hat chuyen dong, noi day khi gan nhau va bi chuot hut nhe
export default function Background() {
  const ref = useRef(null)

  useEffect(() => {
    const canvas = ref.current
    const ctx = canvas.getContext('2d')
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    let w = 0, h = 0, dpr = 1, raf = 0
    const mouse = { x: -9999, y: -9999 }
    let pts = []

    const resize = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 2)
      w = window.innerWidth
      h = window.innerHeight
      canvas.width = w * dpr
      canvas.height = h * dpr
      canvas.style.width = w + 'px'
      canvas.style.height = h + 'px'
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      const n = Math.round(Math.min(110, (w * h) / 14000))
      pts = Array.from({ length: n }, () => ({
        x: Math.random() * w,
        y: Math.random() * h,
        vx: (Math.random() - 0.5) * 0.25,
        vy: (Math.random() - 0.5) * 0.25,
        r: Math.random() * 1.6 + 0.4,
        hue: Math.random() < 0.6 ? 262 : 188,
      }))
    }

    const onMove = (e) => { mouse.x = e.clientX; mouse.y = e.clientY }
    const onLeave = () => { mouse.x = -9999; mouse.y = -9999 }

    const tick = () => {
      ctx.clearRect(0, 0, w, h)
      const LINK = 130
      for (const p of pts) {
        const dx = mouse.x - p.x, dy = mouse.y - p.y
        const d2 = dx * dx + dy * dy
        if (d2 < 180 * 180) {
          const f = (1 - Math.sqrt(d2) / 180) * 0.012
          p.vx += dx * f * 0.05
          p.vy += dy * f * 0.05
        }
        p.vx *= 0.985; p.vy *= 0.985
        p.vx += (Math.random() - 0.5) * 0.01
        p.vy += (Math.random() - 0.5) * 0.01
        p.x += p.vx; p.y += p.vy
        if (p.x < -20) p.x = w + 20; if (p.x > w + 20) p.x = -20
        if (p.y < -20) p.y = h + 20; if (p.y > h + 20) p.y = -20
      }
      for (let i = 0; i < pts.length; i++) {
        const a = pts[i]
        for (let j = i + 1; j < pts.length; j++) {
          const b = pts[j]
          const dx = a.x - b.x, dy = a.y - b.y
          const d = Math.hypot(dx, dy)
          if (d < LINK) {
            ctx.strokeStyle = `hsla(${(a.hue + b.hue) / 2}, 90%, 72%, ${(1 - d / LINK) * 0.16})`
            ctx.lineWidth = 0.7
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke()
          }
        }
      }
      for (const p of pts) {
        ctx.fillStyle = `hsla(${p.hue}, 95%, 75%, 0.75)`
        ctx.shadowColor = `hsla(${p.hue}, 95%, 65%, 0.9)`
        ctx.shadowBlur = 8
        ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill()
      }
      ctx.shadowBlur = 0
      raf = requestAnimationFrame(tick)
    }

    resize()
    window.addEventListener('resize', resize)
    window.addEventListener('pointermove', onMove)
    document.addEventListener('pointerleave', onLeave)
    if (reduce) tick(), cancelAnimationFrame(raf)
    else raf = requestAnimationFrame(tick)
    return () => {
      cancelAnimationFrame(raf)
      window.removeEventListener('resize', resize)
      window.removeEventListener('pointermove', onMove)
      document.removeEventListener('pointerleave', onLeave)
    }
  }, [])

  return (
    <>
      <div className="aurora"><span /><span /><span /></div>
      <div className="grid-overlay" />
      <canvas ref={ref} className="bg-canvas" />
      <div className="noise" />
    </>
  )
}
