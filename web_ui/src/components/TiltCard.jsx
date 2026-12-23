import { useRef } from 'react'
import { motion, useMotionValue, useSpring, useTransform } from 'framer-motion'

// Card kinh mo: nghieng 3D theo chuot + vet sang (spotlight) di theo con tro
export default function TiltCard({ className = '', children, tilt = 8, ...rest }) {
  const ref = useRef(null)
  const mx = useMotionValue(0.5)
  const my = useMotionValue(0.5)
  const rx = useSpring(useTransform(my, [0, 1], [tilt, -tilt]), { stiffness: 260, damping: 22 })
  const ry = useSpring(useTransform(mx, [0, 1], [-tilt, tilt]), { stiffness: 260, damping: 22 })

  const onMove = (e) => {
    const el = ref.current
    if (!el) return
    const r = el.getBoundingClientRect()
    const x = e.clientX - r.left, y = e.clientY - r.top
    el.style.setProperty('--mx', x + 'px')
    el.style.setProperty('--my', y + 'px')
    mx.set(x / r.width)
    my.set(y / r.height)
  }
  const onLeave = () => { mx.set(0.5); my.set(0.5) }

  return (
    <motion.div
      ref={ref}
      onPointerMove={onMove}
      onPointerLeave={onLeave}
      style={{ rotateX: rx, rotateY: ry, transformPerspective: 900 }}
      className={`glass spotlight ${className}`}
      {...rest}
    >
      {children}
    </motion.div>
  )
}
