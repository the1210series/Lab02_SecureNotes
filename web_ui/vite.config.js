import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const target = env.NOTES_SERVER || 'http://127.0.0.1:8080'
  const proxy = {
    '/api': {
      target,
      changeOrigin: true,
      rewrite: (p) => p.replace(/^\/api/, ''),
      configure: (p) => {
        p.on('error', (_err, _req, res) => {
          if (res && !res.headersSent && typeof res.writeHead === 'function') {
            res.writeHead(503, { 'Content-Type': 'application/json' })
          }
          if (res && typeof res.end === 'function') {
            res.end(JSON.stringify({ offline: true }))
          }
        })
      },
    },
  }
  return {
    plugins: [react()],
    envPrefix: 'SECURENOTES_PUBLIC_',
    define: {
      __NOTES_SERVER__: JSON.stringify(target),
    },
    server: { port: 5173, proxy },
    preview: { port: 4173, proxy },
  }
})
