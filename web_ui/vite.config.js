import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// Trinh duyet goi /api/*, Vite chuyen tiep sang notes_server (mac dinh 127.0.0.1:8080).
// Nho vay khong can sua server C++ de bat CORS.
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
    define: {
      __NOTES_SERVER__: JSON.stringify(target),
    },
    server: { port: 5173, proxy },
    preview: { port: 4173, proxy },
  }
})
