import { performance } from 'node:perf_hooks'
import { e2eSeal, x25519Keygen, randomBytes } from './src/lib/crypto.js'

const { pub } = x25519Keygen()
const key = randomBytes(32)

async function measure(input) {
  const start = performance.now()
  const { ephPub, wrapped } = await e2eSeal(input, pub, 'alice->bob|note:1')
  return { ms: performance.now() - start, bytes: ephPub.length + wrapped.length }
}

function median(samples) {
  return samples.map(s => s.ms).sort((a, b) => a - b)[Math.floor(samples.length / 2)]
}

for (const mib of [1, 5, 10]) {
  const file = new Uint8Array(mib * 1024 * 1024)
  const full = []
  const wrapped = []
  await measure(file)
  await measure(key)
  // Đổi thứ tự mỗi lượt để giảm ảnh hưởng của việc chạy trước hoặc sau.
  for (let i = 0; i < 31; i++) {
    if (i % 2 === 0) full.push(await measure(file))
    wrapped.push(await measure(key))
    if (i % 2 === 1) full.push(await measure(file))
  }
  console.log({
    mib, fullBytes: full[0].bytes, keyBytes: wrapped[0].bytes,
    fullMs: median(full), keyMs: median(wrapped),
    lessTimePct: 100 * (1 - median(wrapped) / median(full)),
    lessDataPct: 100 * (1 - wrapped[0].bytes / full[0].bytes),
  })
}
