// Runs the Vite dev server and the Bun API server together; Ctrl+C stops both.
const procs = ['dev:web', 'dev:server'].map((script) =>
  Bun.spawn(['bun', 'run', script], { stdout: 'inherit', stderr: 'inherit' }),
)

const stop = () => procs.forEach((p) => p.kill())
process.on('SIGINT', stop)
process.on('SIGTERM', stop)

await Promise.race(procs.map((p) => p.exited))
stop()
