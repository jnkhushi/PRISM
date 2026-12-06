import { useEffect, useState } from 'react'

type Health =
  | { state: 'loading' }
  | { state: 'ok'; version: string }
  | { state: 'error'; message: string }

// Phase 0 page: confirms the browser → Vite dev server → FastAPI chain works.
// Real screens (login, repositories, audits) start in Phase 1.
function App() {
  const [health, setHealth] = useState<Health>({ state: 'loading' })

  useEffect(() => {
    const controller = new AbortController()
    fetch('/api/health', { signal: controller.signal })
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`)
        const body: { status: string; version: string } = await res.json()
        setHealth({ state: 'ok', version: body.version })
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return
        setHealth({ state: 'error', message: err instanceof Error ? err.message : String(err) })
      })
    return () => controller.abort()
  }, [])

  return (
    <main>
      <h1>PRISM</h1>
      <p>Pull Request Intelligence, Security and Verification Multi-Agent System</p>
      <section aria-live="polite" className={`status status-${health.state}`}>
        {health.state === 'loading' && 'Checking API…'}
        {health.state === 'ok' && `API reachable (version ${health.version})`}
        {health.state === 'error' && `API not reachable: ${health.message}`}
      </section>
    </main>
  )
}

export default App
