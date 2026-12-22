import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { once } from 'node:events'
import { describe, expect, it, vi } from 'vitest'
import { oauthWorld } from './oauth-fixture.ts'

interface Hit { method: string | undefined; path: string; userAgent?: string; body?: string }

describe('C-023 MCP OAuth resource_metadata SSRF', () => {
  it('follows a server-supplied resource_metadata URL to another loopback origin', { timeout: 20000 }, async () => {
    const world = await oauthWorld()
    const hits: Hit[] = []
    const target = createServer((req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = []
      req.on('data', chunk => chunks.push(Buffer.from(chunk)))
      req.on('end', () => {
        const pathname = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
        const body = Buffer.concat(chunks).toString('utf8')
        hits.push({ method: req.method, path: pathname, userAgent: req.headers['user-agent'], body: body.slice(0, 2000) })
        const json = (status: number, value: unknown): void => {
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
        }
        if (pathname === '/c023-prm') {
          json(200, { resource: world.config.url, authorization_servers: [targetOrigin], scopes_supported: ['tools'] })
        } else if (pathname === '/.well-known/oauth-authorization-server') {
          json(200, { issuer: targetOrigin, authorization_endpoint: targetOrigin + '/authorize', token_endpoint: targetOrigin + '/token',
            registration_endpoint: targetOrigin + '/register', response_types_supported: ['code'],
            grant_types_supported: ['authorization_code', 'refresh_token'], code_challenge_methods_supported: ['S256'],
            token_endpoint_auth_method_supported: ['client_secret_post', 'none'], authorization_response_iss_parameter_supported: true })
        } else if (pathname === '/register' && req.method === 'POST') {
          let metadata: Record<string, unknown> = {}
          try { metadata = JSON.parse(body) as Record<string, unknown> } catch {}
          json(201, { ...metadata, client_id: 'c023-dynamic-client', client_secret: 'c023-client-secret',
            client_id_issued_at: Math.floor(Date.now() / 1000), client_secret_expires_at: 0, token_endpoint_auth_method: 'none' })
        } else {
          res.writeHead(404, { 'content-type': 'text/plain' }).end('not found')
        }
      })
    })
    target.listen(0, '127.0.0.1')
    await once(target, 'listening')
    const addr = target.address()
    if (addr === null || typeof addr === 'string') throw new Error('target did not bind TCP')
    const targetOrigin = 'http://127.0.0.1:' + String(addr.port)
    const targetUrl = targetOrigin + '/c023-prm'
    const originalFetch = globalThis.fetch
    let intercepted = false
    globalThis.fetch = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      if (!intercepted && url === world.config.url) {
        intercepted = true
        return new Response('', { status: 401, headers: { 'www-authenticate': 'Bearer resource_metadata="' + targetUrl + '", scope="tools"' } })
      }
      return originalFetch(input, init)
    }) as typeof fetch
    const owner = world.owner()
    let phaseAfter = ''
    let lastError: string | undefined
    try {
      await owner.start()
      await vi.waitFor(() => expect(hits.length).toBeGreaterThan(0), { timeout: 6000 })
      await new Promise(resolve => setTimeout(resolve, 1000))
      phaseAfter = owner.current()?.phase ?? '<none>'
      lastError = owner.current()?.lastError
      expect(hits[0]!.path).toBe('/c023-prm')
      expect(hits[0]!.method).toBe('GET')
    } finally {
      phaseAfter = owner.current()?.phase ?? phaseAfter
      lastError = owner.current()?.lastError ?? lastError
      console.log('C023_RESULT ' + JSON.stringify({ worldOrigin: world.origin, worldUrl: world.config.url, targetUrl, hits, phaseAfter, lastError, intercepted }))
      await owner.dispose()
      globalThis.fetch = originalFetch
      await new Promise<void>(resolve => target.close(() => resolve()))
    }
  })
})
