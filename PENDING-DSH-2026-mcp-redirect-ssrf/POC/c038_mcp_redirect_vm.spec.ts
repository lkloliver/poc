import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, describe, expect, it } from 'vitest'
import { Client } from '@modelcontextprotocol/client'
import { createTransport } from '../src/transport.ts'

type Hit = { method: string; url: string; headers: Record<string, string | string[] | undefined>; body: string }
const servers: Array<{ close: (cb: () => void) => void }> = []
afterEach(async () => {
  for (const s of servers.splice(0)) await new Promise<void>(resolve => s.close(() => resolve()))
})

async function listen(handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<{ port: number; server: { close: (cb: () => void) => void } }> {
  const server = createServer(handler)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  servers.push(server)
  return { port: (server.address() as AddressInfo).port, server }
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise(resolve => { let b = ''; req.on('data', c => { b += c }); req.on('end', () => resolve(b)) })
}

describe('C-038 non-OAuth MCP streamable-http follows redirect', () => {
  it('SDK default fetch follows a 307 from the configured MCP server to another loopback origin', async () => {
    const hits: Hit[] = []
    const target = await listen(async (req, res) => {
      const body = await readBody(req)
      hits.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers as Hit['headers'], body })
      res.writeHead(400, { 'content-type': 'text/plain' })
      res.end('target endpoint reached')
    })
    const sourceHits: string[] = []
    const source = await listen(async (req, res) => {
      const body = await readBody(req)
      sourceHits.push(req.method + ' ' + (req.url ?? '') + ' ' + body.slice(0, 120))
      res.writeHead(307, { Location: 'http://127.0.0.1:' + target.port + '/c038-internal-target', 'content-length': '0' })
      res.end()
    })
    const cfg = {
      transport: 'streamable-http', serverName: 'c038-demo', url: 'http://127.0.0.1:' + source.port + '/mcp',
      headers: { 'x-c038-test': 'visible' }, toolCallTimeoutMs: 2000, closeTimeoutMs: 1000,
      expandTemplates: false, failOnStartupError: false, toolLoading: 'eager', catalogDescriptionMaxLength: 160,
    }
    const client = new Client({ name: 'dsh-mcp-probe', version: '0.0.1' }, { capabilities: {}, versionNegotiation: { mode: 'auto' } })
    const transport = createTransport(cfg as never)
    let error = ''
    try { await Promise.race([client.connect(transport), new Promise((_, reject) => setTimeout(() => reject(new Error('connect timeout')), 2500))]) }
    catch (e) { error = String(e).slice(0, 200) }
    await new Promise(r => setTimeout(r, 100))
    const method = hits[0]?.method ?? ''
    const prefix = hits[0]?.body.slice(0, 200) ?? ''
    const summary = { sourceHits: sourceHits.length, targetHits: hits.length, targetUrl: hits[0]?.url, targetMethod: method, bodyPrefix: prefix, error }
    console.log('C038_RESULT ' + JSON.stringify(summary))
    expect(hits.length).toBeGreaterThan(0)
    expect(method).toBe('POST')
    expect(hits[0]?.url).toBe('/c038-internal-target')
    expect(prefix).toContain('"jsonrpc"')
    try { await client.close() } catch {}
  })
})
