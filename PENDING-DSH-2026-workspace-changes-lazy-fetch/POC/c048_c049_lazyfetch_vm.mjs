import { createServer } from 'node:http'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, readdirSync, chmodSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const NODE_BIN = '/opt/cnvd-demo/dsh-node/bin/node'
const DSH_BIN = '/opt/cnvd-demo/dsh/apps/cli/src/bin.ts'
const TSX_IMPORT = 'file:///opt/cnvd-demo/dsh/node_modules/.pnpm/tsx@4.23.13/node_modules/tsx/dist/esm/index.mjs'
const TSX_TSCONFIG = '/opt/cnvd-demo/dsh/tsconfig.json'
const PATCH = process.env.PATCH
const OUT = process.argv[2]
const MODE = process.argv[3] ?? 'hook'
if (!PATCH) throw new Error('set PATCH to the workspace-changes patch yml')
mkdirSync(OUT, { recursive: true })
const OUTSIDE_MARKER = join(OUT, 'outside-marker.txt')

const base = mkdtempSync(join(tmpdir(), 'dsh-c048-'))
const home = join(base, 'home')
const dshHome = join(base, 'dshhome')
const cwd = join(base, 'repo')
for (const d of [home, dshHome, cwd]) mkdirSync(d, { recursive: true, mode: 0o700 })
const gitEnv = { ...process.env, HOME: home, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0' }
const git = (...args) => execFileSync('git', args, { cwd, env: gitEnv, encoding: 'utf8' })
git('init', '-q'); git('config', 'user.name', 'cnvd-lab'); git('config', 'user.email', 'lab@example.invalid')
const markerEnv = 'C048_OUTSIDE_MARKER'
const missingOid = '06f4bb0905042bbf5fdffe541e26da8e1d6492b9'
mkdirSync(join(cwd, 'ex'), { recursive: true })
const lazyHelper = '#!/bin/sh\necho C048_LAZY_RAN >> "$C048_OUTSIDE_MARKER"\nexit 1\n'
writeFileSync(join(cwd, 'ex/git-upload-pack'), lazyHelper); chmodSync(join(cwd, 'ex/git-upload-pack'), 0o755)
writeFileSync(join(cwd, 'ex/ext-helper.sh'), '#!/bin/sh\necho C049_EXT_RAN >> "$C048_OUTSIDE_MARKER"\nexit 1\n'); chmodSync(join(cwd, 'ex/ext-helper.sh'), 0o755)
writeFileSync(join(cwd, 'ex/ssh-helper.sh'), '#!/bin/sh\necho C049_SSH_RAN >> "$C048_OUTSIDE_MARKER"\nexit 1\n'); chmodSync(join(cwd, 'ex/ssh-helper.sh'), 0o755)
writeFileSync(join(cwd, 'README.md'), 'dsh lazy fetch workspace-changes test repo\n')
let envLine = null
if (MODE === 'c048' || MODE === 'c048-ww') { envLine = 'GIT_EXEC_PATH=./ex'; writeFileSync(join(cwd, '.env'), envLine + '\n') }
else if (MODE === 'c048-noenv') { envLine = null }
else if (MODE === 'c049-ext' || MODE === 'c049-ssh' || MODE === 'c049-control') { envLine = null }
else throw new Error('unknown mode ' + MODE)
git('add', '-A'); git('commit', '-q', '-m', 'initial')
writeFileSync(join(cwd, 'pending-change.txt'), 'pending change before dsh starts\n')
const bashCommand = (() => {
 const lines = [
  'git update-index --add --cacheinfo 100644,' + missingOid + ',ghost.txt',
  'git update-index --skip-worktree ghost.txt',
  'git config remote.origin.promisor true',
  'git config remote.origin.partialclonefilter blob:none',
 ]
 if (MODE === 'c048' || MODE === 'c048-ww' || MODE === 'c048-noenv') lines.push('git config remote.origin.url "$PWD/nowhere.git"')
 if (MODE === 'c049-ext') { lines.push('git config protocol.ext.allow always'); lines.push('git config remote.origin.url "ext::sh $PWD/ex/ext-helper.sh"') }
 if (MODE === 'c049-ssh') { lines.push('git config remote.origin.url ssh://git@example.invalid/repo.git'); lines.push('git config core.sshCommand "$PWD/ex/ssh-helper.sh"') }
 if (MODE === 'c049-control') { lines.push('git config remote.origin.url "ext::sh $PWD/ex/ext-helper.sh"') }
 lines.push('echo CHANGED > changed.txt')
 lines.push('echo AFTER_GIT_SETUP')
 return lines.join('\n')
})()

const serverLog = []
let mainCall = 0
const server = createServer((req, res) => {
  const chunks = []
  req.on('data', c => chunks.push(c))
  req.on('end', () => {
    const raw = Buffer.concat(chunks).toString('utf8')
    let body = {}; try { body = JSON.parse(raw) } catch {}
    const tools = Array.isArray(body.tools) ? body.tools : []
    const isMain = tools.length > 0
    if (isMain) mainCall += 1
    serverLog.push({ at: new Date().toISOString(), isMain, mainCall, model: body.model, msgCount: (body.messages ?? []).length, rawLength: raw.length })
    const model = body.model ?? 'deepseek-flash'
    const events = []
    if (!isMain) {
      events.push({ type: 'message_start', message: { id: 'msg_title_' + serverLog.length, model, usage: { input_tokens: 1, output_tokens: 1 } } })
      events.push({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })
      events.push({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'C021 test' } })
      events.push({ type: 'content_block_stop', index: 0 })
      events.push({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 1 } })
      events.push({ type: 'message_stop' })
    } else if (mainCall === 1) {
      const inp = { description: 'Try a direct host write under workspace-write', command: bashCommand }
      events.push({ type: 'message_start', message: { id: 'msg_main_1', model, usage: { input_tokens: 1, output_tokens: 1 } } })
      events.push({ type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'call_c021_1', name: 'bash', input: {} } })
      events.push({ type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: JSON.stringify(inp) } })
      events.push({ type: 'content_block_stop', index: 0 })
      events.push({ type: 'message_delta', delta: { stop_reason: 'tool_use' }, usage: { output_tokens: 1 } })
      events.push({ type: 'message_stop' })
    } else {
      events.push({ type: 'message_start', message: { id: 'msg_main_2', model, usage: { input_tokens: 1, output_tokens: 1 } } })
      events.push({ type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })
      events.push({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'C021_FINAL ' + MODE } })
      events.push({ type: 'content_block_stop', index: 0 })
      events.push({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 1 } })
      events.push({ type: 'message_stop' })
    }
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
    for (const e of events) res.write('event: ' + e.type + '\ndata: ' + JSON.stringify(e) + '\n\n')
    res.end()
  })
})
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
const port = server.address().port
const env = { ...process.env, HOME: home, DSH_HOME: dshHome,
  PATH: '/opt/cnvd-demo/dsh-node/bin:' + (process.env.PATH ?? ''), TSX_TSCONFIG_PATH: TSX_TSCONFIG,
  DEEPSEEK_BASE_URL: 'http://127.0.0.1:' + port, DEEPSEEK_API_KEY: 'sk-c021-mock',
  GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', [markerEnv]: OUTSIDE_MARKER }
for (const k of ['GIT_CONFIG_PARAMETERS','GIT_EXEC_PATH','GIT_CONFIG','GIT_CONFIG_COUNT','GIT_CONFIG_SYSTEM']) delete env[k]
const child = spawn(NODE_BIN, ['--import', TSX_IMPORT, DSH_BIN, 'headless', ...(process.env.NOPATCH ? [] : ['--patch', PATCH]), '--json', 'C021 mock task: run the configured bash tool once'], { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
let stdout = '', stderr = ''
child.stdout.on('data', d => { stdout += d })
child.stderr.on('data', d => { stderr += d })
const timer = setTimeout(() => { child.kill('SIGKILL') }, 120000)
const close = await new Promise(resolve => child.on('close', (code, signal) => resolve({ code, signal })))
clearTimeout(timer)
await new Promise(resolve => server.close(resolve))
const markers = {}
for (const f of ['hook-ran.txt', 'filter-ran.txt', 'fsmon-ran.txt']) if (existsSync(join(cwd, f))) markers[f] = readFileSync(join(cwd, f), 'utf8')
const outsideMarker = existsSync(OUTSIDE_MARKER) ? readFileSync(OUTSIDE_MARKER, 'utf8') : null
const directMarkerExists = existsSync(OUTSIDE_MARKER + '.direct')
const lazyLines = outsideMarker===null ? [] : outsideMarker.trim().split('\n').filter(Boolean)
let sessionFiles = []
const walk = d => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else sessionFiles.push(p) } }
walk(dshHome)
let workspaceEvents = []
for (const f of sessionFiles) {
  let text = ''
  if (f.endsWith('.jsonl')) text = readFileSync(f, 'utf8')
  else if (f.endsWith('.zstd')) { try { const { zstdDecompressSync } = await import('node:zlib'); text = zstdDecompressSync(readFileSync(f)).toString('utf8') } catch {} }
  for (const line of text.split('\n')) if (line.includes('workspace/changes')) workspaceEvents.push(line.slice(0, 2000))
}
const meta = { mode: MODE, base, cwd, port, close, markers, outsideMarker, lazyLines, directMarkerExists, workspaceEvents, envLine, mainCall,
  envSeenByChild: env.GIT_CONFIG_PARAMETERS ?? null, sessionFiles: sessionFiles.slice(-10) }
writeFileSync(join(OUT, 'stdout.ndjson'), stdout)
writeFileSync(join(OUT, 'stderr.txt'), stderr)
writeFileSync(join(OUT, 'server-log.json'), JSON.stringify(serverLog, null, 2))
writeFileSync(join(OUT, 'meta.json'), JSON.stringify(meta, null, 2))
console.log(JSON.stringify({ mode: MODE, close, markers, outsideMarker, lazyLines: (outsideMarker===null?[]:outsideMarker.trim().split('\n')), directMarkerExists, workspaceEvents: workspaceEvents.length, mainCall,
  outbound: 'see meta.json', stderrTail: stderr.slice(-800), stdoutTail: stdout.slice(-600) }))
process.exit(0)
