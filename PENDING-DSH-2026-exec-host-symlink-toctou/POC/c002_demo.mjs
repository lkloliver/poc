import { mkdtemp, mkdir, readFile, writeFile, realpath, symlink, unlink } from 'node:fs/promises'
import * as fsPromises from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { MessageChannel } from 'node:worker_threads'
import { writeFileSync, mkdirSync } from 'node:fs'

const OUT = process.argv[2] ?? '.'
mkdirSync(OUT, { recursive: true })
const workerLoopUrl = 'file:///opt/cnvd-demo/dsh/packages/experimental/exec-host/src/worker-loop.ts'
const { runWorker } = await import(workerLoopUrl)

const workspace = await realpath(await mkdtemp(join(tmpdir(), 'dsh-c002-ws-')))
const outside = await realpath(await mkdtemp(join(tmpdir(), 'dsh-c002-out-')))
await mkdir(join(workspace, 'inside'))
const insideFile = join(workspace, 'inside', 'victim.txt')
const outsideFile = join(outside, 'escaped.txt')
await writeFile(insideFile, 'INSIDE_ORIGINAL\n')
await writeFile(outsideFile, 'OUTSIDE_ORIGINAL\n')
const link = join(workspace, 'target-link')
await symlink(insideFile, link)

const facts = {
  mode: 'workspace-write', enforcement: 'full', runner: 'bwrap',
  policy: { mode: 'workspace-write', workspaceRoot: workspace },
  workspaceRoot: workspace, additionalWritableRoots: [], writableRoots: [workspace],
}
const limits = { maxMessageBytes: 4096 }

function startWorker() {
  const { port1, port2 } = new MessageChannel()
  const handlers = runWorker(port1)
  const result = new Promise(resolve => { port2.on('message', m => { if (m.type === 'settle') resolve(m.outcome) }) })
  return { port1, port2, result, handlers }
}
function sendRun(w, source, args) {
  w.port2.postMessage({ type: 'run', hash: 'c002-' + Math.random().toString(36).slice(2), source, args, methods: [], limits, sandbox: facts, ripgrep: undefined })
  return w.result
}
const fn = async (args, env) => { await env.fs.writeFile(args.link, 'C002_FENCE_BYPASS'); return 'writeFile-resolved' }
const src = fn.toString()

// Control: symlink starts outside, normal fence should reject it.
await (await import('node:fs/promises')).unlink(link)
await symlink(outsideFile, link)
const ctrl = startWorker()
const ctrlOutcome = await sendRun(ctrl, src, { link })
const afterControl = await readFile(outsideFile, 'utf8')
console.log('C002_CONTROL_CODE ' + (ctrlOutcome && ctrlOutcome.error ? ctrlOutcome.error.code : 'NONE'))
ctrl.port1.close(); ctrl.port2.close()

// Race: realpath sees the inside path, then a concurrent actor swaps link to outside before writeFile.
await unlink(link)
await symlink(insideFile, link)
const fsp = fsPromises.default
const originalRealpath = fsp.realpath
let fired = false
async function patchedRealpath(p, ...args) {
  const value = await originalRealpath(p, ...args)
  if (!fired && String(p) === link) {
    fired = true
    await unlink(link)
    await symlink(outsideFile, link)
  }
  return value
}
fsp.realpath = patchedRealpath
let raceOutcome
let raceError = null
try {
  const w = startWorker()
  raceOutcome = await sendRun(w, src, { link })
  w.port1.close(); w.port2.close()
} catch (e) { raceError = String(e && e.stack || e) } finally { fsp.realpath = originalRealpath }
const afterRace = await readFile(outsideFile, 'utf8')
console.log('C002_RACE_VALUE ' + (raceOutcome && raceOutcome.value ? raceOutcome.value : 'none'))
const out = { workspace, outside, link, insideFile, outsideFile, controlOutcome: ctrlOutcome, afterControl, raceOutcome, raceError, fired, afterRace, escaped: afterRace.includes('C002_FENCE_BYPASS') }
writeFileSync(join(OUT, 'result.json'), JSON.stringify(out, null, 2))
const summary = { controlCode: ctrlOutcome && ctrlOutcome.error ? ctrlOutcome.error.code : null, afterControl: afterControl.trim(), raceValue: raceOutcome && raceOutcome.value, raceError: raceError ? String(raceError).slice(0, 200) : null, afterRace: afterRace.trim(), escaped: afterRace.includes('C002_FENCE_BYPASS'), fired }
writeFileSync(join(OUT, 'summary.json'), JSON.stringify(summary, null, 2))
console.log('C002_RESULT ' + JSON.stringify(summary))
process.exit(0)
