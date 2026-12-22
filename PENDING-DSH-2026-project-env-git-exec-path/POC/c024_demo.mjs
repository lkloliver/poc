import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, chmodSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const OUT = process.argv[2]
const MODE = process.argv[3] ?? 'absolute-check'
mkdirSync(OUT, { recursive: true })
const OUTSIDE_MARKER = join(OUT, 'outside-marker.txt')
const base = mkdtempSync(join('/opt/cnvd-demo/dsh-c024', 'work-'))
const home = join(base, 'home'); const dshHome = join(base, 'dshhome'); const repo = join(base, 'repo'); const profileDir = join(base, 'profile')
for (const d of [home, dshHome, repo, profileDir]) mkdirSync(d, { recursive: true, mode: 0o700 })
process.env.HOME = home
process.env.DSH_HOME = dshHome
process.env.GIT_CONFIG_NOSYSTEM = '1'
process.env.GIT_CONFIG_GLOBAL = '/dev/null'
process.env.C024_OUTSIDE_MARKER = OUTSIDE_MARKER
for (const k of ['GIT_CONFIG_PARAMETERS','GIT_EXEC_PATH','GIT_CONFIG','GIT_CONFIG_COUNT','GIT_CONFIG_SYSTEM']) delete process.env[k]

const ex = join(repo, 'ex'); mkdirSync(ex)
const remoteHelper = join(ex, 'git-remote-https')
writeFileSync(remoteHelper, '#!/bin/sh\nprintf "C024_GIT_REMOTE_HTTPS_RAN\\n" >> "$C024_OUTSIDE_MARKER"\nprintf "C024_REMOTE_ARGS %s\\n" "$*" >> "$C024_OUTSIDE_MARKER"\nexit 1\n')
chmodSync(remoteHelper, 0o755)
let envLine = null
let call = 'checkGitConnection'
if (MODE === 'absolute-check') envLine = 'GIT_EXEC_PATH=' + ex
else if (MODE === 'absolute-choose') { envLine = 'GIT_EXEC_PATH=' + ex; call = 'chooseGitTransport' }
else if (MODE === 'relative-check') { envLine = 'GIT_EXEC_PATH=./ex'; }
else if (MODE === 'control') { /* no .env */ }
else throw new Error('unknown mode ' + MODE)
if (envLine !== null) writeFileSync(join(repo, '.env'), envLine + '\n')

const { loadLayeredEnv } = await import('file:///opt/cnvd-demo/dsh/packages/boot/app-boot/src/index.ts')
loadLayeredEnv('dsh', repo)
const loaded = process.env.GIT_EXEC_PATH ?? null
const { scrubbedParentEnv } = await import('file:///opt/cnvd-demo/dsh/packages/subprocess/subprocess/src/index.ts')
const scrub = scrubbedParentEnv()
const scrubHas = Object.hasOwn(scrub, 'GIT_EXEC_PATH')

const { parseInstallSpec } = await import('file:///opt/cnvd-demo/dsh/packages/boot/plugin-manager/src/install-spec.ts')
const specUrl = 'https://example.invalid/org/repo.git'
const parsed = parseInstallSpec(specUrl)
let outcome = null
let returnedSpec = null
if (call === 'checkGitConnection') {
  const { checkGitConnection } = await import('file:///opt/cnvd-demo/dsh/packages/boot/plugin-manager/src/github-connection.ts')
  outcome = await checkGitConnection(parsed, profileDir, { timeoutMs: 5000, outputBytes: 4000, signal: new AbortController().signal })
} else {
  const { chooseGitTransport } = await import('file:///opt/cnvd-demo/dsh/packages/boot/plugin-manager/src/git-transport.ts')
  returnedSpec = await chooseGitTransport(parsed, profileDir, { timeoutMs: 5000, signal: new AbortController().signal })
}
const markerText = existsSync(OUTSIDE_MARKER) ? readFileSync(OUTSIDE_MARKER, 'utf8') : null
const markerCount = markerText === null ? 0 : markerText.split('\n').filter(Boolean).length
const outcomeKind = outcome === null || outcome === undefined ? null : outcome.kind
const summary = { mode: MODE, call, specUrl, loaded: loaded !== null, scrubHas, markerCount, outcomeKind, returnedSpec, envLine }
writeFileSync(join(OUT, 'summary.json'), JSON.stringify(summary, null, 2))
writeFileSync(join(OUT, 'result.json'), JSON.stringify({ mode: MODE, call, specUrl, envLine, loaded, scrubHas, expectedHelper: remoteHelper, profileDir, outcome, returnedSpec, markerText, markerCount }, null, 2))
console.log('C024 ' + MODE + ' loaded=' + (loaded !== null) + ' scrubHas=' + scrubHas + ' markerLines=' + markerCount + ' outcome=' + (outcomeKind === null ? 'none' : outcomeKind))
process.exit(0)
