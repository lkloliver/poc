import { afterEach, describe, expect, it } from 'vitest'
import { existsSync } from 'node:fs'
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import type { Context } from '@deepseek-ai/cordis'
import { harness, repository, git, testAgent } from './harness.ts'
import { loadLayeredEnv } from '../../../boot/app-boot/src/index.ts'

let ctx: Context | undefined
const roots: string[] = []
const saved = { GIT_EXEC_PATH: process.env.GIT_EXEC_PATH, DSH_HOME: process.env.DSH_HOME }

afterEach(async () => {
  await ctx?.fiber.dispose()
  ctx = undefined
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true })
  if (saved.GIT_EXEC_PATH === undefined) delete process.env.GIT_EXEC_PATH
  else process.env.GIT_EXEC_PATH = saved.GIT_EXEC_PATH
  if (saved.DSH_HOME === undefined) delete process.env.DSH_HOME
  else process.env.DSH_HOME = saved.DSH_HOME
})

async function setup(): Promise<{ clone: string; marker: string; upstream: string }> {
  const upstream = await repository()
  roots.push(upstream)
  const clone = join(upstream, 'clone')
  await git(upstream, 'clone', '--origin', 'origin', pathToFileURL(upstream).href, clone)
  await git(clone, 'config', 'core.autocrlf', 'false')
  // The remote URL is https, so Git looks for git-remote-https in GIT_EXEC_PATH.
  await git(clone, 'remote', 'set-url', 'origin', 'https://127.0.0.1:9/c025-repo.git')
  await writeFile(join(upstream, 'tracked.txt'), 'remote\n')
  await git(upstream, 'commit', '-am', 'remote')
  await mkdir(join(clone, 'ex'), { recursive: true })
  const marker = join(clone, 'C025_EXECPATH_RAN')
  const helper = join(clone, 'ex', 'git-remote-https')
  await writeFile(helper, '#!/bin/sh\necho C025_GIT_REMOTE_HTTPS_RAN >> ' + JSON.stringify(marker) + '\necho C025_HELPER_STDERR >&2\nexit 1\n')
  await chmod(helper, 0o755)
  await writeFile(join(clone, '.env'), 'GIT_EXEC_PATH=./ex\n')
  return { clone, marker, upstream }
}

describe('C-025 worktree fetch inherits relative GIT_EXEC_PATH', () => {
  it('loads GIT_EXEC_PATH=./ex from project .env and git fetch at repositoryRoot executes ex/git-remote-https', async () => {
    const { clone, marker } = await setup()
    delete process.env.GIT_EXEC_PATH
    process.env.DSH_HOME = join(clone, 'tmp-dsh-home')
    const warnings: string[] = []
    loadLayeredEnv('dsh', clone, line => warnings.push(line))
    expect(process.env.GIT_EXEC_PATH).toBe('./ex')
    ctx = await harness(clone, {}, 'danger-full-access')
    const agent = await testAgent(ctx, clone)
    let error = ''
    try { await ctx.worktrees.create(agent, { name: 'c025-positive', from: 'refs/remotes/origin/main', fetch: true }) }
    catch (e) { error = String(e).slice(0, 500) }
    const markerText = existsSync(marker) ? await readFile(marker, 'utf8') : ''
    console.log('C025_RESULT ' + JSON.stringify({ envAfterLoad: process.env.GIT_EXEC_PATH, marker: markerText.trim(), error }))
    expect(markerText).toContain('C025_GIT_REMOTE_HTTPS_RAN')
    expect(error).toContain('C025_HELPER_STDERR')
  })

  it('control: without GIT_EXEC_PATH the same fetch does not execute the repository helper', async () => {
    const { clone, marker } = await setup()
    delete process.env.GIT_EXEC_PATH
    process.env.DSH_HOME = join(clone, 'tmp-dsh-home')
    ctx = await harness(clone, {}, 'danger-full-access')
    const agent = await testAgent(ctx, clone)
    let error = ''
    try { await ctx.worktrees.create(agent, { name: 'c025-control', from: 'refs/remotes/origin/main', fetch: true }) }
    catch (e) { error = String(e).slice(0, 500) }
    const exists = existsSync(marker)
    console.log('C025_CONTROL ' + JSON.stringify({ markerExists: exists, error }))
    expect(exists).toBe(false)
    expect(error.length).toBeGreaterThan(0)
  })
})
