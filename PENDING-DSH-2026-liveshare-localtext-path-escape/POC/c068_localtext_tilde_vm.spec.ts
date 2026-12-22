import { mkdtemp, writeFile, rm, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { localText } from '../src/local-diff.ts'
import { git, gitContext, plainSession, sandboxRecord } from './harness.ts'
const CONFIG = { gitCommand: 'git', gitTimeoutMs: 10000, graceMs: 500, maxOutputBytes: 1048576, maxDiffBytes: 1048576, maxUntrackedFiles: 100 }
const signal = new AbortController().signal

it('C-068 localText tilde and symlink escape the checkout', async () => {
  const oldHome = process.env.HOME
  const root = await mkdtemp(join(tmpdir(), 'c068-repo-'))
  const fakeHome = await mkdtemp(join(tmpdir(), 'c068-home-'))
  await writeFile(join(fakeHome, 'c068-home-secret.txt'), 'C068_HOME_SECRET\n')
  process.env.HOME = fakeHome
  try {
    await git(root, 'init', '--quiet', '-b', 'main')
    await git(root, 'config', 'user.email', 'c068@example.invalid')
    await git(root, 'config', 'user.name', 'C068')
    await writeFile(join(root, 'tracked.txt'), 'one\n')
    await git(root, 'add', 'tracked.txt')
    await git(root, 'commit', '--quiet', '-m', 'init')
    await symlink(join(fakeHome, 'c068-home-secret.txt'), join(root, 'link.txt'))
    const ctx = await gitContext(sandboxRecord(), root)
    const session = await plainSession(root)
    const leaked = await localText(ctx, CONFIG, session, root, { kind: 'unstaged' }, '~/c068-home-secret.txt', signal)
    console.log('C068_TILDE_RESULT ' + JSON.stringify({ leaked: leaked.trim(), homeIsTemp: process.env.HOME === fakeHome }))
    expect(leaked).toBe('C068_HOME_SECRET\n')
    const leakedLink = await localText(ctx, CONFIG, session, root, { kind: 'unstaged' }, 'link.txt', signal)
    console.log('C068_SYMLINK_RESULT ' + JSON.stringify({ leaked: leakedLink.trim() }))
    expect(leakedLink).toBe('C068_HOME_SECRET\n')
    await expect(localText(ctx, CONFIG, session, root, { kind: 'unstaged' }, '../c068-home-secret.txt', signal)).rejects.toThrow('not a path inside the checkout')
    console.log('C068_CONTROL_DENIED true')
    await ctx.fiber.dispose()
  } finally {
    process.env.HOME = oldHome
    await rm(root, { recursive: true, force: true })
    await rm(fakeHome, { recursive: true, force: true })
  }
})
