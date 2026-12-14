/** Account administration requires a live administrator session and a session-bound form token. */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { IncomingMessage } from 'node:http'
import { Socket } from 'node:net'
import { expect, it, onTestFinished, vi } from 'vitest'
import * as Passwords from '../src/password.ts'
import { activate, cookiePair, mount, request, type Composition } from './fixture.ts'

const ADMIN = { username: 'operator', password: 'operator-password', role: 'admin' as const }
const USER = { username: 'member', password: 'member-password' }
const PATH = '/admin/users'

async function login(composition: Composition, user = ADMIN) {
  const response = await composition.exchange('/login', request('/login', {
    method: 'POST', body: new URLSearchParams(user).toString(),
  }))
  return { response, cookie: cookiePair(response) }
}

async function form(composition: Composition, cookie: string) {
  const response = await composition.exchange(PATH, request(PATH, { headers: { cookie } }))
  const token = /name="csrf" value="([^"]+)"/u.exec(response.body ?? '')?.[1]
  if (token === undefined) throw new Error('Administration form did not provide a CSRF token')
  return token
}

function create(composition: Composition, cookie: string, csrf: string, fields: Record<string, string> = {}) {
  return composition.exchange(PATH, request(PATH, { method: 'POST', headers: { cookie },
    body: new URLSearchParams({ username: 'new-member', password: 'new-password', confirm: 'new-password', csrf, ...fields }).toString(),
  }))
}

it('redirects anonymous visitors and refuses ordinary users on both methods', async () => {
  const composition = await mount({ backend: 'memory', users: [ADMIN, USER] })
  const anonymous = await composition.exchange(PATH, request(PATH))
  expect(anonymous).toMatchObject({ status: 303, headers: { location: '/login?next=%2Fadmin%2Fusers' } })
  expect((await create(composition, '', '')).status).toBe(401)
  const { cookie } = await login(composition, { ...USER, role: 'admin' })
  const denied = await composition.exchange(PATH, request(PATH, { headers: { cookie } }))
  expect(denied.status).toBe(403)
  expect(denied.body).not.toContain('<form')
  expect(denied.body).not.toContain(ADMIN.username)
  expect((await create(composition, cookie, '', { role: 'admin' })).status).toBe(403)
})

it('creates only ordinary users, never echoes passwords, and rejects duplicates without overwriting', async () => {
  const composition = await mount({ backend: 'memory', users: [ADMIN] })
  const { response, cookie } = await login(composition)
  expect(response.headers.location).toBe(PATH)
  const csrf = await form(composition, cookie)
  expect((await create(composition, cookie, csrf, { role: 'admin' })).status).toBe(303)
  const duplicate = await create(composition, cookie, csrf, { password: 'another-password', confirm: 'another-password' })
  expect(duplicate.status).toBe(409)
  expect(duplicate.body).toContain('already exists')
  expect(duplicate.body).not.toContain('another-password')
  const member = await login(composition, { username: 'new-member', password: 'new-password', role: 'admin' })
  expect(member.response.headers.location).toBe('/')
  expect((await create(composition, member.cookie, csrf)).status).toBe(403)
  const page = await composition.exchange(PATH, request(PATH, { headers: { cookie, 'accept-language': 'zh-CN' } }))
  expect(page.body).toContain('普通用户')
  expect(page.body).not.toContain('scrypt$')
})

it('refuses missing, forged, and other-session form tokens and revoked cookies', async () => {
  const composition = await mount({ backend: 'memory', users: [ADMIN] })
  const first = await login(composition)
  const second = await login(composition)
  const csrf = await form(composition, first.cookie)
  for (const token of ['', 'forged']) expect((await create(composition, first.cookie, token)).status).toBe(403)
  expect((await create(composition, second.cookie, csrf)).status).toBe(403)
  await composition.exchange('/logout', request('/logout', { headers: { cookie: first.cookie } }))
  expect((await create(composition, first.cookie, csrf)).status).toBe(401)
})

it('validates fields and escapes usernames while retaining the account list', async () => {
  const composition = await mount({ backend: 'memory', users: [ADMIN] })
  const { cookie } = await login(composition)
  const csrf = await form(composition, cookie)
  const invalid: Record<string, string>[] = [{ username: '' }, { password: 'short', confirm: 'short' }, { confirm: 'different' }, { username: 'x'.repeat(129) }]
  for (const fields of invalid) {
    expect((await create(composition, cookie, csrf, fields)).status).toBe(400)
  }
  const escaped = await create(composition, cookie, csrf, { username: '<script>alert(1)</script>', confirm: 'different' })
  expect(escaped.body).toContain('&lt;script&gt;')
  expect(escaped.body).not.toContain('<script>')
  expect(escaped.body).toContain(ADMIN.username)
})

it('reads role changes from SQLite instead of trusting old cookies and preserves created users after restart', async () => {
  const root = mkdtempSync(join(tmpdir(), 'dsh-admin-'))
  onTestFinished(() => { rmSync(root, { recursive: true, force: true }) })
  const path = join(root, 'auth.sqlite')
  const composition = await mount({ backend: 'sqlite', path, users: [ADMIN] })
  const { cookie } = await login(composition)
  const csrf = await form(composition, cookie)
  await create(composition, cookie, csrf)
  const database = new DatabaseSync(path)
  database.prepare('UPDATE accounts SET role = ? WHERE username = ?').run('user', ADMIN.username)
  const stored = database.prepare('SELECT role, password_hash FROM accounts WHERE username = ?').get('new-member')
  expect(stored?.role).toBe('user')
  expect(stored?.password_hash).toMatch(/^scrypt\$/u)
  database.close()
  expect((await create(composition, cookie, csrf)).status).toBe(403)
  await composition.dispose()
  const again = await mount({ backend: 'sqlite', path })
  expect((await login(again, { username: 'new-member', password: 'new-password', role: 'admin' })).response.status).toBe(303)
})

it('paginates public account fields and rejects route collisions', async () => {
  const composition = await mount({ backend: 'memory', users: [ADMIN, USER], adminPageSize: 1 })
  const { cookie } = await login(composition)
  const page = await composition.exchange(PATH, request(PATH + '?page=2', { headers: { cookie } }))
  expect(page.body).toContain('2 / 2')
  expect(page.body).toContain('Previous')
  expect(page.body).not.toContain('scrypt$')
  await expect(activate({ backend: 'memory', adminPath: '/login' })).rejects.toMatchObject({ code: 'ACCOUNT_CONFIG_INVALID' })
})

it('settles an in-flight password hash before disposal and prevents its account write', async () => {
  const root = mkdtempSync(join(tmpdir(), 'dsh-admin-dispose-'))
  onTestFinished(() => { rmSync(root, { recursive: true, force: true }) })
  const path = join(root, 'auth.sqlite')
  const composition = await mount({ backend: 'sqlite', path, users: [ADMIN] })
  const { cookie } = await login(composition)
  const csrf = await form(composition, cookie)
  const started = Promise.withResolvers<undefined>()
  const hashing = Promise.withResolvers<string>()
  const spy = vi.spyOn(Passwords, 'hashPassword').mockImplementationOnce(() => {
    started.resolve(undefined)
    return hashing.promise
  })
  onTestFinished(() => { spy.mockRestore() })
  const creating = create(composition, cookie, csrf)
  await started.promise
  const disposed = composition.dispose()
  hashing.resolve('scrypt$unused')
  expect((await creating).status).toBe(503)
  await disposed
  const database = new DatabaseSync(path, { readOnly: true })
  try { expect(database.prepare('SELECT username FROM accounts WHERE username = ?').get('new-member')).toBeUndefined() }
  finally { database.close() }
})

it('closes an unfinished form upload during disposal', async () => {
  const composition = await mount({ backend: 'memory', users: [ADMIN] })
  const { cookie } = await login(composition)
  const stream = Object.assign(new IncomingMessage(new Socket()), {
    method: 'POST', url: PATH,
    headers: { host: 'localhost:3080', cookie, 'content-type': 'application/x-www-form-urlencoded' },
  })
  const exchange = composition.exchange(PATH, stream)
  expect(stream.listenerCount('close')).toBe(1)
  await composition.dispose()
  expect(stream.destroyed).toBe(true)
  expect((await exchange).status).toBe(413)
})
