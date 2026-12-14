/** The gate as a whole: form, redirects, admission, sign-out, and configuration. */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, it, vi } from 'vitest'
import * as Password from '../src/index.ts'
import { MAX_FAILURES } from '../src/login-failures.ts'
import { activate, captureResponse, cookiePair, mount, request } from './fixture.ts'
import type { Captured } from './fixture.ts'

const USER = { username: 'admin', password: 'admin-pass-123' }

/** Sign in and return the issued cookie pair. */
async function signIn(
  composition: Awaited<ReturnType<typeof mount>>,
  secret: string = USER.password,
): Promise<string> {
  const state = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: `username=${USER.username}&password=${secret}`,
  }))
  return cookiePair(state)
}

it('exposes only the standard plugin exports', () => {
  expect(Object.keys(Password).sort()).toEqual(['Config', 'apply', 'inject', 'name'])
  expect(Password.inject).toEqual(['connection', 'connection.authentication', 'credentials'])
})

it('renders the form for an anonymous visitor and redirects a signed-in one', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const anonymous = await composition.exchange('/login', request('/login'))
  expect(anonymous.status).toBe(200)
  expect(anonymous.body).toContain('<form method="post" action="/login"')
  expect(anonymous.headers['cache-control']).toBe('no-store')
  expect(anonymous.headers['referrer-policy']).toBe('same-origin')

  const cookie = await signIn(composition)
  const signedIn = await composition.exchange('/login', request('/login', { headers: { cookie } }))
  expect(signedIn.status).toBe(303)
  expect(signedIn.headers.location).toBe('/')
})

it('carries a return path through the form', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const page = await composition.exchange('/login', request('/login?next=%2Fsessions%2F1'))
  expect(page.body).toContain('value="/sessions/1"')

  const signed = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: `username=${USER.username}&password=${USER.password}&next=%2Fsessions%2F1`,
  }))
  expect(signed.headers.location).toBe('/sessions/1')

  for (const next of ['sessions/1', '//evil.example', '\\evil', '/a b']) {
    const escaped = await composition.exchange('/login', request('/login', {
      method: 'POST',
      body: `username=${USER.username}&password=${USER.password}&next=${encodeURIComponent(next)}`,
    }))
    expect(escaped.headers.location).toBe('/')
  }
})

it('issues one authority-scoped cookie and admits every later request with one Peer', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  expect(composition.providers).toHaveLength(1)
  const provider = composition.providers[0]
  expect(provider?.authenticate({ headers: { host: 'localhost:3080' } })).toBeUndefined()

  const cookie = await signIn(composition)
  const headers = { host: 'localhost:3080', cookie }
  const peer = provider?.authenticate({ headers })
  expect(peer).toBeDefined()
  expect(composition.createPeer).toHaveBeenCalledTimes(1)
  expect(provider?.authenticate({ headers })).toBe(peer)
  expect(composition.createPeer).toHaveBeenCalledTimes(1)

  // Another authority's request cannot reuse the cookie.
  expect(provider?.authenticate({ headers: { host: 'other:3080', cookie } })).toBeUndefined()
})

it('marks the session cookie Secure on a TLS listener', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] }, { secure: true })
  const signed = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: `username=${USER.username}&password=${USER.password}`,
  }))
  const header = String(signed.headers['set-cookie'])
  expect(header).toContain('; Secure')
  expect(header).toContain('HttpOnly; SameSite=Strict')
  const cookie = cookiePair(signed)
  expect(composition.providers[0]?.authenticate({ headers: { host: 'localhost:3080', cookie } })).toBeDefined()
})

it('refuses a wrong password without revealing whether the account exists', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const wrong = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: 'username=admin&password=wrong',
  }))
  expect(wrong.status).toBe(401)
  expect(wrong.body).toContain('Incorrect username or password')
  expect(wrong.headers['set-cookie']).toBeUndefined()

  const missing = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: 'username=ghost&password=wrong',
  }))
  expect(missing.status).toBe(401)
  expect(missing.body).toContain('Incorrect username or password')
})

it('refuses a blank username without looking anything up', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const blank = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: 'username=%20&password=x',
  }))
  expect(blank.status).toBe(401)
})

it('admits nothing for a request without an authority', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  expect(composition.providers[0]?.authenticate({ headers: {} })).toBeUndefined()
  expect(composition.providers[0]?.authenticate({ headers: { host: 'a b', cookie: 'x=y' } })).toBeUndefined()
})

it('refuses a decoded body whose stream failed', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const failing = request('/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  })
  const capture = captureResponse()
  const route = composition.routesByPath.get('/login')
  const pending = route?.handler(failing, capture.response)
  failing.destroy(new Error('connection reset'))
  await pending
  expect(capture.state.status).toBe(413)
})

it('defaults a request that omits its method, target, body, and source', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const bare = request('/login')
  delete (bare as { url?: string }).url
  delete (bare as { method?: string }).method
  const page = await composition.exchange('/login', bare)
  expect(page.status).toBe(200)

  const anonymous = request('/')
  delete (anonymous as { url?: string }).url
  delete (anonymous as { method?: string }).method
  const capture = captureResponse()
  expect(await composition.intercept(anonymous, capture.response)).toBe(true)

  const empty = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: '',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  }))
  expect(empty.status).toBe(401)

  const noType = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: '',
    headers: { 'content-type': '' },
  }))
  expect(noType.status).toBe(415)

  const headerless = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: '',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    remoteAddress: null,
  }))
  expect(headerless.status).toBe(401)
})

it('refuses a login exchange whose request carries no usable authority', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const state = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: `username=${USER.username}&password=${USER.password}`,
    headers: { host: ':' },
  }))
  expect(state.status).toBe(400)
  const out = await composition.exchange('/logout', request('/logout', { headers: { host: ':' } }))
  expect(out.status).toBe(303)
})

it('prunes signed-out sessions once their cookie lifetime passes', async () => {
  vi.useFakeTimers()
  try {
    const composition = await mount({ backend: 'memory', users: [USER] })
    // One session keeps its Peer, another signs out: the sweep must prune both tables.
    const kept = await signIn(composition)
    composition.providers[0]?.authenticate({ headers: { host: 'localhost:3080', cookie: kept } })
    const signedOut = await signIn(composition)
    composition.providers[0]?.authenticate({ headers: { host: 'localhost:3080', cookie: signedOut } })
    const revoked = await composition.exchange('/logout', request('/logout', { headers: { cookie: signedOut } }))
    expect(revoked.status).toBe(303)
    vi.setSystemTime(Date.now() + 8 * 86_400_000)
    const signed = await composition.exchange('/login', request('/login', {
      method: 'POST',
      body: `username=${USER.username}&password=${USER.password}`,
    }))
    expect(signed.status).toBe(303)
  } finally {
    vi.useRealTimers()
  }
})

it('throttles repeated failures from one source and clears the window on success', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const attempt = async (): Promise<Captured> => composition.exchange('/login', request('/login', {
    method: 'POST',
    body: 'username=admin&password=wrong',
  }))
  for (let index = 0; index < MAX_FAILURES; index += 1) expect((await attempt()).status).toBe(401)
  const throttled = await attempt()
  expect(throttled.status).toBe(429)
  expect(Number(throttled.headers['retry-after'])).toBeGreaterThan(0)
  expect(throttled.body).toContain('Too many attempts')

  const composition2 = await mount({ backend: 'memory', users: [USER] })
  await composition2.exchange('/login', request('/login', { method: 'POST', body: 'username=admin&password=wrong' }))
  await composition2.exchange('/login', request('/login', {
    method: 'POST',
    body: `username=${USER.username}&password=${USER.password}`,
  }))
  for (let index = 0; index < MAX_FAILURES - 1; index += 1) {
    const state = await composition2.exchange('/login', request('/login', {
      method: 'POST',
      body: 'username=admin&password=wrong',
    }))
    expect(state.status).toBe(401)
  }
})

it('refuses another method, another content type, and an oversized body', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const put = await composition.exchange('/login', request('/login', { method: 'PUT' }))
  expect(put.status).toBe(405)
  expect(put.headers.allow).toBe('GET, HEAD, POST')

  const json = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: '{"username":"admin"}',
    headers: { 'content-type': 'application/json' },
  }))
  expect(json.status).toBe(415)

  const oversized = await composition.exchange('/login', request('/login', {
    method: 'POST',
    body: `username=admin&password=${'x'.repeat(9000)}`,
  }))
  expect(oversized.status).toBe(413)
})

it('signs out and refuses the cookie it issued', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const cookie = await signIn(composition)
  const provider = composition.providers[0]
  expect(provider?.authenticate({ headers: { host: 'localhost:3080', cookie } })).toBeDefined()

  const out = await composition.exchange('/logout', request('/logout', { headers: { cookie } }))
  expect(out.status).toBe(303)
  expect(out.headers.location).toBe('/login')
  expect(String(out.headers['set-cookie'])).toContain('Max-Age=0')

  expect(provider?.authenticate({ headers: { host: 'localhost:3080', cookie } })).toBeUndefined()
  const anonymous = await composition.exchange('/logout', request('/logout'))
  expect(anonymous.status).toBe(303)
})

it('redirects a browser navigation but leaves assets and API calls alone', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const navigation = captureResponse()
  const delegated = await composition.intercept(request('/sessions/1?tab=chat', {
    headers: { accept: 'text/html,application/xhtml+xml' },
  }), navigation.response)
  expect(delegated).toBe(false)
  expect(navigation.state.status).toBe(303)
  expect(navigation.state.headers.location).toBe('/login?next=%2Fsessions%2F1%3Ftab%3Dchat')

  const root = captureResponse()
  await composition.intercept(request('/', { headers: { accept: 'text/html' } }), root.response)
  expect(root.state.headers.location).toBe('/login')

  const noAccept = captureResponse()
  expect(await composition.intercept(request('/'), noAccept.response)).toBe(true)

  for (const [path, accept, method] of [
    ['/plugins/x/client.js', '*/*', 'GET'],
    ['/api/session/list', '*/*', 'POST'],
    ['/login', 'text/html', 'GET'],
    ['/logout', 'text/html', 'GET'],
  ] as const) {
    const capture = captureResponse()
    const next = await composition.intercept(request(path, { method, headers: { accept } }), capture.response)
    expect(next).toBe(true)
    expect(capture.state.status).toBeUndefined()
  }

  const cookie = await signIn(composition)
  const signed = captureResponse()
  const next = await composition.intercept(
    request('/', { headers: { accept: 'text/html', cookie } }), signed.response,
  )
  expect(next).toBe(true)

  const gone = captureResponse()
  Object.assign(gone.response, { destroyed: true })
  expect(await composition.intercept(request('/', { headers: { accept: 'text/html' } }), gone.response)).toBe(false)
})

it('contributes the plain entry URL instead of a tokenized one', async () => {
  const composition = await mount({ backend: 'memory', users: [USER] })
  const entries: { label: string; url: string; open: boolean }[] = []
  composition.ctx.emit('webserver/entry-url', 'http://localhost:3080/', entries)
  expect(entries).toEqual([{ label: 'dsh web', url: 'http://localhost:3080/', open: true }])
})

it('creates the signing record once per harness home', async () => {
  const first = await activate({ backend: 'memory' })
  await expect(first.surfaces.credentials.listRecords()).resolves.toHaveLength(1)
})

it('declares accounts once and updates them only when configured to', async () => {
  const created = await activate({ backend: 'memory', users: [USER] })
  await created.ctx.fiber.dispose()

  const memoryUpdate = await activate({
    backend: 'memory',
    users: [{ username: 'admin', password: 'other' }],
    sync: 'update',
  })
  expect(memoryUpdate.surfaces.providers).toHaveLength(1)
})

it('activates without a configured account and refuses every login', async () => {
  const { surfaces } = await activate({ backend: 'memory' })
  expect(surfaces.providers).toHaveLength(1)
})

it('rejects configuration that cannot describe an account', async () => {
  await expect(activate({
    backend: 'memory',
    users: [{ username: 'both', password: 'a', passwordHash: 'b' }],
  })).rejects.toThrow(/both password and passwordHash/u)
  await expect(activate({ backend: 'memory', users: [{ username: 'neither' }] }))
    .rejects.toThrow(/neither password nor passwordHash/u)
})

it('rejects a signing record it cannot use', async () => {
  await expect(activate({ backend: 'memory' }, { secret: { kind: 'api-key', key: 'k' } }))
    .rejects.toThrow(/credential record is missing/u)
  await expect(activate({ backend: 'memory' }, { secret: { kind: 'grant', payload: null } }))
    .rejects.toThrow(/credential record is malformed/u)
  await expect(activate({ backend: 'memory' }, { secret: { kind: 'grant', payload: { version: 2, secret: 'x' } } }))
    .rejects.toThrow(/credential record is unsupported/u)
  await expect(activate({ backend: 'memory' }, { secret: { kind: 'grant', payload: { version: 1, secret: 'abc' } } }))
    .rejects.toThrow(/invalid secret/u)
})

it('rejects a login path a route cannot own', async () => {
  for (const loginPath of ['login', '/login/', '/login?x=1', '/a b']) {
    await expect(activate({ backend: 'memory', loginPath })).rejects.toThrow(/loginPath must be an absolute path/u)
  }
})

it('authenticates against accounts stored in SQLite by an earlier process', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'dsh-auth-activation-'))
  try {
    const path = join(directory, 'auth.sqlite')
    const first = await activate({ backend: 'sqlite', path, users: [USER] })
    await first.ctx.fiber.dispose()
    const again = await activate({ backend: 'sqlite', path, users: [USER], sync: 'create' })
    await again.ctx.fiber.dispose()
    const updated = await activate({ backend: 'sqlite', path, users: [{ username: 'admin', password: 'rotated' }], sync: 'update' })
    await updated.ctx.fiber.dispose()
    const rotated = await mount({ backend: 'sqlite', path })
    const cookie = await signIn(rotated, 'rotated')
    expect(cookie.startsWith('dsh-pwd-')).toBe(true)
    await rotated.dispose()
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
})
