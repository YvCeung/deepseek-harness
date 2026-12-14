/**
 * Browser access control by account and password.
 *
 * The plugin replaces the launch-token provider in a deployment that exposes the
 * Web GUI to a network: an anonymous `/login` route accepts a username and
 * password, a successful attempt signs an authority-scoped cookie, and the
 * registered verifier admits every later request that carries it. Each browser
 * login owns one Connection Peer with the `owner` principal, so the gate decides
 * who may reach this Host without adding per-user authorization inside it.
 *
 * @module @deepseek-ai/dsh-host-authentication-password
 */

import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Context } from '@deepseek-ai/cordis'
import z from '@deepseek-ai/schemastery'
import { credentialKey } from '@deepseek-ai/dsh-credentials'
import type { CredentialProvider, CredentialRecord } from '@deepseek-ai/dsh-credentials'
import type { PeerScope } from '@deepseek-ai/dsh-client-connection'
import type {} from '@deepseek-ai/dsh-host-webserver'
import type { WebEntryUrl } from '@deepseek-ai/dsh-host-webserver'
import { dshHomePath } from '@deepseek-ai/dsh-home-paths'
import { openAccountStore } from './account-store.ts'
import type { AccountStore } from './account-store.ts'
import type { AccountRole } from './account-store.ts'
import { AccountError } from './error.ts'
import { renderAdminPage } from './admin-page.ts'
import type { AdminMessage } from './admin-page.ts'
import { LoginFailures } from './login-failures.ts'
import { renderLoginPage } from './login-page.ts'
import { DECOY_PASSWORD_HASH, hashPassword, verifyPassword } from './password.ts'
import { SessionCookieSigner, headerValue, readCookie, requestAuthority } from './session-cookie.ts'
import type { RequestHeaders, SessionClaims } from './session-cookie.ts'

/** Stable plugin name. */
export const name = 'host-authentication-password'
/** Services owning request admission, the login route's transport, and the signing secret. */
export const inject = ['connection', 'connection.authentication', 'credentials']

/** One account the configuration declares at activation. */
export interface AccountSeed {
  /** Login name; the store creates the account once and never renames it. */
  username: string
  /** Plaintext password, hashed before it reaches any store. */
  password?: string
  /** Pre-computed `scrypt` record, for configuration that must not hold the plaintext. */
  passwordHash?: string
  /** Account administration permission; omitted roles are ordinary users. */
  role?: AccountRole
}

/** Login gate configuration. */
export interface Config {
  /** Account medium: `memory` keeps accounts in the process, `sqlite` in a database file. */
  backend?: 'memory' | 'sqlite'
  /** SQLite database path, or `:memory:`; defaults to `<harness home>/auth.sqlite`. */
  path?: string
  /** Accounts declared here; each one is applied at activation according to `sync`. */
  users?: AccountSeed[]
  /**
   * How `users` meets a stored account: `create` adds missing accounts and leaves
   * existing ones untouched, `update` also replaces their password hash.
   */
  sync?: 'create' | 'update'
  /** Absolute browser session lifetime in days; default 7. */
  cookieMaxAgeDays?: number
  /** Absolute path of the login page; default `/login`. */
  loginPath?: string
  /** Administrator-only account page; defaults to `/admin/users`. */
  adminPath?: string
  /** Maximum accounts on one administration page; default 50. */
  adminPageSize?: number
}

/** Configuration after schema defaulting; every field the schema declares a default for is present. */
type ResolvedConfig = Config & Required<Pick<Config, 'backend' | 'users' | 'sync' | 'cookieMaxAgeDays' | 'loginPath' | 'adminPath' | 'adminPageSize'>>

/** Cookie path of the sign-out route; fixed so a deployment cannot strand a live session behind it. */
const LOGOUT_PATH = '/logout'
/** Database file name under the harness home when `path` is omitted. */
const DATABASE_FILE = 'auth.sqlite'
/** Credential record holding the signing secret. */
const SECRET_KEY = credentialKey('host-authentication-password', 'browser-session')
const SECRET_VERSION = 1
const SECRET_BYTES = 32
/** Largest login body this route reads; a browser form never approaches it. */
const MAX_BODY_BYTES = 8 * 1024
/** Two URL-encoded password fields and a username, including multibyte characters. */
const MAX_ADMIN_BODY_BYTES = 32 * 1024
const DAY_MILLISECONDS = 24 * 60 * 60 * 1000
const FORM_CONTENT_TYPE = 'application/x-www-form-urlencoded'
const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'referrer-policy': 'same-origin',
  'x-frame-options': 'DENY',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'",
}

/** Validate the configuration, applying every default. */
export const Config: z<Partial<Config>, ResolvedConfig> = z.object({
  backend: z.union(['memory', 'sqlite'] as const).default('sqlite'),
  path: z.string().min(1),
  users: z.array(z.object({
    username: z.string().min(1),
    password: z.string().min(1),
    passwordHash: z.string().min(1),
    role: z.union(['admin', 'user'] as const),
  })).default([]),
  sync: z.union(['create', 'update'] as const).default('create'),
  cookieMaxAgeDays: z.natural().min(1).max(365).default(7),
  loginPath: z.string().min(2).default('/login'),
  adminPath: z.string().min(2).default('/admin/users'),
  adminPageSize: z.natural().min(1).max(200).default(50),
})

/**
 * Open the account store, declare the configured accounts, and install the
 * verifier and login route.
 * @param ctx - plugin scope owning the store, the admissions, and the route.
 * @param config - validated configuration; defaults apply for omitted fields.
 */
export async function apply(ctx: Context, config: Config): Promise<void> {
  const resolved = Config(config)
  const loginPath = normalizePath(resolved.loginPath)
  const adminPath = normalizePath(resolved.adminPath)
  if (adminPath === loginPath || adminPath === LOGOUT_PATH || loginPath === LOGOUT_PATH) {
    throw new AccountError('ACCOUNT_CONFIG_INVALID', 'Login, logout and account administration paths must be distinct')
  }
  const store = await openAccountStore(resolved.backend, resolved.path ?? dshHomePath(DATABASE_FILE))
  let active = true
  const pending = new Set<Promise<void>>()
  const requests = new Set<IncomingMessage>()
  ctx.effect(() => async () => {
    active = false
    for (const request of requests) request.destroy()
    await Promise.allSettled(pending)
    store.close()
  }, 'host-authentication-password: account store')
  await seedAccounts(ctx, store, resolved)
  const signer = new SessionCookieSigner(await initializeSecret(ctx.credentials))
  const logins = new LoginPeers(ctx)
  const failures = new LoginFailures()

  const sessionOf = (headers: RequestHeaders, secure: boolean): SessionClaims | undefined => {
    const authority = requestAuthority(headers, secure)
    if (authority === undefined) return undefined
    const value = readCookie(headers, signer.name(authority))
    if (value === undefined) return undefined
    const claims = signer.verify(value, authority, Date.now())
    return claims === undefined || logins.isRevoked(claims.nonce) ? undefined : claims
  }

  ctx.connection.authentication.register({
    authenticate(request) {
      const claims = sessionOf(request.headers, ctx.get('webServer')?.protocol === 'https:')
      return claims === undefined || store.find(claims.username) === undefined ? undefined : logins.admit(claims)
    },
  })

  ctx.inject(['webServer'], (webCtx) => {
    const secure = (): boolean => webCtx.webServer.protocol === 'https:'
    const signedIn = (request: IncomingMessage): boolean => sessionOf(request.headers, secure()) !== undefined
    const landing = (username: string): string => store.find(username)?.role === 'admin' ? adminPath : '/'

    webCtx.effect(() => webCtx.webServer.register({
      kind: 'exact', path: adminPath, auth: 'anonymous',
      handler(request, response) {
        requests.add(request)
        const operation = serveAdmin(request, response)
        pending.add(operation)
        return operation.finally(() => { pending.delete(operation); requests.delete(request) })
      },
    }), 'host-authentication-password: administration route')

    async function serveAdmin(request: IncomingMessage, response: ServerResponse): Promise<void> {
      const language = headerValue(request.headers, 'accept-language') ?? ''
      const method = request.method ?? 'GET'
      const claims = sessionOf(request.headers, secure())
      const account = claims === undefined ? undefined : store.find(claims.username)
      const deny = (status: number, message: AdminMessage): void => {
        sendPage(response, status, renderAdminPage({ language, path: adminPath, loginPath, message }))
      }
      if (claims === undefined || account === undefined) {
        if (method === 'GET' || method === 'HEAD') redirect(response, loginRedirect(loginPath, new URL(adminPath, 'http://dsh.invalid')))
        else deny(401, 'forbidden')
        return
      }
      if (account.role !== 'admin') { deny(403, 'forbidden'); return }
      if (!['GET', 'HEAD', 'POST'].includes(method)) {
        response.writeHead(405, { allow: 'GET, HEAD, POST', 'cache-control': 'no-store' }).end()
        return
      }
      const url = new URL(request.url ?? adminPath, 'http://dsh.invalid')
      const show = (status: number, message?: AdminMessage, username?: string): void => {
        const total = store.count()
        const pages = Math.max(1, Math.ceil(total / resolved.adminPageSize))
        const requested = Number(url.searchParams.get('page') ?? 1)
        const page = Number.isSafeInteger(requested) ? Math.min(pages, Math.max(1, requested)) : 1
        sendPage(response, status, renderAdminPage({ language, path: adminPath, loginPath,
          ...(message === undefined ? {} : { message }), ...(username === undefined ? {} : { username }),
          form: {
            token: signer.formToken(claims),
            accounts: store.list((page - 1) * resolved.adminPageSize, resolved.adminPageSize), page, pages, total,
          },
        }))
      }
      try {
        if (method === 'GET' || method === 'HEAD') {
          show(200, url.searchParams.get('created') === '1' ? 'created' : undefined)
          return
        }
        if (!(headerValue(request.headers, 'content-type') ?? '').toLowerCase().startsWith(FORM_CONTENT_TYPE)) {
          deny(415, 'invalid'); return
        }
        const body = await readBody(request, MAX_ADMIN_BODY_BYTES)
        if (body === undefined) { deny(413, 'invalid'); return }
        if (!active) { deny(503, 'unavailable'); return }
        const form = new URLSearchParams(body)
        if (!signer.acceptsFormToken(claims, form.get('csrf') ?? '')) { deny(403, 'expired'); return }
        const username = (form.get('username') ?? '').trim()
        const password = form.get('password') ?? ''
        if (username.length === 0 || username.length > 128 || /[\u0000-\u001f\u007f]/u.test(username)
          || password.length < 8 || password.length > 1024 || password !== form.get('confirm')) {
          show(400, 'invalid', username.slice(0, 128)); return
        }
        const passwordHash = await hashPassword(password)
        // oxlint-disable-next-line typescript/no-unnecessary-condition -- Disposal can run while the password hash is pending.
        if (!active) { deny(503, 'unavailable'); return }
        if (sessionOf(request.headers, secure()) === undefined || store.find(claims.username)?.role !== 'admin') {
          deny(403, 'forbidden'); return
        }
        const now = Date.now()
        if (!store.create({ username, passwordHash, role: 'user', createdAt: now, updatedAt: now })) {
          show(409, 'duplicate', username); return
        }
        redirect(response, `${adminPath}?created=1`)
      } catch (error) {
        ctx.logger.error('Account administration failed', error)
        deny(500, 'failed')
      }
    }

    webCtx.effect(() => webCtx.webServer.register({
      kind: 'exact',
      path: loginPath,
      auth: 'anonymous',
      handler(request, response) {
        requests.add(request)
        const operation = serveLogin(request, response)
        pending.add(operation)
        return operation.finally(() => { pending.delete(operation); requests.delete(request) })
      },
    }), 'host-authentication-password: login route')

    webCtx.effect(() => webCtx.webServer.register({
      kind: 'exact',
      path: LOGOUT_PATH,
      auth: 'anonymous',
      handler(request, response) {
        const claims = sessionOf(request.headers, secure())
        if (claims !== undefined) logins.revoke(claims.nonce, claims.expiresAt)
        response.writeHead(303, {
          location: loginPath,
          'cache-control': 'no-store',
          'set-cookie': clearCookie(request.headers, secure(), signer),
        })
        response.end()
      },
    }), 'host-authentication-password: logout route')

    webCtx.on('webserver/request', async (request, response, next) => {
      if (response.destroyed) return
      const url = new URL(request.url ?? '/', 'http://dsh.invalid')
      if (url.pathname === loginPath || url.pathname === LOGOUT_PATH) {
        await next()
        return
      }
      if (signedIn(request) || !isNavigation(request)) {
        await next()
        return
      }
      response.writeHead(303, { location: loginRedirect(loginPath, url), 'cache-control': 'no-store' })
      response.end()
    })

    async function serveLogin(request: IncomingMessage, response: ServerResponse): Promise<void> {
      const method = request.method ?? 'GET'
      if (method === 'GET' || method === 'HEAD') {
        const url = new URL(request.url ?? '/', 'http://dsh.invalid')
        const claims = sessionOf(request.headers, secure())
        if (claims !== undefined) {
          redirect(response, safeNext(url.searchParams.get('next')) ?? landing(claims.username))
          return
        }
        sendPage(response, 200, renderLoginPage({ action: loginPath, next: safeNext(url.searchParams.get('next')) }))
        return
      }
      if (method !== 'POST') {
        response.writeHead(405, { allow: 'GET, HEAD, POST', 'cache-control': 'no-store' })
        response.end()
        return
      }
      const contentType = headerValue(request.headers, 'content-type') ?? ''
      if (!contentType.toLowerCase().startsWith(FORM_CONTENT_TYPE)) {
        response.writeHead(415, { 'cache-control': 'no-store' })
        response.end()
        return
      }
      const body = await readBody(request, MAX_BODY_BYTES)
      if (body === undefined) {
        response.writeHead(413, { 'cache-control': 'no-store' })
        response.end()
        return
      }
      const form = new URLSearchParams(body)
      const next = safeNext(form.get('next'))
      const username = (form.get('username') ?? '').trim()
      const password = form.get('password') ?? ''
      const now = Date.now()
      const address = request.socket.remoteAddress ?? ''
      failures.sweep(now)
      logins.sweep(now)
      const retryAfter = failures.refuse(address, now)
      if (retryAfter !== undefined) {
        response.setHeader('retry-after', String(retryAfter))
        sendPage(response, 429, renderLoginPage({
          action: loginPath, next, error: `登录尝试过多，请在 ${String(retryAfter)} 秒后重试。 · Too many attempts; retry in ${String(retryAfter)} seconds.`,
        }))
        return
      }
      const account = username === '' ? undefined : store.find(username)
      const accepted = await verifyPassword(password, account?.passwordHash ?? DECOY_PASSWORD_HASH)
      if (account === undefined || !accepted) {
        failures.fail(address, now)
        sendPage(response, 401, renderLoginPage({
          action: loginPath, next, error: '用户名或密码不正确。 · Incorrect username or password.',
        }))
        return
      }
      failures.clear(address)
      const authority = requestAuthority(request.headers, secure())
      if (authority === undefined) {
        response.writeHead(400, { 'cache-control': 'no-store' })
        response.end()
        return
      }
      const claims: SessionClaims = {
        username,
        authority,
        issuedAt: now,
        expiresAt: now + resolved.cookieMaxAgeDays * DAY_MILLISECONDS,
        nonce: randomBytes(16).toString('base64url'),
      }
      response.writeHead(303, {
        location: next ?? landing(account.username),
        'cache-control': 'no-store',
        'set-cookie': sessionCookie(signer.name(authority), signer.sign(claims), claims.expiresAt, resolved.cookieMaxAgeDays * 86_400, secure()),
      })
      response.end()
    }
  })

  ctx.on('webserver/entry-url', (baseUrl: string, entries: WebEntryUrl[]) => {
    entries.push({ label: 'dsh web', url: baseUrl, open: true })
  })
}

/** One browser login and the Peer that speaks for it. */
class LoginPeers {
  private readonly entries = new Map<string, { readonly peer: PeerScope; readonly expiresAt: number }>()
  /** Signed-out sessions whose Cookie outlives the logout; they stay refused until it expires. */
  private readonly revoked = new Map<string, number>()

  /** @param ctx - scope owning the created Peers. */
  constructor(private readonly ctx: Context) {}

  /**
   * Check whether this process has signed out a session.
   * @param nonce - Signed browser-session identity.
   * @returns Whether this session has been revoked.
   */
  isRevoked(nonce: string): boolean { return this.revoked.has(nonce) }

  /**
   * Peer for one verified session, created on first use and reused afterwards.
   * @param claims - verified cookie claims.
   * @returns the live Peer.
   */
  admit(claims: SessionClaims): PeerScope | undefined {
    const now = Date.now()
    this.sweep(now)
    if (this.revoked.has(claims.nonce)) return undefined
    const existing = this.entries.get(claims.nonce)
    if (existing !== undefined && !existing.peer.signal.aborted) return existing.peer
    const peer = this.ctx.connection.createPeer({ principal: { kind: 'owner' } })
    this.entries.set(claims.nonce, { peer, expiresAt: claims.expiresAt })
    return peer
  }

  /**
   * Drop the Peer of one signed-out session so its open requests lose their credential.
   * @param nonce - session identity from the verified cookie.
   */
  revoke(nonce: string, expiresAt: number): void {
    this.revoked.set(nonce, expiresAt)
    const entry = this.entries.get(nonce)
    if (entry === undefined) return
    this.entries.delete(nonce)
    void entry.peer.dispose()
  }

  /**
   * Drop entries whose cookie lifetime has passed, so neither table outlives the sessions it describes.
   * @param now - current Unix epoch milliseconds.
   */
  sweep(now: number): void {
    for (const [nonce, entry] of this.entries) {
      if (entry.expiresAt > now) continue
      this.entries.delete(nonce)
      void entry.peer.dispose()
    }
    for (const [nonce, expiresAt] of this.revoked) {
      if (expiresAt <= now) this.revoked.delete(nonce)
    }
  }
}

/**
 * Apply the configured accounts to the store.
 * @param ctx - plugin scope, for operator diagnostics.
 * @param store - opened account medium.
 * @param config - resolved configuration holding the declared accounts.
 */
async function seedAccounts(ctx: Context, store: AccountStore, config: ResolvedConfig): Promise<void> {
  const users = config.users
  for (const seed of users) {
    const existing = store.find(seed.username)
    if (existing !== undefined && config.sync === 'create') continue
    // Configuration may carry either form; holding both makes the stored password ambiguous.
    if (seed.password !== undefined && seed.passwordHash !== undefined) {
      throw new Error(`host-authentication-password: account "${seed.username}" declares both password and passwordHash`)
    }
    const passwordHash = seed.passwordHash ?? (seed.password === undefined ? undefined : await hashPassword(seed.password))
    if (passwordHash === undefined) {
      throw new Error(`host-authentication-password: account "${seed.username}" declares neither password nor passwordHash`)
    }
    const now = Date.now()
    store.upsert({ username: seed.username, passwordHash, role: seed.role ?? 'user', createdAt: existing?.createdAt ?? now, updatedAt: now })
    ctx.logger.info('host-authentication-password: %s account "%s"', existing === undefined ? 'created' : 'updated', seed.username)
  }
  if (store.count() === 0) {
    ctx.logger.warn('host-authentication-password: no users configured; every login attempt is refused')
  }
}

/**
 * Read or create the cookie signing secret.
 * @param credentials - the credential seam owning the durable record.
 * @returns the 32-byte secret.
 */
async function initializeSecret(credentials: CredentialProvider): Promise<Buffer> {
  const record = await credentials.modifyRecord(SECRET_KEY, current => Promise.resolve(
    current !== undefined
      ? undefined
      : { kind: 'grant', payload: { version: SECRET_VERSION, secret: randomBytes(SECRET_BYTES).toString('base64url') } },
  ))
  return secretOf(record)
}

/**
 * Read the signing secret out of its stored record.
 * @param record - the record this plugin owns.
 * @returns the decoded secret.
 */
function secretOf(record: CredentialRecord | undefined): Buffer {
  if (record === undefined || record.kind !== 'grant') {
    throw new Error('host-authentication-password: browser-session credential record is missing')
  }
  const payload = record.payload
  if (typeof payload !== 'object' || payload === null) {
    throw new Error('host-authentication-password: browser-session credential record is malformed')
  }
  const { version, secret } = payload as Record<string, unknown>
  if (version !== SECRET_VERSION || typeof secret !== 'string') {
    throw new Error('host-authentication-password: browser-session credential record is unsupported')
  }
  const decoded = Buffer.from(secret, 'base64url')
  if (decoded.byteLength !== SECRET_BYTES || decoded.toString('base64url') !== secret) {
    throw new Error('host-authentication-password: browser-session credential record holds an invalid secret')
  }
  return decoded
}

/**
 * Reject a login path a route cannot own.
 * @param path - configured path.
 * @returns the same path.
 */
function normalizePath(path: string): string {
  if (!path.startsWith('/') || path.endsWith('/') || /[?#\s]/u.test(path)) {
    throw new Error(`host-authentication-password: loginPath must be an absolute path without query, fragment, or trailing slash: ${JSON.stringify(path)}`)
  }
  return path
}

/**
 * Keep a caller-supplied return path inside this Host.
 * @param value - `next` from the query or the form.
 * @returns the path when it is a local absolute path, otherwise `undefined`.
 */
function safeNext(value: string | null | undefined): string | undefined {
  if (value === null || value === undefined) return undefined
  if (!value.startsWith('/') || value.startsWith('//') || /[\u0000-\u0020\u007f\\]/u.test(value)) return undefined
  return value
}

/**
 * Whether a request is a browser navigation that should land on the login page.
 * @param request - incoming request.
 * @returns whether the request asks for an HTML document over GET or HEAD.
 */
function isNavigation(request: IncomingMessage): boolean {
  if (request.method !== 'GET' && request.method !== 'HEAD') return false
  return (headerValue(request.headers, 'accept') ?? '').includes('text/html')
}

/**
 * Login URL that returns the visitor to the page they asked for.
 * @param loginPath - configured login path.
 * @param url - the refused request URL.
 * @returns the redirect target.
 */
function loginRedirect(loginPath: string, url: URL): string {
  const target = url.pathname === '/' ? undefined : `${url.pathname}${url.search}`
  return target === undefined ? loginPath : `${loginPath}?next=${encodeURIComponent(target)}`
}

/**
 * Write one HTML response.
 * @param response - the response to own.
 * @param status - HTTP status code.
 * @param body - rendered document.
 */
function sendPage(response: ServerResponse, status: number, body: string): void {
  response.writeHead(status, PAGE_HEADERS)
  response.end(body)
}

/**
 * Answer with a redirect.
 * @param response - the response to own.
 * @param location - absolute path or URL to send the browser to.
 */
function redirect(response: ServerResponse, location: string): void {
  response.writeHead(303, { location, 'cache-control': 'no-store' })
  response.end()
}

/**
 * Serialize the browser session cookie.
 * @param name - authority-scoped cookie name.
 * @param value - signed session value.
 * @param expiresAt - Unix epoch milliseconds of expiry.
 * @param maxAgeSeconds - lifetime in seconds.
 * @param secure - whether to mark the cookie HTTPS-only.
 * @returns the `set-cookie` header value.
 */
function sessionCookie(name: string, value: string, expiresAt: number, maxAgeSeconds: number, secure: boolean): string {
  const attributes = `${name}=${value}; Max-Age=${String(Math.round(maxAgeSeconds))}; Path=/; Expires=${new Date(expiresAt).toUTCString()}; HttpOnly; SameSite=Strict`
  return secure ? `${attributes}; Secure` : attributes
}

/**
 * Expire every cookie name this Host could have issued for the request authority.
 * @param headers - request headers carrying `cookie`.
 * @param secure - whether the listener terminates TLS.
 * @param signer - the signer whose names this Host issues.
 * @returns the `set-cookie` header value, or an empty value when nothing matched.
 */
function clearCookie(headers: RequestHeaders, secure: boolean, signer: SessionCookieSigner): string {
  const authority = requestAuthority(headers, secure) ?? ''
  const name = signer.name(authority)
  return `${name}=; Max-Age=0; Path=/; Expires=${new Date(0).toUTCString()}; HttpOnly; SameSite=Strict`
}

/**
 * Read a bounded request body.
 * @param request - incoming request owning the stream.
 * @param limit - largest accepted body in bytes.
 * @returns the body text, or `undefined` when it exceeded the limit or the stream failed.
 */
function readBody(request: IncomingMessage, limit: number): Promise<string | undefined> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = []
    let size = 0
    let settled = false
    const settle = (value: string | undefined): void => {
      if (settled) return
      settled = true
      resolve(value)
    }
    request.on('data', (chunk: Buffer) => {
      size += chunk.byteLength
      if (size > limit) {
        chunks.length = 0
        settle(undefined)
        request.resume()
        return
      }
      if (!settled) chunks.push(chunk)
    })
    request.on('end', () => { settle(Buffer.concat(chunks).toString('utf8')) })
    request.on('error', () => { settle(undefined) })
    request.on('close', () => { settle(undefined) })
  })
}
