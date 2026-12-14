/**
 * Signed browser-session cookies for the password gate: authority-scoped names,
 * an opaque login nonce, and an HMAC over the JSON claims.
 * @module @deepseek-ai/dsh-host-authentication-password/session-cookie
 */

import { createHash, createHmac, timingSafeEqual } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'

/** Cookie name prefix; the rest of the name is a digest of the request authority. */
export const COOKIE_PREFIX = 'dsh-pwd-'

/** Payload that a signed cookie carries. */
export interface SessionClaims {
  /** Login name that authenticated. */
  readonly username: string
  /** Request authority the cookie is scoped to. */
  readonly authority: string
  /** Unix epoch milliseconds when the login was accepted. */
  readonly issuedAt: number
  /** Unix epoch milliseconds after which the cookie is refused. */
  readonly expiresAt: number
  /** Random per-login identity; the Host keeps one Peer per nonce. */
  readonly nonce: string
}

/** Request headers in either Fetch or node:http representation. */
export type RequestHeaders = Headers | Readonly<Record<string, string | readonly string[] | undefined>> | IncomingHttpHeaders

const PAYLOAD_VERSION = 1
const SIGNATURE_BYTES = 32
const COOKIE_VERSION = `v${PAYLOAD_VERSION}`
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/u

function encodeBase64Url(value: Uint8Array): string {
  return Buffer.from(value).toString('base64').replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}

function decodeBase64Url(value: string): Buffer | undefined {
  if (!BASE64URL_PATTERN.test(value) || value.length % 4 === 1) return undefined
  const padding = '='.repeat((4 - (value.length % 4)) % 4)
  const decoded = Buffer.from(value.replaceAll('-', '+').replaceAll('_', '/') + padding, 'base64')
  return encodeBase64Url(decoded) === value ? decoded : undefined
}

/**
 * Read one header from either request representation.
 * @param headers - Fetch headers or a node:http header record.
 * @param name - lower-case header name.
 * @returns the header value, or `undefined` when absent.
 */
export function headerValue(headers: RequestHeaders, name: string): string | undefined {
  if (headers instanceof Headers) return headers.get(name) ?? undefined
  const found = (headers as Readonly<Record<string, string | readonly string[] | undefined>>)[name]
    ?? (headers as Readonly<Record<string, string | readonly string[] | undefined>>)[
      Object.keys(headers).find(key => key.toLowerCase() === name) ?? ''
    ]
  if (found === undefined) return undefined
  return typeof found === 'string' ? found : found[0]
}

/**
 * Value the cookie audience is built from: the authority for plain HTTP and the
 * origin for HTTPS, so a scheme change cannot reuse a cookie issued over HTTP.
 * @param headers - request headers carrying `host`.
 * @param secure - whether the listener terminates TLS.
 * @returns the audience text, or `undefined` when the request has no usable authority.
 */
export function requestAuthority(headers: RequestHeaders, secure: boolean): string | undefined {
  const host = headerValue(headers, 'host')
  if (host === undefined || /[\s/\\?#@]/u.test(host)) return undefined
  try {
    const url = new URL(`${secure ? 'https:' : 'http:'}//${host}`)
    return secure ? url.origin : url.host
  } catch {
    return undefined
  }
}

/**
 * Read one cookie value from a request's `cookie` header.
 * @param headers - request headers.
 * @param name - exact cookie name to find.
 * @returns the cookie value, or `undefined` when the browser did not send it.
 */
export function readCookie(headers: RequestHeaders, name: string): string | undefined {
  const header = headerValue(headers, 'cookie')
  if (header === undefined) return undefined
  for (const segment of header.split(';')) {
    const at = segment.indexOf('=')
    if (at === -1) continue
    if (segment.slice(0, at).trim() === name) return segment.slice(at + 1).trim()
  }
  return undefined
}

/**
 * Sign and verify one browser session.
 *
 * The name is per authority, so sessions of different ports on one hostname do not
 * overwrite each other; the identity itself is the signed nonce.
 */
export class SessionCookieSigner {
  /** @param secret - durable HMAC secret shared by every session of this Harness home. */
  constructor(private readonly secret: Buffer) {}

  /**
   * Cookie name for one request authority.
   * @param authority - value from {@link requestAuthority}.
   * @returns the generated cookie name.
   */
  name(authority: string): string {
    return COOKIE_PREFIX + encodeBase64Url(createHash('sha256').update(authority).digest())
  }

  /**
   * Serialize one signed session value.
   * @param claims - the session to encode.
   * @returns the cookie value, without attributes.
   */
  sign(claims: SessionClaims): string {
    const body = encodeBase64Url(Buffer.from(JSON.stringify({ version: PAYLOAD_VERSION, ...claims }), 'utf8'))
    return `${COOKIE_VERSION}.${body}.${encodeBase64Url(this.mac(body))}`
  }

  /**
   * Bind an administration form to one signed browser session.
   * @param claims - Verified session claims.
   * @returns Opaque CSRF token, separate from the session cookie signature.
   */
  formToken(claims: SessionClaims): string {
    return encodeBase64Url(this.mac(`admin-form:${claims.authority}:${claims.nonce}`))
  }

  /**
   * Verify a submitted administration token without accepting a cookie signature.
   * @param claims - Verified session claims.
   * @param value - Untrusted form token.
   * @returns Whether the token belongs to this session.
   */
  acceptsFormToken(claims: SessionClaims, value: string): boolean {
    const expected = Buffer.from(this.formToken(claims))
    const actual = Buffer.from(value)
    return actual.length === expected.length && timingSafeEqual(actual, expected)
  }

  /**
   * Verify one cookie value against the authority it was sent to.
   * @param value - cookie value from the request.
   * @param authority - authority derived from this request.
   * @param now - current Unix epoch milliseconds.
   * @returns the accepted claims, or `undefined` for any defect.
   */
  verify(value: string, authority: string, now: number): SessionClaims | undefined {
    const parts = value.split('.')
    if (parts.length !== 3) return undefined
    const [version, body, encodedSignature] = parts
    if (version !== COOKIE_VERSION || body === undefined || encodedSignature === undefined) return undefined
    const actual = decodeBase64Url(encodedSignature)
    if (actual === undefined || actual.byteLength !== SIGNATURE_BYTES) return undefined
    const expected = this.mac(body)
    if (!timingSafeEqual(actual, expected)) return undefined
    const decoded = decodeClaims(body)
    if (decoded === undefined || decoded.authority !== authority) return undefined
    return decoded.expiresAt > now ? decoded : undefined
  }

  private mac(body: string): Buffer {
    return createHmac('sha256', this.secret).update(body).digest()
  }
}

/**
 * Decode the claims a cookie body carries.
 * @param body - base64url JSON body.
 * @returns the validated claims, or `undefined` when the body is not a session.
 */
function decodeClaims(body: string): SessionClaims | undefined {
  const bytes = decodeBase64Url(body)
  if (bytes === undefined) return undefined
  let decoded: unknown
  try {
    decoded = JSON.parse(bytes.toString('utf8'))
  } catch {
    return undefined
  }
  if (typeof decoded !== 'object' || decoded === null || Array.isArray(decoded)) return undefined
  const record = decoded as Record<string, unknown>
  if (record.version !== PAYLOAD_VERSION) return undefined
  const { username, authority, issuedAt, expiresAt, nonce } = record
  if (typeof username !== 'string' || username.length === 0) return undefined
  if (typeof authority !== 'string' || authority.length === 0) return undefined
  if (!Number.isSafeInteger(issuedAt) || !Number.isSafeInteger(expiresAt)) return undefined
  if (typeof nonce !== 'string' || !BASE64URL_PATTERN.test(nonce)) return undefined
  return { username, authority, issuedAt: issuedAt as number, expiresAt: expiresAt as number, nonce }
}
