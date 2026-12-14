/** Session cookies: naming, signing, and every defect the verifier must refuse. */
import { createHmac } from 'node:crypto'
import { expect, it } from 'vitest'
import {
  SessionCookieSigner, headerValue, readCookie, requestAuthority,
} from '../src/session-cookie.ts'
import type { SessionClaims } from '../src/session-cookie.ts'

const SECRET = Buffer.alloc(32, 7)
const signer = new SessionCookieSigner(SECRET)
const claims: SessionClaims = {
  username: 'alice',
  authority: 'localhost:3080',
  issuedAt: 1_000,
  expiresAt: 2_000,
  nonce: 'bm9uY2U',
}

/** Sign an arbitrary body with the fixture secret, as the plugin would. */
function signBody(body: string): string {
  return createHmac('sha256', SECRET).update(body).digest('base64url')
}

/** Build one cookie value out of a JSON payload the signer would never produce. */
function cookieFor(payload: unknown): string {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `v1.${body}.${signBody(body)}`
}

it('names one cookie per authority', () => {
  const first = signer.name('localhost:3080')
  expect(first).toMatch(/^dsh-pwd-[A-Za-z0-9_-]{43}$/u)
  expect(signer.name('localhost:3081')).not.toBe(first)
  expect(signer.name('localhost:3080')).toBe(first)
})

it('round-trips the claims it signed for the same authority', () => {
  const value = signer.sign(claims)
  expect(signer.verify(value, 'localhost:3080', 1_500)).toEqual(claims)
})

it('refuses an expired, re-targeted, or tampered cookie', () => {
  const value = signer.sign(claims)
  expect(signer.verify(value, 'localhost:3080', 2_000)).toBeUndefined()
  expect(signer.verify(value, 'localhost:3081', 1_500)).toBeUndefined()
  const [version, body, signature] = value.split('.')
  expect(signer.verify(`${version ?? ''}.${body ?? ''}.${signature ?? ''}x`, 'localhost:3080', 1_500)).toBeUndefined()
  expect(signer.verify(`${version ?? ''}.${body ?? ''}.${signature ?? ''}`, 'localhost:3081', 1_500)).toBeUndefined()
})

it('refuses values that are not this build\x27s cookie format', () => {
  const body = Buffer.from('{}').toString('base64url')
  const valid = signer.sign(claims)
  const cases = [
    '',
    'v1.only-two',
    `v2.${body}.${signBody(body)}`,
    `v1.${body}.!!not-base64!!`,
    `v1.${body}.${Buffer.alloc(16, 1).toString('base64url')}`,
    `v1.${body}.${signBody(body)}`,
    `v1.${body}.A`,
  ]
  for (const value of cases) expect(signer.verify(value, 'localhost:3080', 1_500)).toBeUndefined()
  expect(signer.verify(valid, 'localhost:3080', 1_500)).toEqual(claims)
})

it('refuses a body signed with another key', () => {
  const body = Buffer.from(JSON.stringify(claims)).toString('base64url')
  const foreign = createHmac('sha256', Buffer.alloc(32, 9)).update(body).digest('base64url')
  expect(signer.verify(`v1.${body}.${foreign}`, 'localhost:3080', 1_500)).toBeUndefined()
})

it('refuses a correctly signed body that is not a session', () => {
  const invalidBodies = [
    `v1.${Buffer.from('not-json').toString('base64url')}.${signBody(Buffer.from('not-json').toString('base64url'))}`,
    Buffer.from('null').toString('base64url'),
    Buffer.from('[]').toString('base64url'),
    cookieFor({ version: 9 }),
    cookieFor({ version: 1, username: '', authority: 'a', issuedAt: 1, expiresAt: 2, nonce: 'n' }),
    cookieFor({ version: 1, username: 'a', authority: '', issuedAt: 1, expiresAt: 2, nonce: 'n' }),
    cookieFor({ version: 1, username: 'a', authority: 'a', issuedAt: 1.5, expiresAt: 2, nonce: 'n' }),
    cookieFor({ version: 1, username: 'a', authority: 'a', issuedAt: 1, expiresAt: 2, nonce: '!!!!' }),
    `v1.!!!!.${signBody('!!!!')}`,
  ]
  for (const value of invalidBodies) expect(signer.verify(value, 'localhost:3080', 1_500)).toBeUndefined()
})

it('derives the audience from the scheme-carrying authority', () => {
  expect(requestAuthority({ host: 'localhost:3080' }, false)).toBe('localhost:3080')
  expect(requestAuthority({ host: 'localhost:3080' }, true)).toBe('https://localhost:3080')
  expect(requestAuthority({ Host: 'localhost:3080' }, false)).toBe('localhost:3080')
})

it('refuses a request without a usable authority', () => {
  expect(requestAuthority({}, false)).toBeUndefined()
  expect(requestAuthority({ host: 'a b' }, false)).toBeUndefined()
  expect(requestAuthority({ host: 'user@host' }, false)).toBeUndefined()
  expect(requestAuthority({ host: 'http://' }, false)).toBeUndefined()
  expect(requestAuthority({ host: ':' }, false)).toBeUndefined()
})

it('reads headers from either representation', () => {
  expect(headerValue(new Headers({ cookie: 'a=1' }), 'cookie')).toBe('a=1')
  expect(headerValue({ cookie: 'a=1' }, 'cookie')).toBe('a=1')
  expect(headerValue({ cookie: ['a=1', 'b=2'] }, 'cookie')).toBe('a=1')
  expect(headerValue({}, 'cookie')).toBeUndefined()
  expect(headerValue({ accept: 'text/html' }, 'cookie')).toBeUndefined()
})

it('reads one cookie out of the request header', () => {
  expect(readCookie({ cookie: 'a=1; b=2' }, 'b')).toBe('2')
  expect(readCookie({ cookie: 'a=1; broken; b=2' }, 'b')).toBe('2')
  expect(readCookie({ cookie: 'a=1' }, 'b')).toBeUndefined()
  expect(readCookie({}, 'b')).toBeUndefined()
})
