/** Password records: hashing, verification, and refusal of unusable records. */
import { expect, it } from 'vitest'
import { DECOY_PASSWORD_HASH, hashPassword, verifyPassword } from '../src/password.ts'

it('accepts the password it hashed and refuses every other one', async () => {
  const record = await hashPassword('correct horse')
  expect(record.startsWith('scrypt$16384$8$1$')).toBe(true)
  expect(await verifyPassword('correct horse', record)).toBe(true)
  expect(await verifyPassword('correct horsE', record)).toBe(false)
  expect(await verifyPassword('', record)).toBe(false)
})

it('salts each record so one password yields different records', async () => {
  const first = await hashPassword('same')
  const second = await hashPassword('same')
  expect(first).not.toBe(second)
  expect(await verifyPassword('same', first)).toBe(true)
  expect(await verifyPassword('same', second)).toBe(true)
})

it('refuses records this build cannot verify', async () => {
  const salt = 'A'.repeat(22)
  const key = 'A'.repeat(43)
  const cases = [
    '',
    'scrypt$16384$8$1$AAAA$AAAA',
    'bcrypt$16384$8$1$' + salt + '$' + key,
    `scrypt$x$8$1$${salt}$${key}`,
    `scrypt$0$8$1$${salt}$${key}`,
    `scrypt$16384$0$1$${salt}$${key}`,
    `scrypt$16384$8$0$${salt}$${key}`,
    `scrypt$16384$8$1$${salt}$not base64!`,
    `scrypt$16384$8$1$${salt}$AAAA`,
    `scrypt$16384$8$1$A$${key}`,
    `scrypt$16384$8$1$AAAA$${key}`,
  ]
  for (const record of cases) expect(await verifyPassword('x', record)).toBe(false)
})

it('refuses a cost no verification can allocate', async () => {
  const record = `scrypt$900000$8$1$${'A'.repeat(22)}$${'A'.repeat(43)}`
  expect(await verifyPassword('x', record)).toBe(false)
})

it('never accepts the decoy record used for an unknown account', async () => {
  expect(DECOY_PASSWORD_HASH.startsWith('scrypt$')).toBe(true)
  expect(await verifyPassword('anything', DECOY_PASSWORD_HASH)).toBe(false)
})
