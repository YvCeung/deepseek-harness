/**
 * Password hashing for the login gate: one scrypt record per account, carrying
 * its own cost parameters and salt so later cost changes stay verifiable.
 * @module @deepseek-ai/dsh-host-authentication-password/password
 */

import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto'

/** Scheme segment that opens every stored hash. */
const SCHEME = 'scrypt'
/** scrypt cost parameter: 2^14 iterations. */
const COST = 16_384
/** scrypt block size. */
const BLOCK_SIZE = 8
/** scrypt parallelization. */
const PARALLELIZATION = 1
/** Derived key length in bytes. */
const KEY_BYTES = 32
/** Salt length in bytes. */
const SALT_BYTES = 16
/** Highest memory a verification may claim, in bytes. */
const MAX_MEMORY = 64 * 1024 * 1024
/** Upper bound for a stored cost parameter, so a corrupt record cannot hang verification. */
const MAX_COST = 1_048_576
/** Field count of a stored record: scheme, cost, block size, parallelization, salt, key. */
const FIELD_COUNT = 6

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/u

/**
 * Record verified for a login name that does not exist, so a failed lookup costs
 * the same scrypt work as a wrong password and answers identically.
 */
export const DECOY_PASSWORD_HASH = `scrypt$${String(COST)}$${String(BLOCK_SIZE)}$${String(PARALLELIZATION)}$${'A'.repeat(22)}$${'A'.repeat(43)}`

function encodeBase64Url(value: Buffer): string {
  return value.toString('base64').replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}

function decodeBase64Url(value: string): Buffer | undefined {
  if (!BASE64URL_PATTERN.test(value) || value.length % 4 === 1) return undefined
  const padding = '='.repeat((4 - (value.length % 4)) % 4)
  const decoded = Buffer.from(value.replaceAll('-', '+').replaceAll('_', '/') + padding, 'base64')
  return encodeBase64Url(decoded) === value ? decoded : undefined
}

function derive(password: string, salt: Buffer, cost: number, blockSize: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const options = { N: cost, r: blockSize, p: PARALLELIZATION, maxmem: MAX_MEMORY }
    scrypt(password, salt, KEY_BYTES, options, (error, key) => {
      // Parameter and memory refusal throw from the call itself, so this arm is unreachable here.
      /* v8 ignore next 2 -- see above. */
      if (error === null) resolve(key)
      else reject(error)
    })
  })
}

function positiveInteger(text: string, maximum: number): number | undefined {
  if (!/^[1-9][0-9]*$/u.test(text)) return undefined
  const value = Number(text)
  return value <= maximum ? value : undefined
}

/**
 * Hash one password with a fresh random salt.
 * @param password - the plaintext password to hash; callers reject empty values before this call.
 * @returns the stored record `scrypt$<cost>$<block>$<parallel>$<salt>$<key>`.
 */
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_BYTES)
  const key = await derive(password, salt, COST, BLOCK_SIZE)
  return [SCHEME, String(COST), String(BLOCK_SIZE), String(PARALLELIZATION), encodeBase64Url(salt), encodeBase64Url(key)].join('$')
}

/**
 * Verify one password against a stored record. A record this build cannot parse
 * answers false rather than throwing, so a corrupt row refuses the login instead
 * of failing the whole request.
 * @param password - the plaintext password presented by the caller.
 * @param record - the stored hash produced by {@link hashPassword}.
 * @returns whether the password reproduces the stored key.
 */
export async function verifyPassword(password: string, record: string): Promise<boolean> {
  const fields = record.split('$')
  if (fields.length !== FIELD_COUNT || fields[0] !== SCHEME) return false
  // The length check above fixes the arity, so each field is a string here.
  const [, costText, blockText, parallelText, saltText, keyText] = fields as [string, string, string, string, string, string]
  const cost = positiveInteger(costText, MAX_COST)
  const blockSize = positiveInteger(blockText, 256)
  const parallelization = positiveInteger(parallelText, 16)
  const salt = decodeBase64Url(saltText)
  const expected = decodeBase64Url(keyText)
  if (cost === undefined || blockSize === undefined || parallelization === undefined
    || salt === undefined || expected === undefined || expected.byteLength !== KEY_BYTES) return false
  let actual: Buffer
  try {
    actual = await derive(password, salt, cost, blockSize)
  } catch {
    // Memory refusal for an oversized stored cost refuses the credential.
    return false
  }
  return timingSafeEqual(actual, expected)
}
