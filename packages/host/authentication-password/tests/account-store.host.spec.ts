/** Account mediums: memory lifetime and SQLite persistence, including corrupt rows. */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { afterEach, expect, it } from 'vitest'
import { MemoryAccountStore, SqliteAccountStore, openAccountStore } from '../src/account-store.ts'

const directories: string[] = []
afterEach(() => {
  for (const directory of directories.splice(0)) rmSync(directory, { recursive: true, force: true })
})

function directory(): string {
  const created = mkdtempSync(join(tmpdir(), 'dsh-auth-store-'))
  directories.push(created)
  return created
}

const record = { username: 'alice', role: 'user' as const, passwordHash: 'scrypt$1$1$1$AA$AA', createdAt: 1, updatedAt: 2 }

it('migrates legacy accounts without changing passwords and refuses future schemas', async () => {
  const path = join(directory(), 'legacy.sqlite')
  const old = new DatabaseSync(path)
  old.exec('CREATE TABLE accounts (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL) STRICT')
  old.prepare('INSERT INTO accounts VALUES (?, ?, ?, ?)').run('alice', record.passwordHash, 1, 2)
  old.close()
  const migrated = await SqliteAccountStore.open(path)
  expect(migrated.find('alice')).toEqual(record)
  migrated.close()
  const future = new DatabaseSync(path)
  expect(future.prepare('PRAGMA user_version').get()?.user_version).toBe(1)
  future.exec('PRAGMA user_version = 2')
  future.close()
  await expect(SqliteAccountStore.open(path)).rejects.toMatchObject({ code: 'ACCOUNT_SCHEMA_UNSUPPORTED' })
})

it.each(['memory', 'sqlite'] as const)('creates once and lists public fields with %s', async (backend) => {
  const store = await openAccountStore(backend, ':memory:')
  try {
    expect(store.create(record)).toBe(true)
    expect(store.create({ ...record, role: 'admin', passwordHash: 'replacement' })).toBe(false)
    expect(store.find('alice')).toEqual(record)
    expect(store.count()).toBe(1)
    expect(store.list(0, 1)).toEqual([{ username: 'alice', role: 'user' }])
    expect(store.list(1, 1)).toEqual([])
  } finally { store.close() }
})

it('keeps the first account when two SQLite connections create the same username', async () => {
  const path = join(directory(), 'shared.sqlite')
  const first = await SqliteAccountStore.open(path)
  const second = await SqliteAccountStore.open(path)
  try {
    expect(first.create(record)).toBe(true)
    expect(second.create({ ...record, passwordHash: 'replacement' })).toBe(false)
    expect(second.find('alice')).toEqual(record)
  } finally { first.close(); second.close() }
})

it('keeps memory accounts until the store closes', async () => {
  const store = await openAccountStore('memory', ':memory:')
  expect(store).toBeInstanceOf(MemoryAccountStore)
  expect(store.find('alice')).toBeUndefined()
  store.upsert(record)
  expect(store.find('alice')).toEqual(record)
  store.close()
  expect(store.find('alice')).toBeUndefined()
})

it('replaces an existing account in place', () => {
  const store = new MemoryAccountStore()
  store.upsert(record)
  store.upsert({ ...record, passwordHash: 'scrypt$2$2$2$BB$BB', updatedAt: 5 })
  expect(store.find('alice')).toEqual({ ...record, passwordHash: 'scrypt$2$2$2$BB$BB', updatedAt: 5 })
})

it('persists SQLite accounts across opens and keeps createdAt through an upsert', async () => {
  const path = join(directory(), 'nested', 'auth.sqlite')
  const first = await openAccountStore('sqlite', path)
  expect(first).toBeInstanceOf(SqliteAccountStore)
  first.upsert(record)
  first.close()

  const second = await openAccountStore('sqlite', path)
  expect(second.find('alice')).toEqual(record)
  second.upsert({ ...record, passwordHash: 'scrypt$3$3$3$CC$CC', updatedAt: 9 })
  expect(second.find('alice')).toEqual({ ...record, passwordHash: 'scrypt$3$3$3$CC$CC', updatedAt: 9 })
  expect(second.find('nobody')).toBeUndefined()
  second.close()
})

it('opens an in-process SQLite database', async () => {
  const store = await openAccountStore('sqlite', ':memory:')
  store.upsert(record)
  expect(store.find('alice')).toEqual(record)
  store.close()
})

it('refuses a row an external writer left in the wrong shape', async () => {
  const path = join(directory(), 'foreign.sqlite')
  // A table this build did not create: the record parser is the only defence.
  const database = new DatabaseSync(path)
  database.exec('CREATE TABLE accounts (username TEXT PRIMARY KEY, password_hash TEXT, created_at INTEGER, updated_at INTEGER)')
  database.exec("INSERT INTO accounts VALUES ('mallory', 'scrypt$x', 'yesterday', 0)")
  database.close()
  const store = await openAccountStore('sqlite', path)
  expect(() => store.find('mallory')).toThrow(/stored account row is malformed/u)
  store.close()
})
