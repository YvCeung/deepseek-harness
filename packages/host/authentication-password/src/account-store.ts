/**
 * Durable account records for the password gate, in memory or in SQLite.
 * Both backends expose the same operations, so a deployment switches
 * medium by configuration without changing how a login is verified.
 * @module @deepseek-ai/dsh-host-authentication-password/account-store
 */

import { closeSync, mkdirSync, openSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import type { DatabaseSync, StatementSync } from 'node:sqlite'
import { AccountError } from './error.ts'

/** Account-management permission; both roles retain the shared Host's ordinary capabilities. */
export type AccountRole = 'admin' | 'user'
/** Current SQLite generation; unversioned accounts migrate to ordinary users. */
export const SCHEMA_VERSION = 1
/** Public account fields exposed by the administration page. */
export interface AccountSummary {
  /** Exact login name, without password material. */
  readonly username: string
  /** Account-management permission read from the current database row. */
  readonly role: AccountRole
}

/** One stored account: the login name and its password hash. */
export interface AccountRecord extends AccountSummary {
  /** `scrypt` record produced by {@link hashPassword}. */
  readonly passwordHash: string
  /** Unix epoch milliseconds when the account was created. */
  readonly createdAt: number
  /** Unix epoch milliseconds of the last password write. */
  readonly updatedAt: number
}

/** The account medium the gate reads and writes. */
export interface AccountStore {
  /**
   * Read one account.
   * @param username - exact login name.
   * @returns the stored record, or `undefined` while no such account exists.
   */
  find(username: string): AccountRecord | undefined
  /**
   * Create or replace one account.
   * @param record - the complete record to store; an existing row keeps its `createdAt` only when the caller preserved it.
   */
  upsert(record: AccountRecord): void
  /**
   * Insert without replacing an existing account, including concurrent inserts.
   * @param record - New account and hashed password.
   * @returns False when the username already exists; no fields are changed.
   */
  create(record: AccountRecord): boolean
  /**
   * Read a username-ordered page without password hashes.
   * @param offset - Number of accounts to skip.
   * @param limit - Maximum accounts to return.
   * @returns Public account fields only.
   */
  list(offset: number, limit: number): AccountSummary[]
  /** @returns Total number of accounts. */
  count(): number
  /** Release the medium; no caller keeps a store it closed. */
  close(): void
}

/** Process-local accounts, discarded with the process. */
export class MemoryAccountStore implements AccountStore {
  private readonly accounts = new Map<string, AccountRecord>()

  /** @param username - exact login name. */
  find(username: string): AccountRecord | undefined {
    return this.accounts.get(username)
  }

  /** @param record - the complete record to store. */
  upsert(record: AccountRecord): void {
    this.accounts.set(record.username, record)
  }

  create(record: AccountRecord): boolean {
    if (this.accounts.has(record.username)) return false
    this.accounts.set(record.username, record)
    return true
  }

  list(offset: number, limit: number): AccountSummary[] {
    return [...this.accounts.values()].sort((a, b) => a.username < b.username ? -1 : Number(a.username > b.username))
      .slice(offset, offset + limit).map(({ username, role }) => ({ username, role }))
  }

  count(): number { return this.accounts.size }

  close(): void {
    this.accounts.clear()
  }
}

/** Account rows in one SQLite database, created on first open. */
export class SqliteAccountStore implements AccountStore {
  private readonly select: StatementSync
  private readonly write: StatementSync

  private constructor(private readonly database: DatabaseSync) {
    this.select = database.prepare('SELECT username, role, password_hash, created_at, updated_at FROM accounts WHERE username = ?')
    this.write = database.prepare(`
      INSERT INTO accounts (username, role, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (username) DO UPDATE SET role = excluded.role, password_hash = excluded.password_hash, updated_at = excluded.updated_at
    `)
  }

  /**
   * Open or create the database and its single table.
   * @param path - database file path, or `:memory:` for an in-process database.
   * @returns the opened store owning the connection.
   */
  static async open(path: string): Promise<SqliteAccountStore> {
    const actual = path === ':memory:' ? path : resolve(path)
    if (actual !== ':memory:') {
      mkdirSync(dirname(actual), { recursive: true, mode: 0o700 })
      try {
        closeSync(openSync(actual, 'wx', 0o600))
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
      }
    }
    const { DatabaseSync } = await import('node:sqlite')
    const database = new DatabaseSync(actual)
    try {
      database.exec('PRAGMA journal_mode = WAL')
      database.exec('BEGIN IMMEDIATE')
      const version = database.prepare('PRAGMA user_version').get()?.user_version
      if (version !== 0 && version !== SCHEMA_VERSION) {
        throw new AccountError('ACCOUNT_SCHEMA_UNSUPPORTED', `Unsupported account schema version: ${String(version)}`)
      }
      if (version === 0) database.exec(`
        CREATE TABLE IF NOT EXISTS accounts (
          username      TEXT PRIMARY KEY,
          password_hash TEXT NOT NULL,
          created_at    INTEGER NOT NULL,
          updated_at    INTEGER NOT NULL
        ) STRICT;
        ALTER TABLE accounts ADD COLUMN role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user'));
        PRAGMA user_version = ${String(SCHEMA_VERSION)};
      `)
      database.exec('COMMIT')
    } catch (error: unknown) {
      /* v8 ignore start -- rejected DDL leaves the handle open; the suite cannot stage a locked database deterministically */
      database.close()
      throw error
      /* v8 ignore stop */
    }
    return new SqliteAccountStore(database)
  }

  /** @param username - exact login name. */
  find(username: string): AccountRecord | undefined {
    const row = this.select.get(username)
    return row === undefined ? undefined : recordFromRow(row)
  }

  /** @param record - the complete record to store. */
  upsert(record: AccountRecord): void {
    this.write.run(record.username, record.role, record.passwordHash, record.createdAt, record.updatedAt)
  }

  create(record: AccountRecord): boolean {
    const result = this.database.prepare(`
      INSERT INTO accounts (username, role, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (username) DO NOTHING
    `).run(record.username, record.role, record.passwordHash, record.createdAt, record.updatedAt)
    return result.changes === 1
  }

  list(offset: number, limit: number): AccountSummary[] {
    return this.database.prepare('SELECT username, role FROM accounts ORDER BY username LIMIT ? OFFSET ?')
      .all(limit, offset).map(summaryFromRow)
  }

  count(): number {
    return Number(this.database.prepare('SELECT count(*) AS total FROM accounts').get()?.total)
  }

  close(): void {
    this.database.close()
  }
}

/**
 * Reject a row this build does not own before it reaches login verification.
 * @param row - one `accounts` row as the driver returned it.
 * @returns the validated record.
 */
function recordFromRow(row: Record<string, unknown>): AccountRecord {
  const summary = summaryFromRow(row)
  const { username, password_hash: passwordHash, created_at: createdAt, updated_at: updatedAt } = row
  if (typeof username !== 'string' || typeof passwordHash !== 'string'
    || typeof createdAt !== 'number' || typeof updatedAt !== 'number') {
    throw new AccountError('ACCOUNT_ROW_INVALID', 'host-authentication-password: stored account row is malformed')
  }
  return { ...summary, passwordHash, createdAt, updatedAt }
}

/** Validate the public fields read from SQLite. */
function summaryFromRow(row: Record<string, unknown>): AccountSummary {
  if (typeof row.username !== 'string' || (row.role !== 'admin' && row.role !== 'user')) {
    throw new AccountError('ACCOUNT_ROW_INVALID', 'host-authentication-password: stored account row is malformed')
  }
  return { username: row.username, role: row.role }
}

/**
 * Open the configured account medium.
 * @param backend - `memory` for process-local accounts, `sqlite` for a database file.
 * @param path - SQLite path, or `:memory:`.
 * @returns the opened store.
 */
export async function openAccountStore(backend: 'memory' | 'sqlite', path: string): Promise<AccountStore> {
  return backend === 'memory' ? new MemoryAccountStore() : SqliteAccountStore.open(path)
}
