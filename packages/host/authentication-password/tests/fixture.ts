/** Shared composition and credential fixtures for the password gate tests. */
import { IncomingMessage, type ServerResponse } from 'node:http'
import { Socket } from 'node:net'
import { Context } from '@deepseek-ai/cordis'
import { onTestFinished, vi } from 'vitest'
import {
  CredentialProvider, credentialKey,
  type CredentialKey, type CredentialRecord, type CredentialRecordEntry,
} from '@deepseek-ai/dsh-credentials'
import {
  ConnectionAuthentication,
  type AuthenticationProvider, type HostConnectionHandle, type PeerScope,
} from '@deepseek-ai/dsh-client-connection'
import type { WebRoute, WebServer } from '@deepseek-ai/dsh-host-webserver'
import * as Password from '../src/index.ts'

/** Exact credential record key the gate owns. */
export const SIGNING_KEY = credentialKey('host-authentication-password', 'browser-session')

/** In-memory credential seam holding the plugin's signing record. */
export class RecordCredentials extends CredentialProvider {
  private readonly records = new Map<CredentialKey, CredentialRecord>()

  constructor() {
    const scope = new Context()
    super(scope)
    onTestFinished(() => scope.fiber.dispose())
  }

  override resolve(): never { throw new Error('Reference resolution is outside this fixture') }
  override describe(): never { throw new Error('Reference description is outside this fixture') }
  override set(): never { throw new Error('Reference writes are outside this fixture') }
  override unset(): never { throw new Error('Reference removal is outside this fixture') }
  override describeRecord(): never { throw new Error('Record description is outside this fixture') }
  override listRecords(): Promise<CredentialRecordEntry[]> {
    return Promise.resolve([...this.records].map(([key, record]) => ({ key, kind: record.kind })))
  }

  override readRecord(key: CredentialKey): Promise<CredentialRecord | undefined> {
    return Promise.resolve(this.records.get(key))
  }

  override async modifyRecord(
    key: CredentialKey,
    mutate: (current: CredentialRecord | undefined) => Promise<CredentialRecord | undefined>,
  ): Promise<CredentialRecord | undefined> {
    const current = this.records.get(key)
    const next = await mutate(current)
    if (next === undefined) return current
    this.records.set(key, next)
    return next
  }

  override async deleteRecord(key: CredentialKey): Promise<void> {
    this.records.delete(key)
  }

  /** Replace the stored signing record directly, for activation-failure cases. */
  store(record: CredentialRecord | undefined): void {
    if (record === undefined) this.records.delete(SIGNING_KEY)
    else this.records.set(SIGNING_KEY, record)
  }
}

/** Outcome of one captured HTTP exchange. */
export interface Captured {
  status?: number
  headers: Record<string, string | string[]>
  body?: string
}

/** One mounted gate with the surfaces its tests drive. */
export interface Composition {
  readonly ctx: Context
  readonly providers: AuthenticationProvider[]
  readonly routes: WebRoute[]
  readonly createPeer: ReturnType<typeof vi.fn<HostConnectionHandle['createPeer']>>
  readonly credentials: RecordCredentials
  readonly routesByPath: Map<string, WebRoute>
  /** Run the `webserver/request` waterfall and report whether it delegated. */
  intercept(request: IncomingMessage, response: ServerResponse): Promise<boolean>
  /** Drive one registered route. */
  exchange(path: string, request: IncomingMessage): Promise<Captured>
  dispose(): Promise<void>
}

/** Fake services one composition mounts against. */
export interface Surfaces {
  readonly providers: AuthenticationProvider[]
  readonly routes: WebRoute[]
  readonly routesByPath: Map<string, WebRoute>
  readonly createPeer: ReturnType<typeof vi.fn<HostConnectionHandle['createPeer']>>
  readonly credentials: RecordCredentials
}

/**
 * Provide the Connection, WebServer, and credential services the gate injects.
 * @param ctx - root context that receives the services.
 * @param options - fixture switches for the transport protocol and signing record.
 * @returns the registries the plugin writes into.
 */
export function installFakes(
  ctx: Context,
  options: { readonly secure?: boolean; readonly secret?: CredentialRecord | undefined } = {},
): Surfaces {
  const providers: AuthenticationProvider[] = []
  const routes: WebRoute[] = []
  const routesByPath = new Map<string, WebRoute>()
  let sequence = 0
  const createPeer = vi.fn<HostConnectionHandle['createPeer']>((options_) => {
    const signal = new AbortController()
    return {
      id: `peer-${String(++sequence)}`,
      principal: options_.principal,
      interactions: options_.interactions ?? 'answer',
      ctx,
      signal: signal.signal,
      dispose: async () => { signal.abort() },
    } as PeerScope
  })
  const authentication = new ConnectionAuthentication(ctx)
  const connection: HostConnectionHandle = {
    authentication,
    browserPeer: {
      id: 'browser-peer',
      principal: { kind: 'owner' },
      interactions: 'answer',
      ctx,
      signal: new AbortController().signal,
      dispose: async () => {},
    } as PeerScope,
    allowsRemoteAuthorities: false,
    rpc: {
      handle() { throw new Error('RPC registration is outside this fixture') },
      intercept() { throw new Error('RPC interception is outside this fixture') },
    },
    fetch: { register() { throw new Error('Fetch routes are outside this fixture') } },
    createSharedFetchHandler() { throw new Error('Fetch dispatch is outside this fixture') },
    admit() { throw new Error('Combined admission is outside this fixture') },
    createPeer,
  }
  const credentials = new RecordCredentials()
  credentials.store(options.secret)
  ctx.provide('credentials', credentials)
  ctx.provide('connection', connection)
  ctx.provide('webServer', {
    protocol: options.secure === true ? 'https:' : 'http:',
    register(route: WebRoute) {
      routes.push(route)
      routesByPath.set(route.path, route)
      return () => { routes.splice(routes.indexOf(route), 1) }
    },
  } as WebServer)
  authentication.register = provider => ctx.effect(() => {
    providers.push(provider)
    return () => { providers.splice(providers.indexOf(provider), 1) }
  })
  return { providers, routes, routesByPath, createPeer, credentials }
}

/** One mounted gate with the surfaces its tests drive. */
export interface Composition extends Surfaces {
  readonly ctx: Context
  /** Run the `webserver/request` waterfall and report whether it delegated. */
  intercept(request: IncomingMessage, response: ServerResponse): Promise<boolean>
  /** Drive one registered route. */
  exchange(path: string, request: IncomingMessage): Promise<Captured>
  dispose(): Promise<void>
}

/**
 * Mount the plugin against fake Connection and WebServer services.
 * @param config - plugin configuration.
 * @param options - fixture switches for the transport protocol and signing record.
 * @returns the mounted composition.
 */
export async function mount(
  config: Partial<Password.Config> = {},
  options: { readonly secure?: boolean; readonly secret?: CredentialRecord | undefined } = {},
): Promise<Composition> {
  const ctx = new Context()
  const surfaces = installFakes(ctx, options)
  const fiber = ctx.plugin({
    inject: Password.inject,
    async apply(scope: Context) {
      await Password.apply(scope, config)
    },
  })
  await fiber.await()
  const composition: Composition = {
    ...surfaces,
    ctx,
    async intercept(request, response) {
      let delegated = false
      await ctx.waterfall('webserver/request', request, response, async () => { delegated = true })
      return delegated
    },
    async exchange(path, request) {
      const route = surfaces.routesByPath.get(path)
      if (route === undefined) throw new Error(`no route registered for ${path}`)
      const capture = captureResponse()
      await route.handler(request, capture.response)
      return capture.state
    },
    async dispose() { await fiber.dispose() },
  }
  onTestFinished(async () => { await fiber.dispose() })
  return composition
}

/**
 * Apply the plugin without the Loader, so activation failures throw at the call.
 * @param config - plugin configuration.
 * @param options - fixture switches for the transport protocol and signing record.
 * @returns the context and its surfaces after a successful activation.
 */
export async function activate(
  config: Partial<Password.Config> = {},
  options: { readonly secure?: boolean; readonly secret?: CredentialRecord | undefined } = {},
): Promise<{ ctx: Context; surfaces: Surfaces }> {
  const ctx = new Context()
  const surfaces = installFakes(ctx, options)
  onTestFinished(async () => { await ctx.fiber.dispose() })
  await Password.apply(ctx, config)
  return { ctx, surfaces }
}

/** One ServerResponse recorder. */
export interface Capture {
  readonly response: ServerResponse
  readonly state: Captured
}

/**
 * Record the response one handler writes.
 * @returns the fake response and the state it mutates.
 */
export function captureResponse(): Capture {
  const state: Captured = { headers: {} }
  const response = {
    destroyed: false,
    writeHead(status: number, headers?: Readonly<Record<string, string | string[]>>) {
      state.status = status
      if (headers !== undefined) state.headers = { ...state.headers, ...headers }
      return response
    },
    setHeader(name: string, value: string) {
      state.headers[name.toLowerCase()] = value
    },
    end(body?: string) {
      if (body !== undefined) state.body = body
    },
  }
  return { response: response as ServerResponse, state }
}

/** A `GET`-shaped incoming message. */
export interface RequestInitFixture {
  readonly method?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  /** Source address; `null` leaves the socket without one. */
  readonly remoteAddress?: string | null
}

/**
 * Build one incoming message the route handlers can read.
 * @param url - request target including the query.
 * @param init - method, headers, body, and socket address.
 * @returns the fake request; it is a readable stream, so a body can be consumed.
 */
export function request(url: string, init: RequestInitFixture = {}): IncomingMessage {
  const socket = new Socket()
  if (init.remoteAddress !== null) {
    Object.defineProperty(socket, 'remoteAddress', { value: init.remoteAddress ?? '10.0.0.5' })
  }
  const stream = new IncomingMessage(socket)
  if (init.body !== undefined) stream.push(Buffer.from(init.body))
  stream.push(null)
  const headers: Record<string, string> = { host: 'localhost:3080', ...init.headers }
  if (init.body !== undefined && headers['content-type'] === undefined) {
    headers['content-type'] = 'application/x-www-form-urlencoded'
  }
  return Object.assign(stream, {
    url,
    method: init.method ?? 'GET',
    headers,
  })
}

/**
 * Read the cookie pair out of a captured `set-cookie` header.
 * @param state - captured response.
 * @returns the `name=value` pair.
 */
export function cookiePair(state: Captured): string {
  const header = state.headers['set-cookie']
  const value = Array.isArray(header) ? header[0] : header
  if (value === undefined) throw new Error('response set no cookie')
  return value.split(';', 1)[0] ?? ''
}
