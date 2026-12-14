/** Password forms pass the real Web request-source policy and establish browser authentication. */
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium, type Browser } from 'playwright'
import { afterAll, beforeAll, describe, expect, it, onTestFinished } from 'vitest'
import { launchWebScaffold, webSnapshotMode, type WebScaffold } from './scaffold.ts'

const USER = { username: 'browser-test', password: 'browser-test-password' }
const ADMIN = { username: 'operator', password: 'operator-password', role: 'admin' }
const PLUGIN = fileURLToPath(new URL('../../../packages/host/authentication-password/lib/index.js', import.meta.url))

describe.skipIf(webSnapshotMode() === 'record')('web e2e: password sign-in', () => {
  let root: string | undefined
  let scaffold: WebScaffold | undefined
  let browser: Browser | undefined

  beforeAll(async () => {
    root = await mkdtemp(join(tmpdir(), 'dsh-web-password-login-'))
    const overlay = join(root, 'password-login.overlay.yml')
    await writeFile(overlay, JSON.stringify([{ insert: [{
      id: 'authentication-password',
      name: PLUGIN,
      config: { backend: 'sqlite', path: join(root, 'accounts.sqlite'), users: [USER, ADMIN] },
    }] }]))
    scaffold = await launchWebScaffold({ extraOverlayPath: overlay })
    browser = await chromium.launch()
  })

  afterAll(async () => {
    try {
      await browser?.close()
    } finally {
      try {
        await scaffold?.close()
      } finally {
        if (root !== undefined) await rm(root, { recursive: true, force: true })
      }
    }
  })

  it('allows a native form retry and login while refusing an opaque request origin', async () => {
    if (browser === undefined || scaffold === undefined) throw new Error('password login scaffold is not ready')
    const context = await browser.newContext({ locale: 'en-US' })
    onTestFinished(() => context.close())
    const page = await context.newPage()
    const loginUrl = `${scaffold.baseUrl}/login`
    const rejected = await context.request.post(loginUrl, {
      headers: { origin: 'null', 'sec-fetch-site': 'same-origin' },
      form: USER,
    })
    expect(rejected.status()).toBe(403)
    expect(await context.cookies()).toEqual([])

    // The scaffold's token URL is deliberately unused: this context authenticates only through the form.
    await page.goto(scaffold.baseUrl)
    expect(new URL(page.url()).pathname).toBe('/login')
    for (const attempt of [{ password: 'wrong-password', status: 401 }, { password: USER.password, status: 303 }]) {
      await page.getByLabel('用户名 · Username').fill(USER.username)
      await page.getByLabel('密码 · Password').fill(attempt.password)
      const responsePromise = page.waitForResponse(response =>
        new URL(response.url()).pathname === '/login' && response.request().method() === 'POST')
      await page.getByRole('button', { name: '登录 · Sign in', exact: true }).click()
      const response = await responsePromise
      expect(await response.request().headerValue('origin')).toBe(new URL(scaffold.baseUrl).origin)
      expect(response.status()).toBe(attempt.status)
      if (attempt.status === 401) {
        expect(await page.getByRole('alert').textContent()).toContain('Incorrect username or password')
        expect(await context.cookies()).toEqual([])
      }
    }
    await page.waitForURL(scaffold.baseUrl + '/')
    await page.getByRole('button', { name: 'Account menu', exact: true }).waitFor({ state: 'visible' })
    expect(await context.cookies()).toHaveLength(1)
    expect((await page.goto(loginUrl))?.status()).toBe(200)
    expect(new URL(page.url()).pathname).toBe('/')
  })

  it('lets an administrator create a user through the form and denies that user administration', async () => {
    if (browser === undefined || scaffold === undefined) throw new Error('password login scaffold is not ready')
    const context = await browser.newContext({ locale: 'en-US', colorScheme: 'light', viewport: { width: 1440, height: 960 } })
    onTestFinished(() => context.close())
    const page = await context.newPage()
    const adminUrl = `${scaffold.baseUrl}/admin/users`
    await page.goto(adminUrl)
    await page.getByLabel('用户名 · Username').fill(ADMIN.username)
    await page.getByLabel('密码 · Password').fill(ADMIN.password)
    await page.getByRole('button', { name: '登录 · Sign in', exact: true }).click()
    await page.waitForURL(adminUrl)
    expect(await page.getByRole('heading', { level: 1 }).textContent()).toBe('User management')
    const csrf = await page.locator('input[name="csrf"]').inputValue()
    const missing = await context.request.post(adminUrl, { headers: { origin: scaffold.baseUrl }, form: { username: 'denied', password: 'some-password', confirm: 'some-password' } })
    expect(missing.status()).toBe(403)
    const cross = await context.request.post(adminUrl, { headers: { origin: 'https://outside.invalid' }, form: { csrf, username: 'denied', password: 'some-password', confirm: 'some-password' } })
    expect(cross.status()).toBe(403)
    await page.getByLabel('Username', { exact: true }).fill('new-browser-user')
    await page.getByLabel('Password', { exact: true }).fill('new-browser-password')
    await page.getByLabel('Confirm password', { exact: true }).fill('different-password')
    await page.getByRole('button', { name: 'Create user', exact: true }).click()
    await page.getByRole('alert').waitFor()
    expect(await page.getByLabel('Password', { exact: true }).inputValue()).toBe('')
    await page.getByLabel('Password', { exact: true }).fill('new-browser-password')
    await page.getByLabel('Confirm password', { exact: true }).fill('new-browser-password')
    await page.getByRole('button', { name: 'Create user', exact: true }).click()
    await page.getByRole('status').waitFor()
    expect(await page.getByRole('table').ariaSnapshot()).toMatchInlineSnapshot(`
      "- table:
        - rowgroup:
          - row "Username Role":
            - columnheader "Username"
            - columnheader "Role"
        - rowgroup:
          - row "browser-test Ordinary user":
            - cell "browser-test"
            - cell "Ordinary user"
          - row "new-browser-user Ordinary user":
            - cell "new-browser-user"
            - cell "Ordinary user"
          - row "operator Administrator":
            - cell "operator"
            - cell "Administrator""
    `)
    const longName = 'long-user-'.repeat(12)
    const created = await context.request.post(adminUrl, { headers: { origin: scaffold.baseUrl }, form: { csrf, username: longName, password: 'long-password', confirm: 'long-password', role: 'admin' }, maxRedirects: 0 })
    expect(created.status()).toBe(303)
    await page.goto(adminUrl)
    for (const width of [1440, 721, 720, 390]) {
      await page.setViewportSize({ width, height: 960 })
      for (const theme of ['light', 'dark'] as const) {
        await page.emulateMedia({ colorScheme: theme })
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
        await page.getByLabel('Username', { exact: true }).focus()
        const preview = process.env.DSH_ADMIN_PREVIEW_DIR
        if (preview !== undefined) await page.screenshot({ path: join(preview, `admin-${String(width)}-${theme}.png`), fullPage: true })
      }
    }
    const chinese = await browser.newContext({ locale: 'zh-CN', colorScheme: 'light', viewport: { width: 1440, height: 960 }, storageState: await context.storageState() })
    onTestFinished(() => chinese.close())
    const chinesePage = await chinese.newPage()
    await chinesePage.goto(adminUrl)
    expect(await chinesePage.getByRole('heading', { level: 1 }).textContent()).toBe('用户管理')
    const preview = process.env.DSH_ADMIN_PREVIEW_DIR
    if (preview !== undefined) await chinesePage.screenshot({ path: join(preview, 'admin-zh.png'), fullPage: true })
    await page.getByRole('link', { name: 'Sign out', exact: true }).click()
    await page.getByLabel('用户名 · Username').fill('new-browser-user')
    await page.getByLabel('密码 · Password').fill('new-browser-password')
    await page.getByRole('button', { name: '登录 · Sign in', exact: true }).click()
    await page.waitForURL(scaffold.baseUrl + '/')
    expect((await page.goto(adminUrl))?.status()).toBe(403)
    expect(await page.getByRole('alert').textContent()).toBe('Only administrators can manage users.')
    expect(await page.locator('form').count()).toBe(0)
    expect((await context.request.post(adminUrl, { headers: { origin: scaffold.baseUrl }, form: { csrf, username: 'escalation', password: 'some-password', confirm: 'some-password' } })).status()).toBe(403)
  })
})
