/** The login document: complete form, optional failure text, and escaping. */
import { expect, it } from 'vitest'
import { escapeHtml, renderLoginPage } from '../src/login-page.ts'

it('renders a complete form with no script or external asset', () => {
  const page = renderLoginPage({ action: '/login' })
  expect(page.startsWith('<!doctype html>')).toBe(true)
  expect(page).toContain('<form method="post" action="/login"')
  expect(page).toContain('name="username"')
  expect(page).toContain('name="password"')
  expect(page).not.toContain('<script')
  expect(page).not.toContain('src=')
  expect(page).not.toContain('name="next"')
  expect(page).not.toContain('role="alert"')
})

it('carries the return path and the failure text', () => {
  const page = renderLoginPage({ action: '/login', error: 'Wrong password', next: '/sessions/1?tab=chat' })
  expect(page).toContain('role="alert">Wrong password</p>')
  expect(page).toContain('value="/sessions/1?tab=chat"')
})

it('escapes every value it interpolates', () => {
  expect(escapeHtml('<a href="x">&amp;</a>')).toBe('&lt;a href=&quot;x&quot;&gt;&amp;amp;&lt;/a&gt;')
  const page = renderLoginPage({ action: '/login"/><script>', error: '<b>', next: '"onfocus="alert(1)' })
  expect(page).not.toContain('<script>')
  expect(page).toContain('action="/login&quot;/&gt;&lt;script&gt;"')
  expect(page).toContain('&lt;b&gt;')
})
